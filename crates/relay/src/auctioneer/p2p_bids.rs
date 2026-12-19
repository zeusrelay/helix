//! Gossips our best trustless bid for the bid slot to the `execution_payload_bid` topic through
//! the beacon nodes, so a proposer that never calls this relay can still choose it.
//!
//! Gossip validation:
//! <https://github.com/ethereum/consensus-specs/blob/master/specs/gloas/p2p-interface.md#new-execution_payload_bid>
//! Bid construction and broadcast timing:
//! <https://github.com/ethereum/consensus-specs/blob/master/specs/gloas/builder.md#constructing-the-signedexecutionpayloadbid>

use std::{net::SocketAddr, task::Poll, time::Duration};

use alloy_primitives::B256;
use bytes::Bytes;
use helix_common::{
    ForkKey, GloasP2pBidsConfig, beacon::MultiBeaconClient, chain_info::ChainInfo,
    http::client::PendingResponse, metrics::GLOAS_P2P_BIDS, utils::utcnow_ms,
};
use helix_types::{ForkName, Slot};
use rustc_hash::FxHashMap;
use tracing::{error, info, warn};

use crate::auctioneer::{
    GloasBuilderIdentity, bid_adjustor::BidAdjustor, context::Context, types::GloasPayload,
};

/// Gossip ignores a bid received before the previous slot's payload attestation deadline, and
/// the builder balance allows only a few bids per slot and parent: this keeps clock skew between
/// us and the network from spending one of them on a bid that is ignored.
const OPEN_MARGIN_MS: u64 = 100;
/// `get_builder_bid_limit`: nodes forward one bid per whole ETH of builder balance, per slot
/// and parent.
const GWEI_PER_ETH: u64 = 1_000_000_000;
/// How often the auctioneer loop looks for a better bid to gossip.
const CHECK_INTERVAL_MS: u64 = 5;
/// Gossiped block hashes are kept this many bid slots, as the block naming one arrives after
/// the auction has moved on.
const KEEP_GOSSIPED_SLOTS: u64 = 3;

/// When bids for a slot are gossiped, in unix milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    open_ms: u64,
    close_ms: u64,
}

impl Window {
    /// From the previous slot's payload attestation deadline, before which gossip ignores a
    /// bid, to `grace_ms` after the slot starts, by when its proposer has normally chosen.
    pub fn for_slot(chain_info: &ChainInfo, slot: Slot, grace_ms: u64) -> Option<Self> {
        let previous = Slot::new(slot.as_u64().checked_sub(1)?);
        let open = chain_info.slot_start(previous) + chain_info.spec.get_payload_attestation_due();
        let close = chain_info.slot_start(slot) + Duration::from_millis(grace_ms);
        Some(Self {
            open_ms: open.as_millis() as u64 + OPEN_MARGIN_MS,
            close_ms: close.as_millis() as u64,
        })
    }

    fn contains(&self, now_ms: u64) -> bool {
        (self.open_ms..=self.close_ms).contains(&now_ms)
    }
}

/// Why a bid is not gossiped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    OutsideWindow,
    /// Consensus rejects a gossiped bid with a non-zero `execution_payment`.
    Trusted,
    /// Gossip forwards only a bid above the best it has seen for the slot and parent.
    NotHigher,
    TooSoon,
    /// Nodes ignore our bids past `get_builder_bid_limit` for the slot and parent.
    BidLimit,
    /// `can_builder_cover_bid`, less our own pending payments.
    NotCovered,
}

/// What we have gossiped for one parent of the bid slot.
#[derive(Clone, Copy, Debug, Default)]
struct Gossiped {
    value_gwei: u64,
    at_ms: u64,
    /// Bids the network may have counted against our bid limit.
    count: u64,
}

/// A signed bid ready to gossip, from a trustless entry.
pub struct GossipBid {
    pub signed: Bytes,
    pub block_hash: B256,
    pub value_gwei: u64,
}

impl GossipBid {
    /// The bid a proposer calling us would be served for `entry`, signed the same way. `None`
    /// for a trusted entry, which gossip cannot carry, or while our builder index is unknown.
    pub fn from_entry(
        entry: &GloasPayload,
        identity: &GloasBuilderIdentity,
        chain_info: &ChainInfo,
    ) -> Option<Self> {
        if entry.trustless_value_gwei == 0 {
            return None;
        }
        let signed = identity.sign_bid(&entry.bid, chain_info).ok()?;
        Some(Self {
            signed: signed.into(),
            block_hash: entry.submission.bid_trace().block_hash,
            value_gwei: entry.trustless_value_gwei,
        })
    }
}

/// One bid out to every beacon node.
struct InFlight {
    slot: Slot,
    fork: ForkKey,
    block_hash: B256,
    value_gwei: u64,
    responses: Vec<PendingResponse>,
    accepted: bool,
}

pub struct P2pBids {
    config: GloasP2pBidsConfig,
    slot: Slot,
    window: Option<Window>,
    next_check_ms: u64,
    by_fork: FxHashMap<ForkKey, Gossiped>,
    gossiped: FxHashMap<B256, Slot>,
    in_flight: Vec<InFlight>,
}

impl P2pBids {
    pub fn new(config: GloasP2pBidsConfig) -> Self {
        Self {
            config,
            slot: Slot::new(0),
            window: None,
            next_check_ms: 0,
            by_fork: FxHashMap::default(),
            gossiped: FxHashMap::default(),
            in_flight: Vec::new(),
        }
    }

    pub fn on_new_slot(&mut self, bid_slot: Slot, chain_info: &ChainInfo) {
        if !self.config.enabled {
            return;
        }
        self.slot = bid_slot;
        self.window = (chain_info.fork_at_slot(bid_slot) == ForkName::Gloas)
            .then(|| Window::for_slot(chain_info, bid_slot, self.config.grace_after_slot_start_ms))
            .flatten();
        self.by_fork.clear();
        self.gossiped.retain(|_, slot| slot.as_u64() + KEEP_GOSSIPED_SLOTS > bid_slot.as_u64());
    }

    /// Whether to look for a bid to gossip now. Cheap, as the auctioneer loop calls it on
    /// every turn.
    fn due(&mut self, now_ms: u64) -> bool {
        if !self.config.enabled || now_ms < self.next_check_ms {
            return false;
        }
        self.next_check_ms = now_ms + CHECK_INTERVAL_MS;
        self.window.is_some_and(|window| window.contains(now_ms))
    }

    /// Whether to gossip a bid of `value_gwei` for `fork` (0 for a trusted bid). `room_gwei` is
    /// what our builder balance can still cover, `bid_limit` how many bids the network forwards
    /// from us per slot and parent.
    pub fn decide(
        &self,
        fork: &ForkKey,
        value_gwei: u64,
        now_ms: u64,
        room_gwei: u64,
        bid_limit: u64,
    ) -> Result<(), Skip> {
        if !self.window.is_some_and(|window| window.contains(now_ms)) {
            return Err(Skip::OutsideWindow);
        }
        if value_gwei == 0 {
            return Err(Skip::Trusted);
        }
        let gossiped = self.by_fork.get(fork).copied().unwrap_or_default();
        if value_gwei <= gossiped.value_gwei {
            return Err(Skip::NotHigher);
        }
        if gossiped.count > 0 && now_ms < gossiped.at_ms + self.config.min_interval_ms {
            return Err(Skip::TooSoon);
        }
        if gossiped.count >= bid_limit {
            return Err(Skip::BidLimit);
        }
        if value_gwei > room_gwei {
            return Err(Skip::NotCovered);
        }
        Ok(())
    }

    fn record(&mut self, fork: ForkKey, bid: &GossipBid, now_ms: u64) {
        let gossiped = self.by_fork.entry(fork).or_default();
        gossiped.value_gwei = bid.value_gwei;
        gossiped.at_ms = now_ms;
        gossiped.count += 1;
        self.gossiped.insert(bid.block_hash, self.slot);
    }

    /// Every node refused the bid, so none counted it against our bid limit. Its value stays
    /// recorded: only a higher bid is gossiped next.
    fn refused(&mut self, slot: Slot, fork: &ForkKey) {
        if slot != self.slot {
            return;
        }
        if let Some(gossiped) = self.by_fork.get_mut(fork) {
            gossiped.count = gossiped.count.saturating_sub(1);
        }
    }

    /// Whether we gossiped a bid for this block hash.
    pub fn gossiped(&self, block_hash: &B256) -> bool {
        self.gossiped.contains_key(block_hash)
    }
}

impl<B: BidAdjustor> Context<B> {
    /// Gossips the best bid of each parent the auction is sorting for, when it is trustless,
    /// covered by our builder balance and above what we last gossiped for that parent.
    ///
    /// A trustless bid is sorted only after its simulation passed (see `submit_block`), so
    /// `best_gloas_bid` never names an unsimulated one. The entry stays in `gloas_payloads`
    /// like any served bid, which is where the reveal finds it.
    pub(super) fn publish_p2p_bids(
        &mut self,
        bid_slot: Slot,
        forks: impl Iterator<Item = ForkKey>,
    ) {
        let now_ms = utcnow_ms();
        if bid_slot != self.p2p_bids.slot || !self.p2p_bids.due(now_ms) {
            return;
        }
        let room_gwei = self
            .config
            .gloas_trustless
            .as_ref()
            .map_or(0, |trustless| trustless.max_value_gwei)
            .min(self.trustless_room_gwei());
        let bid_limit = self.gloas_builder_identity.balance_gwei() / GWEI_PER_ETH;

        for fork in forks {
            let Some(entry) = self.best_gloas_bid(&fork) else { continue };
            if self
                .p2p_bids
                .decide(&fork, entry.trustless_value_gwei, now_ms, room_gwei, bid_limit)
                .is_err()
            {
                continue;
            }
            let Some(bid) =
                GossipBid::from_entry(entry, &self.gloas_builder_identity, &self.chain_info)
            else {
                continue;
            };
            let responses = send_to_beacon_nodes(&self.beacon_client, &self.beacon_addrs, &bid);
            if responses.is_empty() {
                GLOAS_P2P_BIDS.with_label_values(&["failed"]).inc();
                error!(slot = %bid_slot, block_hash = %bid.block_hash, "no beacon node to gossip our bid through");
                continue;
            }
            GLOAS_P2P_BIDS.with_label_values(&["published"]).inc();
            info!(
                slot = %bid_slot,
                block_hash = %bid.block_hash,
                value_gwei = bid.value_gwei,
                parent_hash = %fork.parent_hash,
                parent_root = %fork.parent_root,
                "gossiping our trustless bid"
            );
            self.p2p_bids.record(fork, &bid, now_ms);
            self.p2p_bids.in_flight.push(InFlight {
                slot: bid_slot,
                fork,
                block_hash: bid.block_hash,
                value_gwei: bid.value_gwei,
                responses,
                accepted: false,
            });
        }
    }

    pub fn poll_p2p_bids(&mut self) {
        let p2p_bids = &mut self.p2p_bids;
        if p2p_bids.in_flight.is_empty() {
            return;
        }
        let mut refused = Vec::new();
        p2p_bids.in_flight.retain_mut(|bid| {
            bid.responses.retain_mut(|response| {
                let Poll::Ready(res) = response.poll_bytes() else { return true };
                match res {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        GLOAS_P2P_BIDS.with_label_values(&["accepted"]).inc();
                        bid.accepted = true;
                    }
                    Ok((status, body)) => {
                        GLOAS_P2P_BIDS.with_label_values(&["rejected"]).inc();
                        warn!(
                            slot = %bid.slot,
                            block_hash = %bid.block_hash,
                            value_gwei = bid.value_gwei,
                            status,
                            body = %String::from_utf8_lossy(&body),
                            "beacon node refused our gossiped bid"
                        );
                    }
                    Err(err) => {
                        GLOAS_P2P_BIDS.with_label_values(&["failed"]).inc();
                        warn!(slot = %bid.slot, block_hash = %bid.block_hash, %err, "could not gossip our bid");
                    }
                }
                false
            });
            if !bid.responses.is_empty() {
                return true;
            }
            if !bid.accepted {
                refused.push((bid.slot, bid.fork));
            }
            false
        });
        for (slot, fork) in refused {
            p2p_bids.refused(slot, &fork);
        }
    }
}

fn send_to_beacon_nodes(
    beacon_client: &MultiBeaconClient,
    beacon_addrs: &[Option<SocketAddr>],
    bid: &GossipBid,
) -> Vec<PendingResponse> {
    let mut responses = Vec::with_capacity(beacon_addrs.len());
    for (client, addr) in beacon_client.beacon_clients.iter().zip(beacon_addrs) {
        let Some(addr) = *addr else { continue };
        match client.send_execution_payload_bid(addr, bid.signed.clone(), ForkName::Gloas) {
            Ok(pending) => responses.push(pending),
            Err(err) => warn!(%err, endpoint = client.endpoint(), "could not send our bid"),
        }
    }
    responses
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::Arc;

    use alloy_primitives::Address;
    use helix_types::{
        BidTrace, ExecutionBlockHash, ExecutionPayloadGloas, GloasBidSubmission, GloasBidTrace,
        SignedBidSubmissionGloas, SignedExecutionPayloadBid, TestRandomSeed,
    };
    use ssz::Decode;

    use super::*;

    const SLOT: u64 = 100;
    const ROOM: u64 = u64::MAX;
    const LIMIT: u64 = 10;

    fn chain_info() -> ChainInfo {
        ChainInfo::default()
    }

    fn fork(byte: u8) -> ForkKey {
        ForkKey { parent_hash: B256::repeat_byte(byte), parent_root: B256::repeat_byte(byte) }
    }

    fn enabled() -> GloasP2pBidsConfig {
        GloasP2pBidsConfig { enabled: true, ..Default::default() }
    }

    /// A publisher for `SLOT` whose window is open from `0`.
    fn open_publisher(config: GloasP2pBidsConfig) -> P2pBids {
        let mut bids = P2pBids::new(config);
        bids.slot = Slot::new(SLOT);
        bids.window = Some(Window { open_ms: 0, close_ms: u64::MAX });
        bids
    }

    fn gossip(bids: &mut P2pBids, fork: ForkKey, value_gwei: u64, now_ms: u64) {
        let bid =
            GossipBid { signed: Bytes::new(), block_hash: B256::repeat_byte(0xbb), value_gwei };
        bids.record(fork, &bid, now_ms);
    }

    #[test]
    fn the_window_opens_at_the_previous_slots_payload_attestation_deadline() {
        let chain_info = chain_info();
        let window = Window::for_slot(&chain_info, Slot::new(SLOT), 500).unwrap();
        let slot_start_ms = chain_info.slot_start(Slot::new(SLOT)).as_millis() as u64;
        let previous_start_ms = chain_info.slot_start(Slot::new(SLOT - 1)).as_millis() as u64;
        let due_ms = chain_info.spec.get_payload_attestation_due().as_millis() as u64;

        assert_eq!(due_ms, 9_000, "PAYLOAD_ATTESTATION_DUE_BPS is 75% of a 12s slot");
        assert_eq!(window.open_ms, previous_start_ms + due_ms + OPEN_MARGIN_MS);
        assert_eq!(window.close_ms, slot_start_ms + 500);
        assert!(!window.contains(previous_start_ms + due_ms - 1), "gossip ignores it this early");
        assert!(window.contains(slot_start_ms));
        assert!(!window.contains(slot_start_ms + 501), "its proposer has chosen by now");
        assert!(Window::for_slot(&chain_info, Slot::new(0), 500).is_none());
    }

    #[test]
    fn nothing_is_gossiped_outside_the_window_or_when_disabled() {
        let mut bids = P2pBids::new(GloasP2pBidsConfig::default());
        bids.on_new_slot(Slot::new(SLOT), &chain_info());
        assert!(bids.window.is_none(), "off by default");
        assert!(!bids.due(u64::MAX));

        let mut bids = open_publisher(enabled());
        bids.window = Some(Window { open_ms: 1_000, close_ms: 2_000 });
        assert_eq!(bids.decide(&fork(1), 5, 999, ROOM, LIMIT), Err(Skip::OutsideWindow));
        assert_eq!(bids.decide(&fork(1), 5, 1_000, ROOM, LIMIT), Ok(()));
        assert_eq!(bids.decide(&fork(1), 5, 2_001, ROOM, LIMIT), Err(Skip::OutsideWindow));
    }

    #[test]
    fn a_trusted_bid_is_never_gossiped() {
        let bids = open_publisher(enabled());
        assert_eq!(bids.decide(&fork(1), 0, 10, ROOM, LIMIT), Err(Skip::Trusted));
    }

    #[test]
    fn only_a_higher_value_is_gossiped_again() {
        let mut bids = open_publisher(enabled());
        gossip(&mut bids, fork(1), 5, 0);

        assert_eq!(bids.decide(&fork(1), 5, 1_000, ROOM, LIMIT), Err(Skip::NotHigher));
        assert_eq!(bids.decide(&fork(1), 4, 1_000, ROOM, LIMIT), Err(Skip::NotHigher));
        assert_eq!(bids.decide(&fork(1), 6, 1_000, ROOM, LIMIT), Ok(()));
        assert_eq!(bids.decide(&fork(2), 1, 0, ROOM, LIMIT), Ok(()), "each parent on its own");
    }

    #[test]
    fn a_higher_value_waits_for_the_minimum_interval() {
        let mut bids = open_publisher(enabled());
        gossip(&mut bids, fork(1), 5, 1_000);

        assert_eq!(bids.decide(&fork(1), 6, 1_249, ROOM, LIMIT), Err(Skip::TooSoon));
        assert_eq!(bids.decide(&fork(1), 6, 1_250, ROOM, LIMIT), Ok(()));
    }

    #[test]
    fn the_bid_limit_caps_bids_per_slot_and_parent() {
        let mut bids = open_publisher(enabled());
        assert_eq!(bids.decide(&fork(1), 5, 0, ROOM, 0), Err(Skip::BidLimit), "no balance read");

        gossip(&mut bids, fork(1), 5, 0);
        gossip(&mut bids, fork(1), 6, 0);
        assert_eq!(bids.decide(&fork(1), 7, 1_000, ROOM, 2), Err(Skip::BidLimit));
        assert_eq!(bids.decide(&fork(1), 7, 1_000, ROOM, 3), Ok(()));
    }

    #[test]
    fn a_bid_refused_by_every_node_gives_its_place_back() {
        let mut bids = open_publisher(enabled());
        gossip(&mut bids, fork(1), 5, 0);
        assert_eq!(bids.decide(&fork(1), 6, 1_000, ROOM, 1), Err(Skip::BidLimit));

        bids.refused(Slot::new(SLOT - 1), &fork(1));
        assert_eq!(bids.decide(&fork(1), 6, 1_000, ROOM, 1), Err(Skip::BidLimit), "older slot");

        bids.refused(Slot::new(SLOT), &fork(1));
        assert_eq!(bids.decide(&fork(1), 6, 1_000, ROOM, 1), Ok(()));
        assert_eq!(bids.decide(&fork(1), 5, 1_000, ROOM, 1), Err(Skip::NotHigher), "no retry");
    }

    #[test]
    fn a_bid_our_balance_cannot_cover_is_not_gossiped() {
        let bids = open_publisher(enabled());
        assert_eq!(bids.decide(&fork(1), 11, 0, 10, LIMIT), Err(Skip::NotCovered));
        assert_eq!(bids.decide(&fork(1), 10, 0, 10, LIMIT), Ok(()));
    }

    #[test]
    fn a_new_slot_starts_clean_but_remembers_recent_gossiped_hashes() {
        let chain_info = chain_info();
        let mut bids = P2pBids::new(enabled());
        bids.slot = Slot::new(SLOT);
        let hash = B256::repeat_byte(0xbb);
        gossip(&mut bids, fork(1), 5, 0);

        bids.on_new_slot(Slot::new(SLOT + 1), &chain_info);
        assert!(bids.by_fork.is_empty());
        assert!(bids.gossiped(&hash), "the block naming it arrives after the auction moved on");

        bids.on_new_slot(Slot::new(SLOT + KEEP_GOSSIPED_SLOTS), &chain_info);
        assert!(!bids.gossiped(&hash));
    }

    pub(in crate::auctioneer) fn trustless_entry(
        block_hash: B256,
        value_gwei: u64,
        fee_recipient: Address,
    ) -> GloasPayload {
        let mut payload = ExecutionPayloadGloas::default();
        payload.block_hash = ExecutionBlockHash(block_hash);
        payload.parent_hash = ExecutionBlockHash(B256::repeat_byte(0x11));
        payload.slot_number = Slot::new(SLOT);
        let mut trace = BidTrace::test_random();
        trace.block_hash = block_hash;
        trace.value =
            alloy_primitives::U256::from(value_gwei) * alloy_primitives::U256::from(GWEI_PER_ETH);
        let submission = SignedBidSubmissionGloas {
            message: GloasBidTrace { trace, parent_block_root: B256::repeat_byte(0x22) },
            execution_payload: Arc::new(payload),
            blobs_bundle: Default::default(),
            execution_requests: Default::default(),
            signature: Default::default(),
        };
        let submission =
            GloasBidSubmission::from_ssz_bytes(ssz::Encode::as_ssz_bytes(&submission).into())
                .unwrap();
        GloasPayload::new(submission, fee_recipient, 0, true)
    }

    pub(in crate::auctioneer) fn identity(builder_index: u64) -> GloasBuilderIdentity {
        helix_common::utils::install_default_crypto_provider();
        let identity = GloasBuilderIdentity::new(helix_types::BlsKeypair::random());
        identity.set_builder_index(Some(builder_index));
        identity
    }

    #[test]
    fn the_gossiped_bid_is_the_served_trustless_bid() {
        let chain_info = chain_info();
        let fee_recipient = Address::repeat_byte(0x44);
        let entry = trustless_entry(B256::repeat_byte(0x99), 42, fee_recipient);
        let identity = identity(35);

        let bid = GossipBid::from_entry(&entry, &identity, &chain_info).unwrap();
        let served = identity.sign_bid(&entry.bid, &chain_info).unwrap();
        assert_eq!(
            bid.signed.as_ref(),
            served.as_slice(),
            "byte for byte what a proposer is served"
        );

        let signed = SignedExecutionPayloadBid::from_ssz_bytes(&bid.signed).unwrap();
        assert_eq!(signed.message.execution_payment, 0, "gossip rejects anything else");
        assert_eq!(signed.message.value, 42);
        assert_eq!(bid.value_gwei, 42);
        assert_eq!(signed.message.builder_index, 35);
        assert_eq!(signed.message.fee_recipient, fee_recipient, "the proposer's preference");
        assert_eq!(signed.message.block_hash.0, bid.block_hash);
        assert_ne!(signed.message.block_hash, signed.message.parent_block_hash);
    }

    #[test]
    fn a_trusted_entry_or_an_unknown_builder_index_gives_no_bid() {
        let chain_info = chain_info();
        let trustless = trustless_entry(B256::repeat_byte(0x99), 42, Address::repeat_byte(0x44));
        let trusted =
            GloasPayload::new(trustless.submission.clone(), trustless.fee_recipient, 0, false);

        assert!(GossipBid::from_entry(&trusted, &identity(35), &chain_info).is_none());

        let unresolved = identity(35);
        unresolved.set_builder_index(None);
        assert!(GossipBid::from_entry(&trustless, &unresolved, &chain_info).is_none());
    }
}

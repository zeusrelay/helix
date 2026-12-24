use std::{ops::Deref, sync::Arc};

use alloy_primitives::{B256, Bytes};
use helix_types::{BlsPublicKeyBytes, Slot};
use parking_lot::RwLock;
use rustc_hash::FxHashMap;
use tracing::{error, info};

use crate::{
    api::builder_api::{BuilderGetValidatorsResponse, BuilderGetValidatorsResponseEntry},
    beacon::types::PayloadAttributes,
    chain_info::ChainInfo,
};

/// Payload for a new payload attribute event sent to subscribers.
#[derive(Clone, Debug, Default)]
pub struct PayloadAttributesUpdate {
    pub slot: Slot,
    pub parent_hash: B256,
    pub withdrawals_root: B256,
    pub payload_attributes: PayloadAttributes,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ForkKey {
    pub parent_hash: B256,
    pub parent_root: B256,
}

impl PayloadAttributesUpdate {
    pub fn parent_root(&self) -> B256 {
        self.payload_attributes.parent_beacon_block_root.unwrap_or_default()
    }

    pub fn fork(&self) -> ForkKey {
        ForkKey { parent_hash: self.parent_hash, parent_root: self.parent_root() }
    }
}

impl Deref for PayloadAttributesUpdate {
    type Target = PayloadAttributes;

    fn deref(&self) -> &Self::Target {
        &self.payload_attributes
    }
}

/// Payload for head event updates sent to subscribers.
#[derive(Clone, Debug, Default)]
pub struct SlotDuties {
    pub slot: Slot,
    pub next_duty: Option<BuilderGetValidatorsResponseEntry>,
    pub new_duties: Option<Vec<BuilderGetValidatorsResponseEntry>>,
}

#[derive(Default)]
struct ProposerDuties {
    entries: Vec<BuilderGetValidatorsResponse>,
    max_execution_payments: FxHashMap<(BlsPublicKeyBytes, u64), u64>,
    /// Stands in for a proposer that sent none, see `GloasP2pBidsConfig`. Holds from the first
    /// Gloas slot: before it a builder that reads a limit would not pay the proposer.
    default_max_execution_payment: Option<u64>,
    first_gloas_slot: Slot,
}

impl ProposerDuties {
    fn serialize(&mut self) -> Option<Bytes> {
        for entry in &mut self.entries {
            entry.preferences.max_execution_payment = self
                .max_execution_payments
                .get(&(entry.entry.message.pubkey, entry.slot.as_u64()))
                .copied()
                .or(self
                    .default_max_execution_payment
                    .filter(|_| entry.slot >= self.first_gloas_slot));
        }
        match serde_json::to_vec(&self.entries) {
            Ok(duty_bytes) => Some(Bytes::from(duty_bytes)),
            Err(err) => {
                error!(%err, "failed to serialize proposer duties to JSON");
                None
            }
        }
    }
}

/// All information that is refreshed every slot. Thread-safe and cheaply cloneable.
#[derive(Clone)]
pub struct CurrentSlotInfo {
    curr_slot_info: Arc<RwLock<(u64, Option<BuilderGetValidatorsResponseEntry>)>>,
    proposer_duties: Arc<RwLock<ProposerDuties>>,
    proposer_duties_response: Arc<RwLock<Option<Bytes>>>,
    payload_attributes: Arc<RwLock<FxHashMap<(B256, Slot), PayloadAttributesUpdate>>>,
}

impl Default for CurrentSlotInfo {
    fn default() -> Self {
        Self::new()
    }
}

impl CurrentSlotInfo {
    pub fn new() -> Self {
        Self {
            curr_slot_info: Arc::new(RwLock::new((0, None))),
            proposer_duties: Arc::new(RwLock::new(ProposerDuties::default())),
            proposer_duties_response: Arc::new(RwLock::new(None)),
            payload_attributes: Arc::new(RwLock::new(FxHashMap::default())),
        }
    }

    pub fn head_slot(&self) -> Slot {
        self.curr_slot_info.read().0.into()
    }

    pub fn slot_info(&self) -> (Slot, Option<BuilderGetValidatorsResponseEntry>) {
        let (slot, resp) = self.curr_slot_info.read().clone();
        (slot.into(), resp)
    }

    pub fn proposer_duties_response(&self) -> Option<Bytes> {
        self.proposer_duties_response.read().clone()
    }

    pub fn payload_attributes(
        &self,
        parent_hash: B256,
        slot: Slot,
    ) -> Option<PayloadAttributesUpdate> {
        self.payload_attributes.read().get(&(parent_hash, slot)).cloned()
    }

    pub fn handle_new_slot(&self, slot_update: SlotDuties, chain_info: &ChainInfo) {
        let epoch = slot_update.slot.epoch(chain_info.slots_per_epoch());

        info!(
            %epoch,
            slot_head = %slot_update.slot,
            slot_start_next_epoch = %(epoch + 1).start_slot(chain_info.slots_per_epoch()),
            next_proposer_duty = ?slot_update.next_duty,
            "updated head slot",
        );

        *self.curr_slot_info.write() = (slot_update.slot.as_u64(), slot_update.next_duty);

        let mut duties = self.proposer_duties.write();
        duties.max_execution_payments.retain(|(_, slot), _| *slot > slot_update.slot.as_u64());
        if let Some(new_duties) = slot_update.new_duties {
            duties.entries = new_duties.into_iter().map(|duty| duty.into()).collect();
            *self.proposer_duties_response.write() = duties.serialize();
        }
    }

    pub fn set_max_execution_payment(
        &self,
        proposer_pubkey: BlsPublicKeyBytes,
        slot: u64,
        max: u64,
    ) {
        let mut duties = self.proposer_duties.write();
        duties.max_execution_payments.insert((proposer_pubkey, slot), max);
        *self.proposer_duties_response.write() = duties.serialize();
    }

    /// Builders must see the `max_execution_payment` the auctioneer bids against. Set before
    /// the first duties arrive, which is when the response is first written.
    pub fn set_default_max_execution_payment(&self, max: Option<u64>, first_gloas_slot: Slot) {
        let mut duties = self.proposer_duties.write();
        duties.default_max_execution_payment = max;
        duties.first_gloas_slot = first_gloas_slot;
    }

    pub fn handle_new_payload_attributes(&self, payload_attributes: PayloadAttributesUpdate) {
        let head_slot = self.head_slot().as_u64();

        if payload_attributes.slot <= head_slot {
            return;
        }

        info!(
            slot = %payload_attributes.slot,
            randao = ?payload_attributes.payload_attributes.prev_randao,
            timestamp = payload_attributes.payload_attributes.timestamp,
            "updated payload attributes",
        );

        let payload_attributes_key = &(payload_attributes.parent_hash, payload_attributes.slot);
        let mut all_payload_attributes = self.payload_attributes.write();
        if all_payload_attributes.contains_key(payload_attributes_key) {
            return;
        }

        all_payload_attributes.retain(|_, value| value.slot >= head_slot);
        all_payload_attributes.insert(*payload_attributes_key, payload_attributes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn duty(slot: u64, byte: u8) -> BuilderGetValidatorsResponseEntry {
        let mut duty =
            BuilderGetValidatorsResponseEntry { slot: Slot::new(slot), ..Default::default() };
        duty.entry.registration.message.pubkey = BlsPublicKeyBytes::repeat_byte(byte);
        duty
    }

    fn served_max_execution_payments(info: &CurrentSlotInfo) -> Vec<Option<u64>> {
        let body = info.proposer_duties_response().expect("duties are served");
        let served: Vec<BuilderGetValidatorsResponse> = serde_json::from_slice(&body).unwrap();
        served.iter().map(|entry| entry.preferences.max_execution_payment).collect()
    }

    fn with_duties(default: Option<u64>) -> CurrentSlotInfo {
        with_duties_and_fork(default, 0)
    }

    fn with_duties_and_fork(default: Option<u64>, first_gloas_slot: u64) -> CurrentSlotInfo {
        let info = CurrentSlotInfo::new();
        info.set_default_max_execution_payment(default, Slot::new(first_gloas_slot));
        info.handle_new_slot(
            SlotDuties {
                slot: Slot::new(100),
                next_duty: None,
                new_duties: Some(vec![duty(101, 1), duty(102, 2)]),
            },
            &ChainInfo::default(),
        );
        info
    }

    #[test]
    fn a_proposer_without_preferences_shows_none_unless_a_default_stands_in() {
        let info = with_duties(None);
        assert_eq!(served_max_execution_payments(&info), vec![None, None]);

        let info = with_duties(Some(0));
        assert_eq!(served_max_execution_payments(&info), vec![Some(0), Some(0)]);
    }

    #[test]
    fn the_default_starts_at_the_first_gloas_slot() {
        let info = with_duties_and_fork(Some(0), 102);
        assert_eq!(served_max_execution_payments(&info), vec![None, Some(0)]);
    }

    #[test]
    fn a_proposers_own_max_execution_payment_beats_the_default() {
        let info = with_duties(Some(0));
        info.set_max_execution_payment(BlsPublicKeyBytes::repeat_byte(2), 102, 7);
        assert_eq!(served_max_execution_payments(&info), vec![Some(0), Some(7)]);
    }
}

use std::{sync::Arc, time::Duration};

use axum::{Extension, extract::Path, http::HeaderMap};
use helix_common::{
    api::proposer_api::ProposerPubkeyParams, chain_info::ChainInfo, decoder::Encoding,
    utils::extract_request_id,
};
use helix_types::{BlsPublicKeyBytes, BuilderPreferencesRequest, Slot};
use hyper::StatusCode;
use ssz::Decode;
use tracing::{info, warn};

use super::{ProposerApi, request_auth::verify_request_auth};
use crate::api::{Api, proposer::error::ProposerApiError};

/// How long a preference for the next epoch waits for the duty schedule. Proposers send theirs
/// right at the epoch start, while the beacon node takes 1.7 to 2.6 s to serve the new duties
/// (359 Hoodi epochs), and some validator clients never resend after a rejection. MEV-Boost
/// drops the request after 3 s.
const SCHEDULE_WAIT: Duration = Duration::from_millis(2_700);
const SCHEDULE_POLL: Duration = Duration::from_millis(25);

/// Proposer scheduled for `slot`. A Gloas slot ahead of the clock, up to the end of the next
/// epoch, waits up to `max_wait` for the schedule to cover it; any other slot answers at once.
async fn scheduled_proposer(
    chain_info: &ChainInfo,
    slot: Slot,
    max_wait: Duration,
    lookup: impl Fn(Slot) -> Option<BlsPublicKeyBytes>,
) -> Option<BlsPublicKeyBytes> {
    let scheduled = lookup(slot);
    let current = chain_info.current_slot();
    let slots_per_epoch = chain_info.slots_per_epoch();
    if scheduled.is_some() ||
        slot <= current ||
        slot.epoch(slots_per_epoch) > current.epoch(slots_per_epoch) + 1 ||
        !chain_info.fork_at_slot(slot).gloas_enabled()
    {
        return scheduled;
    }

    let deadline = tokio::time::Instant::now() + max_wait;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(SCHEDULE_POLL).await;
        if let Some(pubkey) = lookup(slot) {
            return Some(pubkey);
        }
    }
    None
}

/// Admits a preference only for a Gloas slot whose scheduled proposer is `proposer_pubkey`.
/// The request is signed by the path pubkey, so without the schedule anyone could sign with a
/// fresh key and store entries for any (pubkey, slot); with it the store holds at most one
/// entry per slot of the duty lookahead. The fork comes from the relay's own spec, not the
/// client's `Eth-Consensus-Version` header.
fn check_scheduled_proposer(
    chain_info: &ChainInfo,
    scheduled: Option<BlsPublicKeyBytes>,
    head_slot: Slot,
    proposer_pubkey: &BlsPublicKeyBytes,
    slot: Slot,
) -> Result<(), ProposerApiError> {
    if !chain_info.fork_at_slot(slot).gloas_enabled() {
        return Err(ProposerApiError::InvalidFork);
    }
    match scheduled {
        Some(expected) if expected == *proposer_pubkey => Ok(()),
        Some(expected) => {
            Err(ProposerApiError::UnexpectedProposerPubkey { expected, actual: *proposer_pubkey })
        }
        None if slot <= head_slot => {
            Err(ProposerApiError::RequestForPastSlot { request_slot: slot, head_slot })
        }
        None => Err(ProposerApiError::SlotTooNew),
    }
}

impl<A: Api> ProposerApi<A> {
    /// Accepts a proposer's Gloas (ePBS) `BuilderPreferencesRequest`, per
    /// <https://github.com/ethereum/builder-specs/blob/main/specs/gloas/builder.md#builder-preferences>.
    #[tracing::instrument(skip_all, err(level = tracing::Level::TRACE), fields(id =% extract_request_id(&headers)))]
    pub async fn submit_builder_preferences(
        Extension(proposer_api): Extension<Arc<ProposerApi<A>>>,
        headers: HeaderMap,
        Path(params): Path<ProposerPubkeyParams>,
        body: bytes::Bytes,
    ) -> Result<StatusCode, ProposerApiError> {
        let request: BuilderPreferencesRequest = match Encoding::from_content_type(&headers) {
            Encoding::Json => serde_json::from_slice(&body)?,
            Encoding::Ssz => BuilderPreferencesRequest::from_ssz_bytes(&body)?,
        };

        let slot = Slot::new(request.auth.message.slot);
        let scheduled = scheduled_proposer(&proposer_api.chain_info, slot, SCHEDULE_WAIT, |slot| {
            proposer_api.local_cache.proposer_pubkey(slot)
        })
        .await;
        check_scheduled_proposer(
            &proposer_api.chain_info,
            scheduled,
            proposer_api.curr_slot_info.head_slot(),
            &params.proposer_pubkey,
            slot,
        )?;
        let delegated = verify_request_auth(
            &request.auth,
            &proposer_api.relay_config.request_auth_data,
            proposer_api.chain_info.request_auth_domain,
            || proposer_api.local_cache.proposer_key(slot, &params.proposer_pubkey),
        )?;

        let (auth_slot, auth_data_len, auth_data) = super::auth_summary(&request.auth);
        info!(
            proposer_pubkey = ?params.proposer_pubkey,
            slot = auth_slot,
            auth_data_len,
            %auth_data,
            delegated,
            max_execution_payment = request.preferences.max_execution_payment,
            "validated submitBuilderPreferences request"
        );

        let Ok(rx) = proposer_api.auctioneer_handle.submit_builder_preferences(
            params.proposer_pubkey,
            request.auth.message.slot,
            request.preferences.max_execution_payment,
        ) else {
            return Err(ProposerApiError::InternalServerError);
        };

        match rx.await {
            Ok(Ok(())) => {
                proposer_api.curr_slot_info.set_max_execution_payment(
                    params.proposer_pubkey,
                    request.auth.message.slot,
                    request.preferences.max_execution_payment,
                );
                Ok(StatusCode::ACCEPTED)
            }
            Ok(Err(err)) => Err(err),
            Err(err) => {
                warn!(%err, "failed to store builder preferences");
                Err(ProposerApiError::InternalServerError)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use helix_types::Epoch;

    use super::*;

    const GLOAS_EPOCH: u64 = 10;

    fn gloas_chain_info() -> ChainInfo {
        let base = ChainInfo::default();
        let mut spec = base.spec;
        spec.gloas_fork_epoch = Some(Epoch::new(GLOAS_EPOCH));
        ChainInfo::new(spec, base.genesis_validators_root, base.genesis_time_in_secs)
    }

    fn check(scheduled: Option<u8>, caller: u8, slot: u64) -> Result<(), ProposerApiError> {
        let head_slot = Slot::new(GLOAS_EPOCH * 32 + 5);
        check_scheduled_proposer(
            &gloas_chain_info(),
            scheduled.map(BlsPublicKeyBytes::repeat_byte),
            head_slot,
            &BlsPublicKeyBytes::repeat_byte(caller),
            Slot::new(slot),
        )
    }

    #[test]
    fn only_the_scheduled_proposer_of_a_gloas_slot_is_admitted() {
        let slot = GLOAS_EPOCH * 32 + 10;
        assert!(check(Some(1), 1, slot).is_ok());
        assert!(matches!(
            check(Some(1), 2, slot),
            Err(ProposerApiError::UnexpectedProposerPubkey { .. })
        ));
        assert!(matches!(check(None, 1, slot), Err(ProposerApiError::SlotTooNew)));
        assert!(matches!(
            check(None, 1, GLOAS_EPOCH * 32 + 1),
            Err(ProposerApiError::RequestForPastSlot { .. })
        ));
    }

    /// Chain whose clock reads the first slot of `GLOAS_EPOCH`.
    fn chain_info_at_gloas_start() -> ChainInfo {
        let base = gloas_chain_info();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
        let elapsed = GLOAS_EPOCH * 32 * base.seconds_per_slot();
        ChainInfo::new(base.spec, base.genesis_validators_root, now.as_secs() - elapsed)
    }

    /// Looks up `slot` against a schedule that covers it from `ready_after` on.
    async fn wait_for(slot: u64, ready_after: Option<Duration>) -> (bool, Duration) {
        let chain_info = chain_info_at_gloas_start();
        let start = std::time::Instant::now();
        let found =
            scheduled_proposer(&chain_info, Slot::new(slot), Duration::from_millis(300), |_| {
                ready_after
                    .is_some_and(|ready| start.elapsed() >= ready)
                    .then(|| BlsPublicKeyBytes::repeat_byte(1))
            })
            .await;
        (found.is_some(), start.elapsed())
    }

    #[tokio::test]
    async fn a_next_epoch_slot_waits_for_the_schedule() {
        let next_epoch = (GLOAS_EPOCH + 1) * 32;
        let (found, took) = wait_for(next_epoch + 3, Some(Duration::from_millis(100))).await;
        assert!(found && took >= Duration::from_millis(100));
        assert!(took < Duration::from_millis(300), "{took:?}");

        // The schedule never arrives: refused as before, once the wait is over.
        let (found, took) = wait_for(next_epoch + 3, None).await;
        assert!(!found && took >= Duration::from_millis(300));
    }

    #[tokio::test]
    async fn slots_the_schedule_cannot_cover_are_answered_at_once() {
        let first = GLOAS_EPOCH * 32;
        for slot in [first - 1, first, first + 64, u64::MAX] {
            let (found, took) = wait_for(slot, None).await;
            assert!(!found && took < Duration::from_millis(100), "slot {slot}: {took:?}");
        }
        let (found, took) = wait_for(first + 40, Some(Duration::ZERO)).await;
        assert!(found && took < Duration::from_millis(100), "{took:?}");
    }

    #[test]
    fn a_pre_gloas_slot_is_refused_whatever_the_schedule() {
        let slot = GLOAS_EPOCH * 32 - 1;
        assert!(matches!(check(Some(1), 1, slot), Err(ProposerApiError::InvalidFork)));
    }
}

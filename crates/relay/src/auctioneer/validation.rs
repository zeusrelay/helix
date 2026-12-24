use alloy_primitives::B256;
use flux_profiler::timed;
use helix_common::{BuilderInfo, ForkKey, PayloadAttributesUpdate, is_local_dev};
use helix_types::{BidTrace, BlockValidationError, BlsPublicKeyBytes, ForkName, Submission};

use crate::auctioneer::{
    bid_adjustor::BidAdjustor,
    context::Context,
    types::{SlotData, SubmissionData, execution_payment_gwei},
};

/// Consensus `MIN_DEPOSIT_AMOUNT`, which a builder's balance must keep above any bid.
const MIN_DEPOSIT_AMOUNT_GWEI: u64 = 1_000_000_000;
/// Four epochs, twice the two that consensus keeps a payment pending.
pub(crate) const TRUSTLESS_COMMITMENT_SLOTS: u64 = 128;

/// Whether a resubmitted block hash, stored with `stored_trustless_value_gwei` (0 when
/// trusted), would now be signed with the other payment.
pub(crate) fn payment_mode_changed(stored_trustless_value_gwei: u64, trustless_now: bool) -> bool {
    (stored_trustless_value_gwei > 0) != trustless_now
}

impl<B: BidAdjustor> Context<B> {
    /// Whether a Gloas bid is signed trustless: trustless bids are configured and the bid is
    /// above the proposer's `max_execution_payment`, compared in whole gwei as the builder does.
    /// Validation has already capped it.
    pub fn is_trustless(&self, bid_trace: &BidTrace) -> bool {
        self.config.gloas_trustless.is_some() &&
            self.max_execution_payment(&bid_trace.proposer_pubkey, bid_trace.slot)
                .is_some_and(|max| execution_payment_gwei(bid_trace.value) > max)
    }

    /// The proposer's `max_execution_payment`, else the one `gloas_p2p_bids` stands in for it in
    /// a Gloas slot. Earlier slots have no trustless bids, so no limit applies to them.
    pub fn max_execution_payment(&self, proposer: &BlsPublicKeyBytes, slot: u64) -> Option<u64> {
        self.builder_preferences
            .max_execution_payment(proposer, slot)
            .or_else(|| {
                self.config.gloas_p2p_bids.default_max_execution_payment().filter(|_| {
                    self.chain_info.fork_at_slot(slot.into()) == helix_types::ForkName::Gloas
                })
            })
    }

    /// What our balance can still back, per `can_builder_cover_bid`: the balance less
    /// `MIN_DEPOSIT_AMOUNT` and pending payments. Ours are counted for
    /// `TRUSTLESS_COMMITMENT_SLOTS` after the block whatever the balance read says, so a
    /// payment already taken off the balance can count twice, never zero times within that.
    pub fn trustless_room_gwei(&self) -> u64 {
        let now = self.bid_slot.as_u64();
        let committed: u64 = self
            .trustless_committed
            .iter()
            .filter(|(slot, _)| slot + TRUSTLESS_COMMITMENT_SLOTS > now)
            .map(|(_, gwei)| gwei)
            .sum();
        self.gloas_builder_identity
            .balance_gwei()
            .saturating_sub(MIN_DEPOSIT_AMOUNT_GWEI)
            .saturating_sub(committed)
    }

    #[timed]
    pub fn validate_submission<'a>(
        &mut self,
        submission_data: &SubmissionData,
        builder_info: &BuilderInfo,
        slot_data: &'a SlotData,
    ) -> Result<&'a PayloadAttributesUpdate, BlockValidationError> {
        let submission = &submission_data.submission;

        if submission.slot() != self.bid_slot {
            return Err(BlockValidationError::SubmissionForWrongSlot {
                expected: self.bid_slot,
                got: submission.slot(),
            });
        }

        // The previous Gloas generation counts too, since its payloads are still revealed.
        let bid_trace = submission.bid_trace();
        let trace_mismatch = if submission.fork_name() == ForkName::Gloas {
            self.gloas_payloads
                .get_for_reveal(&bid_trace.block_hash)
                .is_some_and(|stored| !stored.matches_bid_trace(bid_trace))
        } else {
            self.payloads
                .get(&bid_trace.block_hash)
                .is_some_and(|stored| !stored.matches_bid_trace(bid_trace))
        };
        if trace_mismatch {
            return Err(BlockValidationError::BidTraceMismatch { block_hash: bid_trace.block_hash });
        }

        let payload_attributes = match submission.parent_block_root() {
            Some(parent_root) => slot_data
                .payload_attributes_map
                .get(&ForkKey { parent_hash: *submission.parent_hash(), parent_root }),
            None => {
                slot_data.attrs_for_submission(submission.parent_hash(), submission.prev_randao())
            }
        };
        let Some(payload_attributes) = payload_attributes else {
            return Err(BlockValidationError::UknnownParentHash {
                submission: *submission.parent_hash(),
                have: slot_data.payload_attributes_map.keys().map(|k| k.parent_hash).collect(),
            });
        };

        // Keyed withdrawals are not on the wire, so the decoder leaves their
        // root to the hydration cache.
        let mut withdrawals_root = submission_data.withdrawals_root;
        if let helix_types::Submission::Dehydrated(ref dehydrated) = *submission {
            if !self.hydration_cache.can_hydrate(dehydrated, self.chain_info.max_blobs_per_block())
            {
                return Err(BlockValidationError::CannotHydrate);
            }
            withdrawals_root = withdrawals_root
                .or_else(|| self.hydration_cache.cached_withdrawals_root(dehydrated));
        }

        let slot = self.bid_slot.as_u64();
        self.cache.check_submission_version(
            submission.builder_pubkey(),
            slot,
            submission_data.version,
        )?;
        self.cache
            .submission_versions
            .insert(*submission.builder_pubkey(), (slot, submission_data.version));
        self.validate_submission_data(
            submission,
            submission_data.decoder_params.fork_name,
            withdrawals_root,
            slot_data,
            payload_attributes,
        )?;
        check_if_trusted_builder(builder_info, slot_data)?;

        Ok(payload_attributes)
    }

    #[timed]
    fn validate_submission_data(
        &self,
        payload: &Submission,
        decoded_fork: ForkName,
        withdrawals_root: Option<B256>,
        slot_data: &SlotData,
        payload_attributes: &PayloadAttributesUpdate,
    ) -> Result<(), BlockValidationError> {
        check_submission_fork(decoded_fork, slot_data.current_fork)?;

        // checks internal consistency of the payload
        payload.validate()?;

        if payload_attributes.timestamp != payload.timestamp() {
            return Err(BlockValidationError::IncorrectTimestamp {
                got: payload.timestamp(),
                expected: payload_attributes.timestamp,
            });
        }

        let registration = &slot_data.registration_data.entry.registration.message;
        // Local dev fabricates registrations without the real fee recipient.
        if !is_local_dev() && registration.fee_recipient != *payload.proposer_fee_recipient() {
            return Err(BlockValidationError::FeeRecipientMismatch {
                got: *payload.proposer_fee_recipient(),
                expected: registration.fee_recipient,
            });
        }

        let bid_trace = payload.bid_trace();
        if registration.pubkey != bid_trace.proposer_pubkey {
            return Err(BlockValidationError::ProposerPublicKeyMismatch {
                got: bid_trace.proposer_pubkey,
                expected: registration.pubkey,
            });
        }

        if let Some(max) =
            self.max_execution_payment(&bid_trace.proposer_pubkey, self.bid_slot.as_u64())
        {
            let got = execution_payment_gwei(bid_trace.value);
            if got > max {
                // Above the proposer's limit only a trustless bid can go, up to our cap.
                match self.config.gloas_trustless.as_ref().map(|t| t.max_value_gwei) {
                    Some(cap) => {
                        let room = cap.min(self.trustless_room_gwei());
                        if got > room {
                            return Err(BlockValidationError::ExecutionPaymentAboveMax {
                                got,
                                max: room,
                            });
                        }
                    }
                    None => return Err(BlockValidationError::ExecutionPaymentAboveMax { got, max }),
                }
            }
        }

        // The simulator answers a block hash it has seen from its cache, and a trusted block
        // pays the proposer while a trustless one pays the recovery address: a block simulated
        // under one payment must not be served under the other.
        if let Some(stored) = self.gloas_payloads.get(&bid_trace.block_hash) &&
            payment_mode_changed(stored.trustless_value_gwei, self.is_trustless(bid_trace))
        {
            return Err(BlockValidationError::PaymentModeChanged {
                block_hash: bid_trace.block_hash,
            });
        }

        if *payload.prev_randao() != payload_attributes.prev_randao {
            return Err(BlockValidationError::PrevRandaoMismatch {
                got: *payload.prev_randao(),
                expected: payload_attributes.prev_randao,
            });
        }

        if withdrawals_root != Some(payload_attributes.withdrawals_root) {
            return Err(BlockValidationError::WithdrawalsRootMismatch {
                got: withdrawals_root.unwrap_or_default(),
                expected: payload_attributes.withdrawals_root,
            });
        }

        Ok(())
    }
}

pub fn check_if_trusted_builder(
    builder_info: &BuilderInfo,
    slot_data: &SlotData,
) -> Result<(), BlockValidationError> {
    if let Some(trusted_builders) = &slot_data.registration_data.entry.preferences.trusted_builders
    {
        if trusted_builders.is_empty() {
            return Ok(());
        }

        let mut builder_ids = builder_info
            .builder_id
            .iter()
            .chain(builder_info.builder_ids.iter().flat_map(|ids| ids.iter()));

        if builder_ids.any(|id| trusted_builders.contains(id)) {
            Ok(())
        } else {
            Err(BlockValidationError::BuilderNotInProposersTrustedList {
                proposer_trusted_builders: trusted_builders.clone(),
            })
        }
    } else {
        Ok(())
    }
}

/// The decoder records the fork it decoded with; a submission shaped for another fork cannot be
/// validated against this slot.
pub(super) fn check_submission_fork(
    decoded: ForkName,
    slot_fork: ForkName,
) -> Result<(), BlockValidationError> {
    if decoded != slot_fork {
        return Err(BlockValidationError::InvalidPayloadType { fork_name: slot_fork });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use helix_common::{
        BuilderInfo, ValidatorPreferences,
        api::{
            builder_api::BuilderGetValidatorsResponseEntry, proposer_api::ValidatorRegistrationInfo,
        },
    };
    use helix_types::{BlockValidationError, ForkName};

    use crate::auctioneer::{
        types::SlotData,
        validation::{check_if_trusted_builder, check_submission_fork},
    };

    #[test]
    fn test_check_if_trusted_builder_empty_list() {
        let builder_info = BuilderInfo {
            builder_id: Some("not_trusted".to_string()),
            builder_ids: None,
            ..Default::default()
        };
        let slot_data = SlotData {
            bid_slot: Default::default(),
            registration_data: Default::default(),
            current_fork: ForkName::Fulu,
            payload_attributes_map: Default::default(),
            il: Default::default(),
        };
        assert!(check_if_trusted_builder(&builder_info, &slot_data).is_ok());
    }

    #[test]
    fn test_check_if_trusted_builder_id_in_list() {
        let builder_info = BuilderInfo {
            builder_id: Some("trusted".to_string()),
            builder_ids: None,
            ..Default::default()
        };
        let slot_data = SlotData {
            bid_slot: Default::default(),
            registration_data: BuilderGetValidatorsResponseEntry {
                entry: ValidatorRegistrationInfo {
                    preferences: ValidatorPreferences {
                        trusted_builders: Some(vec!["trusted".to_string()]),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            current_fork: ForkName::Fulu,
            payload_attributes_map: Default::default(),
            il: Default::default(),
        };

        assert!(check_if_trusted_builder(&builder_info, &slot_data).is_ok());
    }

    #[test]
    fn test_check_if_trusted_builder_ids_in_list() {
        let builder_info = BuilderInfo {
            builder_id: Some("not_trusted".to_string()),
            builder_ids: Some(vec!["trusted".to_string()]),
            ..Default::default()
        };
        let slot_data = SlotData {
            bid_slot: Default::default(),
            registration_data: BuilderGetValidatorsResponseEntry {
                entry: ValidatorRegistrationInfo {
                    preferences: ValidatorPreferences {
                        trusted_builders: Some(vec!["trusted".to_string()]),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            current_fork: ForkName::Fulu,
            payload_attributes_map: Default::default(),
            il: Default::default(),
        };

        assert!(check_if_trusted_builder(&builder_info, &slot_data).is_ok());
    }

    #[test]
    fn test_check_if_trusted_builder_not_in_list() {
        let builder_info = BuilderInfo {
            builder_id: Some("not_trusted".to_string()),
            builder_ids: None,
            ..Default::default()
        };
        let slot_data = SlotData {
            bid_slot: Default::default(),
            registration_data: BuilderGetValidatorsResponseEntry {
                entry: ValidatorRegistrationInfo {
                    preferences: ValidatorPreferences {
                        trusted_builders: Some(vec!["trusted".to_string()]),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            current_fork: ForkName::Fulu,
            payload_attributes_map: Default::default(),
            il: Default::default(),
        };

        assert!(check_if_trusted_builder(&builder_info, &slot_data).is_err());
    }

    #[test]
    fn a_gloas_submission_passes_the_fork_gate_on_a_gloas_slot() {
        assert!(
            check_submission_fork(ForkName::Gloas, ForkName::Gloas).is_ok(),
            "the decoder decoded a Gloas submission for a Gloas slot",
        );
    }

    #[test]
    fn a_submission_decoded_for_another_fork_is_refused() {
        let result = check_submission_fork(ForkName::Fulu, ForkName::Gloas);

        assert!(
            matches!(
                result,
                Err(BlockValidationError::InvalidPayloadType { fork_name: ForkName::Gloas })
            ),
            "the slot's fork is the one the submission had to match",
        );
    }
}

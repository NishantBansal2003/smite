//! Generator for the reconnection flow of an established channel.

use rand::Rng;

use super::Generator;
use crate::builder::ProgramBuilder;
use crate::{Operation, VariableType};

/// Commitment number of the next `commitment_signed` we expect after the
/// `channel_ready` exchange: neither side has signed a commitment beyond the
/// initial one, so the next is number 1.
const NEXT_COMMITMENT_NUMBER: u64 = 1;

/// Commitment number of the next `revoke_and_ack` we expect after the
/// `channel_ready` exchange: nothing has been revoked yet.
const NEXT_REVOCATION_NUMBER: u64 = 0;

/// Generates a reconnection flow over an existing channel: drop the connection
/// and dial the target again, then reestablish the channel over the new one.
///
/// The `channel_id` is reused from one already in scope rather than opened here,
/// so this stays small and `GeneratorInsertionMutator` composes it onto a
/// funding flow earlier in the program; with no channel in scope it falls back
/// to a fresh id the target does not know.
///
/// The commitment numbers describe a channel that has just become ready, the
/// position a funding flow leaves it in, so the target has no reason to fail the
/// channel and the flow reaches the state where it retransmits `channel_ready`
/// and its own `channel_reestablish`.
#[derive(Clone, Copy)]
pub struct ReconnectGenerator;

impl Generator for ReconnectGenerator {
    fn generate(&self, builder: &mut ProgramBuilder, rng: &mut impl Rng) {
        let channel_id = builder.pick_variable(VariableType::ChannelId, rng);

        // Drop the connection and dial again, which re-exchanges `init`.
        builder.append(Operation::Reconnect, &[]);

        let next_commitment_number =
            builder.append(Operation::LoadCommitmentNumber(NEXT_COMMITMENT_NUMBER), &[]);
        let next_revocation_number =
            builder.append(Operation::LoadCommitmentNumber(NEXT_REVOCATION_NUMBER), &[]);

        // `your_last_per_commitment_secret` is filled by the executor from the
        // last secret the counterparty revealed (all zeroes here, as none has
        // been), so it is not an input.
        let my_current_per_commitment_point = builder.generate_fresh(VariableType::Point, rng);

        builder.append(
            Operation::SendChannelReestablish { malformation: None },
            &[
                channel_id,
                next_commitment_number,
                next_revocation_number,
                my_current_per_commitment_point,
            ],
        );
    }
}

//! Generator for broadcasting a holder commitment transaction on-chain.

use rand::{Rng, RngExt};

use super::Generator;
use crate::builder::ProgramBuilder;
use crate::operation::CommitmentSource;
use crate::{Operation, VariableType};

/// Generates a force close that puts a holder commitment on-chain, varying
/// which commitment it broadcasts and whether it sweeps received HTLCs.
#[derive(Clone, Copy)]
pub struct BroadcastCommitmentGenerator;

impl Generator for BroadcastCommitmentGenerator {
    fn generate(&self, builder: &mut ProgramBuilder, rng: &mut impl Rng) {
        let channel_id = builder.pick_variable(VariableType::ChannelId, rng);

        // Favor the current commitment, but reach for a revoked one often enough
        // to exercise the counterparty's penalty path.
        let source = if rng.random_ratio(1, 3) {
            CommitmentSource::Revoked(rng.random_range(0..4))
        } else {
            CommitmentSource::Current
        };
        let sweep_htlcs = rng.random_ratio(1, 2);

        builder.append(
            Operation::BroadcastCommitment {
                source,
                sweep_htlcs,
            },
            &[channel_id],
        );
    }
}

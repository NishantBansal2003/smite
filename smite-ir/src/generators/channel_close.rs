//! Generator for the BOLT 2 `option_simple_close` mutual close flow.

use rand::{Rng, RngExt};

use super::Generator;
use crate::builder::ProgramBuilder;
use crate::operation::ShutdownScriptVariant;
use crate::{Operation, VariableType};

/// Satoshi range for the closing transaction fee, which the closer pays out of
/// its own output. Wide enough to cover the fee a target considers reasonable
/// for a close at the feerates `open_channel` is generated with, and far below
/// the closer's balance so its output survives the dust limit.
const CLOSING_FEE_SATOSHIS: std::ops::RangeInclusive<u64> = 200..=5_000;

/// Blocks mined after the close, enough for any target to see the closing
/// transaction confirmed.
const CLOSE_CONFIRMATIONS: std::ops::RangeInclusive<u8> = 6..=16;

/// Longest `AnySegwit` program every target accepts: LND decodes no script
/// longer than 34 bytes, the version and push opcodes taking two of them.
const MAX_ACCEPTED_ANYSEGWIT_PROGRAM_LEN: usize = 32;

/// Picks a `shutdown` script every target accepts: an empty one is invalid
/// in `shutdown`, LND rejects P2PKH, P2SH and `OP_RETURN`, and CLN rejects
/// them on an anchor channel. `OperationParamMutator` still reaches them.
fn accepted_shutdown_script(rng: &mut impl Rng) -> ShutdownScriptVariant {
    match rng.random_range(0..3) {
        0 => ShutdownScriptVariant::P2wpkh(rng.random()),
        1 => ShutdownScriptVariant::P2wsh(rng.random()),
        _ => {
            let version = rng.random_range(
                ShutdownScriptVariant::ANYSEGWIT_MIN_VERSION
                    ..=ShutdownScriptVariant::ANYSEGWIT_MAX_VERSION,
            );
            let len = rng.random_range(
                ShutdownScriptVariant::ANYSEGWIT_MIN_PROGRAM_LEN
                    ..=MAX_ACCEPTED_ANYSEGWIT_PROGRAM_LEN,
            );
            let mut program = vec![0u8; len];
            rng.fill(&mut program[..]);
            ShutdownScriptVariant::AnySegwit { version, program }
        }
    }
}

/// Generates a mutual close over an existing channel: exchange `shutdown`, and
/// negotiate the closing transaction with `closing_complete` and
/// `closing_sig`, then mine it.
///
/// The `channel_id` is reused from one already in scope rather than opened
/// here, so this stays small and `GeneratorInsertionMutator` composes it onto a
/// funding flow earlier in the program; with no channel in scope it falls back
/// to a fresh id the target does not know, and the close is a no-op.
///
/// The `closing_complete` is signed over the closing transaction its scripts,
/// fee and locktime describe, so a target that verifies the signature accepts
/// it and answers with its own `closing_sig`.
///
/// Assumes `option_simple_close` was negotiated: the executor echoes the
/// target's own features in its `init`, so the flow reaches `closing_complete`
/// on any target that offers the bit and stops at the `shutdown` exchange on
/// one that does not.
#[derive(Clone, Copy)]
pub struct ChannelCloseGenerator;

impl Generator for ChannelCloseGenerator {
    // closer and closee are the BOLT 2 field names.
    #[allow(clippy::similar_names)]
    fn generate(&self, builder: &mut ProgramBuilder, rng: &mut impl Rng) {
        let channel_id = builder.pick_variable(VariableType::ChannelId, rng);

        // Both sides name the script their close output is paid to. Ours goes
        // out in `shutdown` and comes back in `closing_complete`, so the same
        // variable is used twice.
        let closer_scriptpubkey = builder.append(
            Operation::LoadShutdownScript(accepted_shutdown_script(rng)),
            &[],
        );
        let sent_shutdown = builder.append(
            Operation::SendShutdown,
            &[channel_id, closer_scriptpubkey],
        );

        // The counterparty's `shutdown` names the script it wants paying, so
        // the closing transaction is built from what it actually asked for.
        let closee_scriptpubkey = builder.append(Operation::RecvShutdown, &[sent_shutdown]);

        let fee_satoshis = builder.append(
            Operation::LoadAmount(rng.random_range(CLOSING_FEE_SATOSHIS)),
            &[],
        );
        // An immediately spendable close, rather than one held back to a
        // height the target would reject.
        let locktime = builder.append(Operation::LoadBlockHeight(0), &[]);

        builder.append(
            Operation::SendClosingComplete,
            &[
                channel_id,
                closer_scriptpubkey,
                closee_scriptpubkey,
                fee_satoshis,
                locktime,
            ],
        );
        builder.append(Operation::RecvClosingSig, &[]);

        // The closee must broadcast the closing transaction once it has
        // signed it, so mining confirms the close and the channel is gone on
        // chain, not only agreed.
        builder.append(
            Operation::MineBlocks(rng.random_range(CLOSE_CONFIRMATIONS)),
            &[],
        );
    }
}

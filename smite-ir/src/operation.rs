//! IR operations that load, compute, build or act.
//!
//! Each [`Operation`] falls into one of four categories:
//!
//! - `Load` - Produce a variable from an embedded literal or from the
//!   `ProgramContext`.
//! - `Compute` - Derive a new variable from existing ones.
//! - `Build` - Construct a BOLT message from input variables.
//! - `Act` - Perform a side effect against the target.

use std::fmt;
use std::fmt::Write;

use bitcoin::{opcodes::all as opcodes, script::Builder, script::PushBytes};
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use smite::bolt::{ChannelTypeVariant, ShortChannelId};

use super::{Malformation, VariableType};

/// An IR operation.  Each instruction in a program contains one operation plus
/// input variable indices.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Operation {
    // -- Load: produce a variable from an embedded literal or the context --
    /// Load a satoshi or millisatoshi amount.
    LoadAmount(u64),
    /// Load a BOLT 7 `short_channel_id` in its packed `u64` form
    /// (`(block << 40) | (tx_index << 16) | output_index`).
    LoadShortChannelId(u64),
    /// Load a fee rate in sat/kw.
    LoadFeeratePerKw(u32),
    /// Load a block height or count.
    LoadBlockHeight(u32),
    /// Load a Unix timestamp in seconds.
    LoadTimestamp(u32),
    /// Load a BOLT 7 `channel_update` fee parameter (`fee_base_msat` in
    /// millisatoshi or `fee_proportional_millionths` in millionths).
    LoadForwardingFee(u32),
    /// Load a u16 protocol parameter (e.g., `to_self_delay`).
    LoadU16(u16),
    /// Load a u8 protocol parameter (e.g., `channel_flags`).
    LoadU8(u8),
    /// Load raw bytes.
    LoadBytes(Vec<u8>),
    /// Load feature bits.
    LoadFeatures(Vec<u8>),
    /// Load a secp256k1 private key.
    LoadPrivateKey([u8; 32]),
    /// Load a 32-byte channel identifier.
    LoadChannelId([u8; 32]),
    /// Load a BOLT 2 HTLC `id`.
    LoadHtlcId(u64),
    /// Load a BOLT 2 commitment transaction number.
    LoadCommitmentNumber(u64),
    /// Load a 32-byte `payment_hash`.
    LoadPaymentHash([u8; 32]),
    /// Load a 32-byte `payment_secret`.
    LoadPaymentSecret([u8; 32]),
    /// Load a 32-byte `payment_preimage`.
    LoadPaymentPreimage([u8; 32]),
    /// Load a BOLT 2 compliant `upfront_shutdown_script`.
    ///
    /// Produces a [`VariableType::Bytes`] value whose contents match one of the
    /// standard script templates required by BOLT 2.
    LoadShutdownScript(ShutdownScriptVariant),
    /// Load a valid `channel_type` feature vector.
    ///
    /// Produces a [`VariableType::Features`] value encoding one of a set of
    /// channel types known to be accepted by at least one target.
    LoadChannelType(ChannelTypeVariant),
    /// Load the target node's public key from the program context.
    LoadTargetPubkeyFromContext,
    /// Load our own node public key from the program context, to address the
    /// final hop of an onion routed back to us.
    LoadOurPubkeyFromContext,
    /// Load the chain hash from the program context.
    LoadChainHashFromContext,
    /// Load a literal 32-byte chain hash, naming a chain the target may not
    /// know, so the mutator can reach what it does with one.
    LoadChainHash([u8; 32]),

    // -- Compute: derive a variable from inputs --
    /// Derive a compressed public key from a private key. The executor
    /// validates that the bytes are in range `[1, curve_order)` and errors if
    /// not.
    /// Input: `PrivateKey`.
    DerivePoint,
    /// Derive the `payment_hash` of a `payment_preimage` by hashing it with
    /// SHA-256, so an HTLC can be offered against a preimage we hold and
    /// later redeemed with it.
    /// Input: `PaymentPreimage`.
    DerivePaymentHash,
    /// Derive the `per_commitment_secret` of a commitment from a seed, as
    /// BOLT 3 generates it, so the secrets a `revoke_and_ack` reveals match
    /// the points we advertised and form the chain every receiver checks.
    ///
    /// Inputs (2):
    ///   0: `seed` (`PrivateKey`)
    ///   1: `commitment_number` (`CommitmentNumber`)
    DerivePerCommitmentSecret,
    /// Extract a field from a parsed `accept_channel` response.
    /// Input: `AcceptChannel`.
    ExtractAcceptChannel(AcceptChannelField),
    /// Create a BOLT 3 funding transaction for the channel funding flow.
    ///
    /// Inputs (4):
    ///   0: `opener_funding_pubkey` (`Point`)
    ///   1: `acceptor_funding_pubkey` (`Point`)
    ///   2: `funding_satoshis` (`Amount`)
    ///   3: `feerate_per_kw` (`FeeratePerKw`)
    CreateFundingTransaction,
    /// Derive the v2 `temporary_channel_id` from our revocation basepoint,
    /// using a zeroed basepoint for the not-yet-known peer (BOLT 2).
    ///
    /// Input: `Point` -- our `revocation_basepoint`.
    DeriveTemporaryChannelIdV2,
    /// Derive the v2 `channel_id` from both peers' revocation basepoints
    /// (BOLT 2).
    ///
    /// Inputs (2):
    ///   0: `revocation_basepoint` (`Point`) -- ours
    ///   1: `revocation_basepoint` (`Point`) -- the peer's
    DeriveChannelIdV2,

    // -- Build: construct a BOLT message from inputs --
    /// Build an `open_channel` message (BOLT 2, type 32).
    ///
    /// Inputs (20, matching wire order):
    ///   0: `chain_hash` (`ChainHash`)
    ///   1: `temporary_channel_id` (`ChannelId`)
    ///   2: `funding_satoshis` (`Amount`)
    ///   3: `push_msat` (`Amount`)
    ///   4: `dust_limit_satoshis` (`Amount`)
    ///   5: `max_htlc_value_in_flight_msat` (`Amount`)
    ///   6: `channel_reserve_satoshis` (`Amount`)
    ///   7: `htlc_minimum_msat` (`Amount`)
    ///   8: `feerate_per_kw` (`FeeratePerKw`)
    ///   9: `to_self_delay` (`U16`)
    ///  10: `max_accepted_htlcs` (`U16`)
    ///  11: `funding_pubkey` (`Point`)
    ///  12: `revocation_basepoint` (`Point`)
    ///  13: `payment_basepoint` (`Point`)
    ///  14: `delayed_payment_basepoint` (`Point`)
    ///  15: `htlc_basepoint` (`Point`)
    ///  16: `first_per_commitment_point` (`Point`)
    ///  17: `channel_flags` (`U8`)
    ///  18: `upfront_shutdown_script` (`Bytes`, empty = omit TLV)
    ///  19: `channel_type` (`Features`, empty = omit TLV)
    BuildOpenChannel,
    /// Build a `channel_announcement` message (BOLT 7, type 256).
    ///
    /// All four `PrivateKey` inputs are used to sign the body.
    ///
    /// Inputs (7):
    ///   0: `features`         (`Features`)
    ///   1: `chain_hash`       (`ChainHash`)
    ///   2: `short_channel_id` (`ShortChannelId`)
    ///   3: `node_sk_1`        (`PrivateKey`) -- derives `node_id_1`
    ///   4: `node_sk_2`        (`PrivateKey`) -- derives `node_id_2`
    ///   5: `bitcoin_sk_1`     (`PrivateKey`) -- derives `bitcoin_key_1`
    ///   6: `bitcoin_sk_2`     (`PrivateKey`) -- derives `bitcoin_key_2`
    BuildChannelAnnouncement {
        /// [`Malformation`] to overwrite one of the computed signatures.
        malformation: Option<Malformation>,
    },
    /// Build a `node_announcement` message (BOLT 7, type 257).
    ///
    /// `rgb_color` and `alias` are op-level params (not variable inputs) so the
    /// mutator can flip bits inside them but cannot change their lengths.
    ///
    /// Inputs (4):
    ///   0: `node_sk` (`PrivateKey`) -- derives `node_id` and signs the body
    ///   1: `features` (`Features`)
    ///   2: `timestamp` (`Timestamp`)
    ///   3: `addresses` (`Bytes`, raw network address descriptor bytes)
    BuildNodeAnnouncement {
        /// 3-byte RGB color for UI display.
        rgb_color: [u8; 3],
        /// 32-byte node alias, zero-padded.
        alias: [u8; 32],
        /// [`Malformation`] to overwrite the computed signature.
        malformation: Option<Malformation>,
    },
    /// Build a `channel_update` message (BOLT 7, type 258).
    ///
    /// The signature is computed internally over the double-SHA256 of the
    /// message body following the signature field, using the supplied node
    /// secret key (per BOLT 7).
    ///
    /// Inputs (11):
    ///   0: `node_sk` (`PrivateKey`) -- signs the body
    ///   1: `chain_hash` (`ChainHash`)
    ///   2: `short_channel_id` (`ShortChannelId`)
    ///   3: `timestamp` (`Timestamp`)
    ///   4: `message_flags` (`U8`)
    ///   5: `channel_flags` (`U8`)
    ///   6: `cltv_expiry_delta` (`U16`)
    ///   7: `htlc_minimum_msat` (`Amount`)
    ///   8: `fee_base_msat` (`ForwardingFee`)
    ///   9: `fee_proportional_millionths` (`ForwardingFee`)
    ///  10: `htlc_maximum_msat` (`Amount`)
    BuildChannelUpdate {
        /// [`Malformation`] to overwrite the computed signature.
        malformation: Option<Malformation>,
    },
    /// Build an `announcement_signatures` message (BOLT 7, type 259).
    ///
    /// Signs the `channel_announcement` body with our node and bitcoin secret
    /// keys. The body is constructed with pubkeys sorted in the lexicographic
    /// order required by BOLT 7, using the target's public keys (inputs 5 and
    /// 7) directly — we do not need the target's secret keys.
    ///
    /// Inputs (8):
    ///   0: `channel_id`       (`ChannelId`)
    ///   1: `features`         (`Features`)
    ///   2: `chain_hash`       (`ChainHash`)
    ///   3: `short_channel_id` (`ShortChannelId`)
    ///   4: `node_sk_1`        (`PrivateKey`) -- our node signing key
    ///   5: `node_id_2`        (`Point`)      -- target's node public key
    ///   6: `bitcoin_sk_1`     (`PrivateKey`) -- our bitcoin signing key
    ///   7: `bitcoin_key_2`    (`Point`)      -- target's bitcoin public key
    BuildAnnouncementSignatures {
        /// [`Malformation`] to overwrite one of the computed signatures.
        malformation: Option<Malformation>,
    },

    // -- Act: side effects against the target --
    /// Send an encoded message over the connection.
    /// Input: `Message`.
    SendMessage,
    /// Send an `open_channel` message over the connection.
    /// Produces a `SentOpenChannel` variable.
    /// Input: `OpenChannelMessage`.
    SendOpenChannel,
    /// Build and send a `funding_created` message (BOLT 2, type 34).
    /// Produces a `SentFundingCreated` variable.
    ///
    /// Inputs (4):
    ///   0: `funding_transaction` (`FundingTransaction`)
    ///   1: `opener_funding_privkey` (`PrivateKey`)
    ///   2: `opener_htlc_basepoint_privkey` (`PrivateKey`)
    ///   3: `temporary_channel_id` (`ChannelId`)
    SendFundingCreated {
        /// [`Malformation`] to overwrite the derived funding outpoint or
        /// computed signature.
        malformation: Option<Malformation>,
    },
    /// Build and send a `channel_ready` message (BOLT 2, type 36).
    ///
    /// The alias TLV is optional in `channel_ready`. Since every `u64` is a
    /// valid `ShortChannelId`, presence is controlled by `include_alias`
    /// rather than a sentinel value. When `false`, the alias TLV is omitted
    /// and input 2 is ignored. The `ShortChannelId` is used directly by
    /// `channel_update`, so the alias type must match it in order to exercise
    /// both valid and invalid alias SCID cases.
    ///
    /// Inputs (3):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `second_per_commitment_point` (`Point`)
    ///   2: `short_channel_id` (`ShortChannelId`) -- the alias SCID
    SendChannelReady {
        /// Whether to include the alias `short_channel_id` TLV from input 2.
        /// If `false`, the TLV is omitted and input 2 is ignored.
        include_alias: bool,
    },
    /// Build and send an `update_add_htlc` message (BOLT 2, type 128).
    ///
    /// Inputs (8):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `htlc_id` (`HtlcId`)
    ///   2: `amount_msat` (`Amount`)
    ///   3: `payment_hash` (`PaymentHash`)
    ///   4: `cltv_expiry` (`BlockHeight`)
    ///   5: `session_key` (`PrivateKey`) -- the onion's session key
    ///   6: `node_id` (`Point`) -- the onion's final hop
    ///   7: `payment_secret` (`PaymentSecret`) -- the onion's payment secret
    ///   8: `short_channel_id` (`ShortChannelId`) -- the channel the target
    ///      forwards back over
    ///   9: `forward_amount_msat` (`Amount`) -- amount the target forwards on
    ///  10: `forward_cltv_expiry` (`BlockHeight`) -- expiry it forwards with
    ///
    /// Inputs 8-10 are ignored unless `route_to_self`. The difference between
    /// inputs 2 and 9 is the target's routing fee, and between 4 and 10 its
    /// CLTV delta; a target fails the HTLC back rather than forwarding it
    /// unless both satisfy the policy in its `channel_update`.
    SendUpdateAddHtlc {
        /// Whether to route the onion back to ourselves through the target.
        ///
        /// When `false`, the onion is a single hop ending at input 6, so the
        /// target is the payee. When `true`, it gains a forwarding hop for the
        /// target over input 8's channel, making the target relay an
        /// `update_add_htlc` back to us so we can exercise receiving and
        /// resolving one.
        route_to_self: bool,
        /// [`Malformation`] to overwrite the constructed onion packet.
        malformation: Option<Malformation>,
    },
    /// Build and send a `commitment_signed` message (BOLT 2, type 132) for the
    /// channel's next commitment.
    ///
    /// Inputs (1):
    ///   0: `channel_id` (`ChannelId`)
    SendCommitmentSigned {
        /// [`Malformation`] to overwrite the computed signature.
        malformation: Option<Malformation>,
    },
    /// Build and send an `update_fulfill_htlc` message (BOLT 2, type 130),
    /// redeeming an HTLC the target offered us.
    ///
    /// Inputs (3):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `htlc_id` (`HtlcId`)
    ///   2: `payment_preimage` (`PaymentPreimage`)
    SendUpdateFulfillHtlc,
    /// Build and send an `update_fail_htlc` message (BOLT 2, type 131),
    /// failing back an HTLC the target offered us.
    ///
    /// Inputs (3):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `htlc_id` (`HtlcId`)
    ///   2: `reason` (`Bytes`) -- the onion-encrypted failure blob
    SendUpdateFailHtlc,
    /// Build and send an `update_fail_malformed_htlc` message (BOLT 2, type
    /// 135), failing back an HTLC the target offered us as if its onion could
    /// not be parsed.
    ///
    /// Inputs (4):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `htlc_id` (`HtlcId`)
    ///   2: `sha256_of_onion` (`Bytes`) -- sent as its first 32 bytes,
    ///      zero-padded
    ///   3: `failure_code` (`U16`) -- BOLT 2 requires the `BADONION` bit
    SendUpdateFailMalformedHtlc,
    /// Build and send an `update_fee` message (BOLT 2, type 134), changing
    /// the feerate of the channel's commitment transactions. Only the channel
    /// opener may send one.
    ///
    /// Inputs (2):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `feerate_per_kw` (`FeeratePerKw`)
    SendUpdateFee,
    /// Build and send a `channel_reestablish` message (BOLT 2, type 136).
    ///
    /// `your_last_per_commitment_secret` is not an input: the executor fills it
    /// with the last secret the counterparty revealed (all zeroes before any),
    /// which is the only correct value and is known only at runtime. Use
    /// `malformation` to put an invalid secret on the wire.
    ///
    /// Inputs (4):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `next_commitment_number` (`CommitmentNumber`)
    ///   2: `next_revocation_number` (`CommitmentNumber`)
    ///   3: `my_current_per_commitment_point` (`Point`)
    SendChannelReestablish {
        /// [`Malformation`] to overwrite the filled `your_last_per_commitment_secret`.
        malformation: Option<Malformation>,
    },
    /// Drop the connection to the target and dial it again, performing the
    /// BOLT 1 `init` exchange the new connection requires.
    ///
    /// The target resets its per-connection state and expects a
    /// `channel_reestablish` for any channel it still holds, which
    /// `SendChannelReestablish` provides.
    Reconnect,
    /// Build and send a `revoke_and_ack` message (BOLT 2, type 133).
    ///
    /// Inputs (3):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `per_commitment_secret` (`PrivateKey`)
    ///   2: `next_per_commitment_point` (`Point`)
    SendRevokeAndAck,
    /// Drive the commitment dance on a channel until it is our turn to act.
    ///
    /// Sends the `revoke_and_ack` and `commitment_signed` we owe and waits for
    /// the ones the target owes, in whatever order the target sends them, and
    /// waits for the target to resolve the HTLCs we offered it. Stops once
    /// nothing is in flight, or once the target has irrevocably committed an
    /// HTLC to us that only we can resolve.
    ///
    /// Our revocations reveal the secrets `per_commitment_seed` derives, as
    /// `DerivePerCommitmentSecret` does.
    ///
    /// Inputs (2):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `per_commitment_seed` (`PrivateKey`)
    SettleChannel,
    /// Build and send a `gossip_timestamp_filter` message (BOLT 7, type 265),
    /// asking the target for the gossip timestamped within a range.
    ///
    /// Inputs (3):
    ///   0: `chain_hash` (`ChainHash`)
    ///   1: `first_timestamp` (`Timestamp`)
    ///   2: `timestamp_range` (`Timestamp`) -- the range's length in seconds
    SendGossipTimestampFilter,
    /// Build and send a `query_channel_range` message (BOLT 7, type 263).
    ///
    /// Inputs (5):
    ///   0: `chain_hash` (`ChainHash`)
    ///   1: `first_blocknum` (`BlockHeight`)
    ///   2: `number_of_blocks` (`BlockHeight`)
    ///   3: `query_option_flags` (`U8`) -- bit 0 asks for timestamps and bit 1
    ///      for checksums, encoded as a minimal bigsize
    ///   4: `raw_query_option` (`Bytes`) -- the TLV value sent verbatim
    ///
    /// Inputs 3 and 4 are ignored unless `include_query_option`, and then
    /// only the one `raw_query_option` selects is used.
    SendQueryChannelRange {
        /// Whether to include the `query_option` TLV.
        include_query_option: bool,
        /// Whether the TLV value is input 4 verbatim, letting it be malformed,
        /// rather than input 3 encoded.
        raw_query_option: bool,
        /// Whether to first wait for an outstanding query's final reply, as
        /// BOLT 7 requires. Without it the query can go out while another is
        /// unanswered, which BOLT 7 lets the target warn about or disconnect
        /// over.
        await_answer: bool,
    },
    /// Build and send a `reply_channel_range` message (BOLT 7, type 264)
    /// carrying one `short_channel_id`, whether or not the target asked.
    ///
    /// Inputs (5):
    ///   0: `chain_hash` (`ChainHash`)
    ///   1: `first_blocknum` (`BlockHeight`)
    ///   2: `number_of_blocks` (`BlockHeight`)
    ///   3: `sync_complete` (`U8`)
    ///   4: `short_channel_id` (`ShortChannelId`)
    SendReplyChannelRange,
    /// Build and send a `query_short_channel_ids` message (BOLT 7, type 261).
    ///
    /// Inputs (5):
    ///   0: `chain_hash` (`ChainHash`)
    ///   1: `short_channel_id` (`ShortChannelId`) -- the one channel queried
    ///   2: `query_flag` (`U8`) -- which announcements to send back for it
    ///   3: `raw_encoded_short_ids` (`Bytes`) -- the id list's body verbatim,
    ///      encoding type byte included
    ///   4: `raw_encoded_query_flags` (`Bytes`) -- the `query_flags` TLV value
    ///      verbatim, encoding type byte included
    ///
    /// `raw_encoding` selects inputs 3 and 4 over 1 and 2, and the flags are
    /// only sent when `include_query_flags`. The raw forms can carry an unknown
    /// encoding type, a partial id, several ids, a flag count that does not
    /// match them, or a non-minimal flag.
    SendQueryShortChannelIds {
        /// Whether to include the `query_flags` TLV.
        include_query_flags: bool,
        /// Whether the id list and flags are inputs 3 and 4 verbatim, rather
        /// than encoded from inputs 1 and 2.
        raw_encoding: bool,
        /// Whether to first wait for an outstanding query's
        /// `reply_short_channel_ids_end`, as BOLT 7 requires.
        await_answer: bool,
    },
    /// Build and send a `reply_short_channel_ids_end` message (BOLT 7, type
    /// 262), whether or not the target asked.
    ///
    /// Inputs (2):
    ///   0: `chain_hash` (`ChainHash`)
    ///   1: `full_information` (`U8`)
    SendReplyShortChannelIdsEnd,
    /// Build and send a `shutdown` message (BOLT 2, type 38).
    /// Produces a `SentShutdown` variable.
    ///
    /// Inputs (2):
    ///   0: `channel_id`   (`ChannelId`)
    ///   1: `scriptpubkey` (`Bytes`)
    SendShutdown,
    /// Build and send an `error` message (BOLT 1, type 17).
    ///
    /// Inputs (2):
    ///   0: `channel_id` (`ChannelId`, all zeros = all channels)
    ///   1: `data` (`Bytes`)
    SendError,
    /// Build and send a `warning` message (BOLT 1, type 1).
    ///
    /// Inputs (2):
    ///   0: `channel_id` (`ChannelId`, all zeros = not channel-specific)
    ///   1: `data` (`Bytes`)
    SendWarning,
    /// Receive and parse an `accept_channel` response.
    /// Produces an `AcceptChannel` compound variable.
    RecvAcceptChannel,
    /// Receive and parse a `funding_signed` response.
    /// Produces the `ChannelId` carried in the message.
    /// TODO: Add `ExtractFundingSigned` when implementing force-close scenarios.
    RecvFundingSigned,
    /// Receive the counterparty's `shutdown`, answering the one we sent.
    /// Produces the `scriptpubkey` it wants its close output paid to, which
    /// `SendClosingComplete` carries as `closee_scriptpubkey`.
    ///
    /// Inputs (1):
    ///   0: the `SendShutdown` result (`SentShutdown`)
    RecvShutdown,
    /// Build and send a `closing_complete` message (BOLT 2, type 40) for the
    /// channel's mutual close, signed over the closing transaction the
    /// scripts, fee and locktime describe.
    ///
    /// Inputs (5):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `closer_scriptpubkey` (`Bytes`)
    ///   2: `closee_scriptpubkey` (`Bytes`)
    ///   3: `fee_satoshis` (`Amount`)
    ///   4: `locktime` (`BlockHeight`)
    SendClosingComplete,
    /// Receive the counterparty's `closing_sig`, completing the close.
    RecvClosingSig,
    /// Build and send a `closing_signed` message (BOLT 2, type 39) for the
    /// channel's legacy mutual close, signed over the closing transaction the
    /// scripts and fee describe, and offering the fee range it accepts.
    ///
    /// Inputs (6):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `local_scriptpubkey` (`Bytes`)
    ///   2: `remote_scriptpubkey` (`Bytes`)
    ///   3: `fee_satoshis` (`Amount`)
    ///   4: `min_fee_satoshis` (`Amount`)
    ///   5: `max_fee_satoshis` (`Amount`)
    SendClosingSigned {
        /// [`Malformation`] to overwrite the computed signature.
        malformation: Option<Malformation>,
    },
    /// Receive the counterparty's `closing_signed`. If it settles on a fee
    /// other than the one we proposed, answer with a `closing_signed` agreeing
    /// to it, as BOLT 2 has the funder do once the fee ranges overlap, so the
    /// close completes.
    ///
    /// Inputs (4):
    ///   0: `channel_id` (`ChannelId`)
    ///   1: `local_scriptpubkey` (`Bytes`)
    ///   2: `remote_scriptpubkey` (`Bytes`)
    ///   3: `fee_satoshis` (`Amount`) -- the fee we proposed
    RecvClosingSigned,
    /// Receive and parse a `channel_ready` response.
    ///
    /// This is a no-op unless some tracked channel is awaiting `channel_ready`
    /// (still at commitment number 0 with the counterparty's next per-commitment
    /// point unknown) and its funding transaction has enough confirmations for
    /// the target to have sent `channel_ready`.
    RecvChannelReady,
    /// Mines the given number of blocks on the Bitcoin network.
    MineBlocks(u8),
    /// Sign wallet inputs of the transaction and broadcast it via `bitcoin-cli`.
    /// Input: `FundingTransaction`.
    BroadcastTransaction,
    // -- Query: read state from outside the program --
    /// Look up the confirmed block position of a broadcast funding transaction
    /// and produce the corresponding BOLT 7 `short_channel_id`.
    ///
    /// This is the bridge between an on-chain funding output and the gossip
    /// layer: the resulting `ShortChannelId` can be fed into
    /// `BuildChannelAnnouncement`, `BuildChannelUpdate`, and
    /// `BuildAnnouncementSignatures` so that gossip messages reference a real
    /// UTXO and can pass the on-chain validation performed by CLN and LND.
    ///
    /// The typical program shape is:
    ///
    /// ```text
    /// ft   = CreateFundingTransaction(...)
    /// _    = BroadcastTransaction(ft)
    /// _    = MineBlocks(k)          // k >= 1 for the tx to be confirmed
    /// scid = LookupShortChannelId(ft)
    /// ```
    ///
    /// If the funding transaction is unknown to the node or still in the
    /// mempool (e.g. `MineBlocks` was dropped by a mutator), the sentinel
    /// `ShortChannelId::new(0, 0, 0)` is produced. This keeps downstream
    /// consumers well-typed without introducing a target- or program-side
    /// error: any resulting gossip message simply fails on-chain validation.
    ///
    /// Input: `FundingTransaction`.
    LookupShortChannelId,
    /// Broadcast the holder's own commitment transaction on-chain, force-closing
    /// the channel, then optionally sweep received HTLCs whose preimage we hold
    /// (revealing the preimage on-chain so the counterparty can claim the
    /// matching forwarded HTLC). Builds nothing and produces no variable when
    /// the channel is unknown or its commitment is unsigned.
    ///
    /// Inputs (1):
    ///   0: `channel_id` (`ChannelId`)
    BroadcastCommitment {
        /// Which holder commitment to broadcast.
        source: CommitmentSource,
        /// Whether to also broadcast HTLC-success transactions for received
        /// HTLCs whose preimage we hold.
        sweep_htlcs: bool,
    },
}

/// Selects which holder commitment [`Operation::BroadcastCommitment`] puts
/// on-chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CommitmentSource {
    /// The current holder commitment.
    Current,
    /// A revoked holder commitment, selected by its index into the retained
    /// revoked set (oldest first) and clamped to what exists at execution time.
    Revoked(u32),
}

/// A BOLT 2 compliant `upfront_shutdown_script` template.
///
/// Each variant encodes to a script matching one of the formats required by
/// BOLT 2 for the upfront shutdown TLV. `Empty` opts out of upfront shutdown
/// entirely and is accepted regardless of feature negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShutdownScriptVariant {
    /// Zero-length script. Opts out of upfront shutdown.
    Empty,
    /// `OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY OP_CHECKSIG`.
    P2pkh([u8; 20]),
    /// `OP_HASH160 <20-byte hash> OP_EQUAL`.
    P2sh([u8; 20]),
    /// `OP_0 <20-byte hash>`.
    P2wpkh([u8; 20]),
    /// `OP_0 <32-byte hash>`.
    P2wsh([u8; 32]),
    /// `OP_<version> <program>` for witness program versions 1..=16 with a
    /// 2..=40 byte program. Requires the counterparty to signal
    /// `option_shutdown_anysegwit`.
    AnySegwit {
        /// Witness program version, in `1..=16`.
        version: u8,
        /// Witness program bytes, length in `2..=40`.
        program: Vec<u8>,
    },
    /// `OP_RETURN <data>` where `data` is 6..=80 bytes. Requires the
    /// counterparty to signal `option_simple_close`.
    OpReturn(Vec<u8>),
}

impl ShutdownScriptVariant {
    /// Number of variants, used for uniform random sampling. Keep in sync with
    /// `random` and the enum definition.
    pub const VARIANT_COUNT: usize = 7;

    /// `AnySegwit` witness program version bounds (BOLT 2 / BIP 141).
    pub const ANYSEGWIT_MIN_VERSION: u8 = 1;
    pub const ANYSEGWIT_MAX_VERSION: u8 = 16;

    /// `AnySegwit` witness program length bounds (BOLT 2 / BIP 141).
    pub const ANYSEGWIT_MIN_PROGRAM_LEN: usize = 2;
    pub const ANYSEGWIT_MAX_PROGRAM_LEN: usize = 40;

    /// `OP_RETURN` payload length bounds (BOLT 2 `option_simple_close`).
    pub const OP_RETURN_MIN_DATA_LEN: usize = 6;
    pub const OP_RETURN_MAX_DATA_LEN: usize = 80;

    /// Generates a random variant with random embedded data. Variants are
    /// chosen uniformly. Embedded hashes / programs are filled with random
    /// bytes; lengths are drawn uniformly from the BOLT-permitted range for
    /// variable-length variants.
    pub fn random(rng: &mut impl Rng) -> Self {
        match rng.random_range(0..Self::VARIANT_COUNT) {
            0 => Self::Empty,
            1 => Self::P2pkh(rng.random()),
            2 => Self::P2sh(rng.random()),
            3 => Self::P2wpkh(rng.random()),
            4 => Self::P2wsh(rng.random()),
            5 => {
                let version =
                    rng.random_range(Self::ANYSEGWIT_MIN_VERSION..=Self::ANYSEGWIT_MAX_VERSION);
                let len = rng.random_range(
                    Self::ANYSEGWIT_MIN_PROGRAM_LEN..=Self::ANYSEGWIT_MAX_PROGRAM_LEN,
                );
                let mut program = vec![0u8; len];
                rng.fill(&mut program[..]);
                Self::AnySegwit { version, program }
            }
            6 => {
                let len =
                    rng.random_range(Self::OP_RETURN_MIN_DATA_LEN..=Self::OP_RETURN_MAX_DATA_LEN);
                let mut data = vec![0u8; len];
                rng.fill(&mut data[..]);
                Self::OpReturn(data)
            }
            _ => unreachable!("ShutdownScriptVariant::random doesn't generate all variants"),
        }
    }

    /// Encodes the variant as raw scriptpubkey bytes.
    ///
    /// # Panics
    ///
    /// Panics if `AnySegwit.version` is outside
    /// `ANYSEGWIT_MIN_VERSION..=ANYSEGWIT_MAX_VERSION`, if the program is
    /// outside `ANYSEGWIT_MIN_PROGRAM_LEN..=ANYSEGWIT_MAX_PROGRAM_LEN` bytes,
    /// or if `OpReturn` data is outside
    /// `OP_RETURN_MIN_DATA_LEN..=OP_RETURN_MAX_DATA_LEN` bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Empty => Vec::new(),
            Self::P2pkh(h) => Builder::new()
                .push_opcode(opcodes::OP_DUP)
                .push_opcode(opcodes::OP_HASH160)
                .push_slice(h)
                .push_opcode(opcodes::OP_EQUALVERIFY)
                .push_opcode(opcodes::OP_CHECKSIG)
                .into_bytes(),
            Self::P2sh(h) => Builder::new()
                .push_opcode(opcodes::OP_HASH160)
                .push_slice(h)
                .push_opcode(opcodes::OP_EQUAL)
                .into_bytes(),
            Self::P2wpkh(h) => Builder::new().push_int(0).push_slice(h).into_bytes(),
            Self::P2wsh(h) => Builder::new().push_int(0).push_slice(h).into_bytes(),
            Self::AnySegwit { version, program } => {
                assert!(
                    (Self::ANYSEGWIT_MIN_VERSION..=Self::ANYSEGWIT_MAX_VERSION).contains(version),
                    "AnySegwit version {version} out of range",
                );
                assert!(
                    (Self::ANYSEGWIT_MIN_PROGRAM_LEN..=Self::ANYSEGWIT_MAX_PROGRAM_LEN)
                        .contains(&program.len()),
                    "AnySegwit program length {} out of range",
                    program.len(),
                );
                Builder::new()
                    .push_int(i64::from(*version))
                    .push_slice(
                        <&PushBytes>::try_from(program.as_slice())
                            .expect("AnySegwit program length checked above"),
                    )
                    .into_bytes()
            }
            Self::OpReturn(data) => {
                assert!(
                    (Self::OP_RETURN_MIN_DATA_LEN..=Self::OP_RETURN_MAX_DATA_LEN)
                        .contains(&data.len()),
                    "OpReturn data length {} out of range",
                    data.len(),
                );
                Builder::new()
                    .push_opcode(opcodes::OP_RETURN)
                    .push_slice(
                        <&PushBytes>::try_from(data.as_slice())
                            .expect("OpReturn data length checked above"),
                    )
                    .into_bytes()
            }
        }
    }
}

impl fmt::Display for ShutdownScriptVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "Empty"),
            Self::P2pkh(h) => write!(f, "P2pkh({})", format_hex(h)),
            Self::P2sh(h) => write!(f, "P2sh({})", format_hex(h)),
            Self::P2wpkh(h) => write!(f, "P2wpkh({})", format_hex(h)),
            Self::P2wsh(h) => write!(f, "P2wsh({})", format_hex(h)),
            Self::AnySegwit { version, program } => {
                write!(f, "AnySegwit(v{version}, {})", format_hex(program))
            }
            Self::OpReturn(data) => write!(f, "OpReturn({})", format_hex(data)),
        }
    }
}

/// Fields that can be extracted from an `AcceptChannel` compound variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AcceptChannelField {
    TemporaryChannelId,
    DustLimitSatoshis,
    MaxHtlcValueInFlightMsat,
    ChannelReserveSatoshis,
    HtlcMinimumMsat,
    MinimumDepth,
    ToSelfDelay,
    MaxAcceptedHtlcs,
    FundingPubkey,
    RevocationBasepoint,
    PaymentBasepoint,
    DelayedPaymentBasepoint,
    HtlcBasepoint,
    FirstPerCommitmentPoint,
    UpfrontShutdownScript,
    ChannelType,
}

impl fmt::Display for AcceptChannelField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl AcceptChannelField {
    /// All variants. Keep in sync with the enum definition.
    pub const ALL: &[Self] = &[
        Self::TemporaryChannelId,
        Self::DustLimitSatoshis,
        Self::MaxHtlcValueInFlightMsat,
        Self::ChannelReserveSatoshis,
        Self::HtlcMinimumMsat,
        Self::MinimumDepth,
        Self::ToSelfDelay,
        Self::MaxAcceptedHtlcs,
        Self::FundingPubkey,
        Self::RevocationBasepoint,
        Self::PaymentBasepoint,
        Self::DelayedPaymentBasepoint,
        Self::HtlcBasepoint,
        Self::FirstPerCommitmentPoint,
        Self::UpfrontShutdownScript,
        Self::ChannelType,
    ];

    /// Returns the variable type produced by extracting this field.
    #[must_use]
    pub fn output_type(self) -> VariableType {
        match self {
            Self::TemporaryChannelId => VariableType::ChannelId,
            Self::DustLimitSatoshis
            | Self::MaxHtlcValueInFlightMsat
            | Self::ChannelReserveSatoshis
            | Self::HtlcMinimumMsat => VariableType::Amount,
            Self::MinimumDepth => VariableType::BlockHeight,
            Self::ToSelfDelay | Self::MaxAcceptedHtlcs => VariableType::U16,
            Self::FundingPubkey
            | Self::RevocationBasepoint
            | Self::PaymentBasepoint
            | Self::DelayedPaymentBasepoint
            | Self::HtlcBasepoint
            | Self::FirstPerCommitmentPoint => VariableType::Point,
            Self::UpfrontShutdownScript => VariableType::Bytes,
            Self::ChannelType => VariableType::Features,
        }
    }
}

/// Format a byte slice as a hex string. Returns an empty string for empty
/// input.
fn format_hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut s = String::with_capacity(2 + bytes.len() * 2);
    s.push_str("0x");
    for b in bytes {
        write!(s, "{b:02x}").expect("write to string");
    }
    s
}

/// Format a malformation as `malformation@<offset>=<hex>`. Returns
/// `malformation=none` when there is none.
fn format_malformation(malformation: Option<&Malformation>) -> String {
    match malformation {
        Some(m) => format!("malformation@{}={}", m.offset, format_hex(&m.bytes)),
        None => "malformation=none".to_string(),
    }
}

/// Print an Operation. Operations that take no variable inputs include parens
/// (e.g., `LoadAmount(100000)`, `LoadChainHashFromContext()`). Operations that do take
/// inputs omit parens so `Program::Display` can append them `(v0, v1, ...)`.
impl fmt::Display for Operation {
    #[allow(clippy::too_many_lines)] // one arm per operation variant
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LoadAmount(v) => write!(f, "LoadAmount({v})"),
            Self::LoadShortChannelId(v) => {
                write!(f, "LoadShortChannelId({})", ShortChannelId::from_u64(*v))
            }
            Self::LoadFeeratePerKw(v) => write!(f, "LoadFeeratePerKw({v})"),
            Self::LoadBlockHeight(v) => write!(f, "LoadBlockHeight({v})"),
            Self::LoadTimestamp(v) => write!(f, "LoadTimestamp({v})"),
            Self::LoadForwardingFee(v) => write!(f, "LoadForwardingFee({v})"),
            Self::LoadU16(v) => write!(f, "LoadU16({v})"),
            Self::LoadU8(v) => write!(f, "LoadU8({v})"),
            Self::LoadBytes(b) => write!(f, "LoadBytes({})", format_hex(b)),
            Self::LoadFeatures(b) => write!(f, "LoadFeatures({})", format_hex(b)),
            Self::LoadPrivateKey(b) => write!(f, "LoadPrivateKey({})", format_hex(b)),
            Self::LoadChannelId(b) => write!(f, "LoadChannelId({})", format_hex(b)),
            Self::LoadHtlcId(v) => write!(f, "LoadHtlcId({v})"),
            Self::LoadCommitmentNumber(v) => write!(f, "LoadCommitmentNumber({v})"),
            Self::LoadPaymentHash(b) => write!(f, "LoadPaymentHash({})", format_hex(b)),
            Self::LoadPaymentSecret(b) => write!(f, "LoadPaymentSecret({})", format_hex(b)),
            Self::LoadPaymentPreimage(b) => {
                write!(f, "LoadPaymentPreimage({})", format_hex(b))
            }
            Self::LoadShutdownScript(v) => write!(f, "LoadShutdownScript({v})"),
            Self::LoadChannelType(v) => write!(f, "LoadChannelType({v})"),
            Self::LoadTargetPubkeyFromContext => write!(f, "LoadTargetPubkeyFromContext()"),
            Self::LoadOurPubkeyFromContext => write!(f, "LoadOurPubkeyFromContext()"),
            Self::LoadChainHashFromContext => write!(f, "LoadChainHashFromContext()"),
            Self::LoadChainHash(b) => write!(f, "LoadChainHash({})", format_hex(b)),
            // Operations with inputs: parens added by Program::Display.
            Self::DerivePoint => write!(f, "DerivePoint"),
            Self::DerivePaymentHash => write!(f, "DerivePaymentHash"),
            Self::DerivePerCommitmentSecret => write!(f, "DerivePerCommitmentSecret"),
            Self::ExtractAcceptChannel(field) => write!(f, "Extract{field}"),
            Self::CreateFundingTransaction => write!(f, "CreateFundingTransaction"),
            Self::DeriveTemporaryChannelIdV2 => write!(f, "DeriveTemporaryChannelIdV2"),
            Self::DeriveChannelIdV2 => write!(f, "DeriveChannelIdV2"),
            Self::BuildOpenChannel => write!(f, "BuildOpenChannel"),
            Self::BuildChannelAnnouncement { malformation } => write!(
                f,
                "BuildChannelAnnouncement{{{}}}",
                format_malformation(malformation.as_ref())
            ),
            Self::BuildNodeAnnouncement {
                rgb_color,
                alias,
                malformation,
            } => write!(
                f,
                "BuildNodeAnnouncement{{rgb={}, alias={}, {}}}",
                format_hex(rgb_color),
                format_hex(alias),
                format_malformation(malformation.as_ref()),
            ),
            Self::BuildChannelUpdate { malformation } => write!(
                f,
                "BuildChannelUpdate{{{}}}",
                format_malformation(malformation.as_ref())
            ),
            Self::BuildAnnouncementSignatures { malformation } => write!(
                f,
                "BuildAnnouncementSignatures{{{}}}",
                format_malformation(malformation.as_ref())
            ),
            Self::SendMessage => write!(f, "SendMessage"),
            Self::SendOpenChannel => write!(f, "SendOpenChannel"),
            Self::SendFundingCreated { malformation } => write!(
                f,
                "SendFundingCreated{{{}}}",
                format_malformation(malformation.as_ref())
            ),
            Self::SendChannelReady { include_alias } => {
                write!(f, "SendChannelReady{{include_alias={include_alias}}}")
            }
            Self::SendUpdateAddHtlc {
                route_to_self,
                malformation,
            } => write!(
                f,
                "SendUpdateAddHtlc{{route_to_self={route_to_self}, {}}}",
                format_malformation(malformation.as_ref())
            ),
            Self::SendUpdateFulfillHtlc => write!(f, "SendUpdateFulfillHtlc"),
            Self::SendUpdateFailHtlc => write!(f, "SendUpdateFailHtlc"),
            Self::SendUpdateFailMalformedHtlc => write!(f, "SendUpdateFailMalformedHtlc"),
            Self::SendUpdateFee => write!(f, "SendUpdateFee"),
            Self::SendChannelReestablish { malformation } => write!(
                f,
                "SendChannelReestablish{{{}}}",
                format_malformation(malformation.as_ref())
            ),
            Self::Reconnect => write!(f, "Reconnect()"),
            Self::SendCommitmentSigned { .. } => write!(f, "SendCommitmentSigned"),
            Self::SendRevokeAndAck => write!(f, "SendRevokeAndAck"),
            Self::SettleChannel => write!(f, "SettleChannel"),
            Self::SendGossipTimestampFilter => write!(f, "SendGossipTimestampFilter"),
            Self::SendQueryChannelRange {
                include_query_option,
                raw_query_option,
                await_answer,
            } => write!(
                f,
                "SendQueryChannelRange{{include_query_option={include_query_option}, \
                 raw_query_option={raw_query_option}, await_answer={await_answer}}}"
            ),
            Self::SendReplyChannelRange => write!(f, "SendReplyChannelRange"),
            Self::SendQueryShortChannelIds {
                include_query_flags,
                raw_encoding,
                await_answer,
            } => write!(
                f,
                "SendQueryShortChannelIds{{include_query_flags={include_query_flags}, \
                 raw_encoding={raw_encoding}, await_answer={await_answer}}}"
            ),
            Self::SendReplyShortChannelIdsEnd => write!(f, "SendReplyShortChannelIdsEnd"),
            Self::SendShutdown => write!(f, "SendShutdown"),
            Self::SendError => write!(f, "SendError"),
            Self::SendWarning => write!(f, "SendWarning"),
            Self::RecvAcceptChannel => write!(f, "RecvAcceptChannel"),
            Self::RecvFundingSigned => write!(f, "RecvFundingSigned"),
            Self::RecvShutdown => write!(f, "RecvShutdown"),
            Self::SendClosingComplete => write!(f, "SendClosingComplete"),
            Self::RecvClosingSig => write!(f, "RecvClosingSig()"),
            Self::SendClosingSigned { malformation } => write!(
                f,
                "SendClosingSigned{{{}}}",
                format_malformation(malformation.as_ref())
            ),
            Self::RecvClosingSigned => write!(f, "RecvClosingSigned"),
            Self::RecvChannelReady => write!(f, "RecvChannelReady()"),
            Self::MineBlocks(v) => write!(f, "MineBlocks({v})"),
            Self::BroadcastTransaction => write!(f, "BroadcastTransaction"),
            Self::LookupShortChannelId => write!(f, "LookupShortChannelId"),
            Self::BroadcastCommitment {
                source,
                sweep_htlcs,
            } => {
                let source = match source {
                    CommitmentSource::Current => "current".to_string(),
                    CommitmentSource::Revoked(index) => format!("revoked({index})"),
                };
                write!(
                    f,
                    "BroadcastCommitment{{source={source}, sweep_htlcs={sweep_htlcs}}}"
                )
            }
        }
    }
}

impl Operation {
    /// Returns the variable type produced by this operation, or `None` for void
    /// operations (e.g., `SendMessage`).
    #[must_use]
    pub fn output_type(&self) -> Option<VariableType> {
        match self {
            Self::LoadAmount(_) => Some(VariableType::Amount),
            Self::LoadShortChannelId(_) | Self::LookupShortChannelId => {
                Some(VariableType::ShortChannelId)
            }
            Self::LoadFeeratePerKw(_) => Some(VariableType::FeeratePerKw),
            Self::LoadBlockHeight(_) => Some(VariableType::BlockHeight),
            Self::LoadTimestamp(_) => Some(VariableType::Timestamp),
            Self::LoadForwardingFee(_) => Some(VariableType::ForwardingFee),
            Self::LoadU16(_) => Some(VariableType::U16),
            Self::LoadU8(_) => Some(VariableType::U8),
            Self::LoadBytes(_) | Self::LoadShutdownScript(_) | Self::RecvShutdown => {
                Some(VariableType::Bytes)
            }
            Self::LoadFeatures(_) | Self::LoadChannelType(_) => Some(VariableType::Features),
            Self::LoadPrivateKey(_) | Self::DerivePerCommitmentSecret => {
                Some(VariableType::PrivateKey)
            }
            Self::LoadChannelId(_)
            | Self::DeriveTemporaryChannelIdV2
            | Self::DeriveChannelIdV2
            | Self::RecvFundingSigned => Some(VariableType::ChannelId),
            Self::LoadHtlcId(_) => Some(VariableType::HtlcId),
            Self::LoadCommitmentNumber(_) => Some(VariableType::CommitmentNumber),
            Self::LoadPaymentHash(_) | Self::DerivePaymentHash => Some(VariableType::PaymentHash),
            Self::LoadPaymentSecret(_) => Some(VariableType::PaymentSecret),
            Self::LoadPaymentPreimage(_) => Some(VariableType::PaymentPreimage),
            Self::LoadTargetPubkeyFromContext
            | Self::LoadOurPubkeyFromContext
            | Self::DerivePoint => Some(VariableType::Point),
            Self::LoadChainHashFromContext | Self::LoadChainHash(_) => {
                Some(VariableType::ChainHash)
            }
            Self::ExtractAcceptChannel(field) => Some(field.output_type()),
            Self::CreateFundingTransaction => Some(VariableType::FundingTransaction),
            Self::BuildOpenChannel => Some(VariableType::OpenChannelMessage),
            Self::BuildChannelAnnouncement { .. }
            | Self::BuildNodeAnnouncement { .. }
            | Self::BuildChannelUpdate { .. }
            | Self::BuildAnnouncementSignatures { .. } => Some(VariableType::Message),
            Self::SendMessage
            | Self::SendChannelReady { .. }
            | Self::SendUpdateAddHtlc { .. }
            | Self::SendUpdateFulfillHtlc
            | Self::SendUpdateFailHtlc
            | Self::SendUpdateFailMalformedHtlc
            | Self::SendUpdateFee
            | Self::SendChannelReestablish { .. }
            | Self::Reconnect
            | Self::SendClosingComplete
            | Self::RecvClosingSig
            | Self::SendClosingSigned { .. }
            | Self::RecvClosingSigned
            | Self::SendGossipTimestampFilter
            | Self::SendQueryChannelRange { .. }
            | Self::SendReplyChannelRange
            | Self::SendQueryShortChannelIds { .. }
            | Self::SendReplyShortChannelIdsEnd
            | Self::SendCommitmentSigned { .. }
            | Self::SendRevokeAndAck
            | Self::SettleChannel
            | Self::RecvChannelReady
            | Self::SendError
            | Self::SendWarning
            | Self::MineBlocks(_)
            | Self::BroadcastTransaction
            | Self::BroadcastCommitment { .. } => None,
            Self::SendOpenChannel => Some(VariableType::SentOpenChannel),
            Self::SendFundingCreated { .. } => Some(VariableType::SentFundingCreated),
            Self::SendShutdown => Some(VariableType::SentShutdown),
            Self::RecvAcceptChannel => Some(VariableType::AcceptChannel),
        }
    }

    /// Returns the expected variable types for each input position.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn input_types(&self) -> Vec<VariableType> {
        match self {
            Self::LoadAmount(_)
            | Self::LoadShortChannelId(_)
            | Self::LoadFeeratePerKw(_)
            | Self::LoadBlockHeight(_)
            | Self::LoadTimestamp(_)
            | Self::LoadForwardingFee(_)
            | Self::LoadU16(_)
            | Self::LoadU8(_)
            | Self::LoadBytes(_)
            | Self::LoadFeatures(_)
            | Self::LoadPrivateKey(_)
            | Self::LoadChannelId(_)
            | Self::LoadHtlcId(_)
            | Self::LoadCommitmentNumber(_)
            | Self::LoadPaymentHash(_)
            | Self::LoadPaymentSecret(_)
            | Self::LoadPaymentPreimage(_)
            | Self::LoadShutdownScript(_)
            | Self::LoadChannelType(_)
            | Self::LoadTargetPubkeyFromContext
            | Self::LoadOurPubkeyFromContext
            | Self::LoadChainHashFromContext
            | Self::LoadChainHash(_)
            | Self::Reconnect
            | Self::RecvClosingSig
            | Self::RecvChannelReady
            | Self::MineBlocks(_) => vec![],

            Self::DerivePoint => vec![VariableType::PrivateKey],
            Self::DerivePaymentHash => vec![VariableType::PaymentPreimage],
            Self::DerivePerCommitmentSecret => vec![
                VariableType::PrivateKey,       // seed
                VariableType::CommitmentNumber, // commitment_number
            ],
            Self::ExtractAcceptChannel(_) => vec![VariableType::AcceptChannel],
            Self::CreateFundingTransaction => vec![
                VariableType::Point,        // opener_funding_pubkey
                VariableType::Point,        // acceptor_funding_pubkey
                VariableType::Amount,       // funding_satoshis
                VariableType::FeeratePerKw, // feerate_per_kw
            ],
            Self::DeriveTemporaryChannelIdV2 => vec![VariableType::Point], // revocation_basepoint
            Self::DeriveChannelIdV2 => vec![
                VariableType::Point, // our revocation_basepoint
                VariableType::Point, // the peer's revocation_basepoint
            ],
            Self::BuildOpenChannel => vec![
                VariableType::ChainHash,    // chain_hash
                VariableType::ChannelId,    // temporary_channel_id
                VariableType::Amount,       // funding_satoshis
                VariableType::Amount,       // push_msat
                VariableType::Amount,       // dust_limit_satoshis
                VariableType::Amount,       // max_htlc_value_in_flight_msat
                VariableType::Amount,       // channel_reserve_satoshis
                VariableType::Amount,       // htlc_minimum_msat
                VariableType::FeeratePerKw, // feerate_per_kw
                VariableType::U16,          // to_self_delay
                VariableType::U16,          // max_accepted_htlcs
                VariableType::Point,        // funding_pubkey
                VariableType::Point,        // revocation_basepoint
                VariableType::Point,        // payment_basepoint
                VariableType::Point,        // delayed_payment_basepoint
                VariableType::Point,        // htlc_basepoint
                VariableType::Point,        // first_per_commitment_point
                VariableType::U8,           // channel_flags
                VariableType::Bytes,        // upfront_shutdown_script
                VariableType::Features,     // channel_type
            ],

            Self::BuildChannelAnnouncement { .. } => vec![
                VariableType::Features,       // features
                VariableType::ChainHash,      // chain_hash
                VariableType::ShortChannelId, // short_channel_id
                VariableType::PrivateKey,     // node_sk_1
                VariableType::PrivateKey,     // node_sk_2
                VariableType::PrivateKey,     // bitcoin_sk_1
                VariableType::PrivateKey,     // bitcoin_sk_2
            ],

            Self::BuildNodeAnnouncement { .. } => vec![
                VariableType::PrivateKey, // node_sk
                VariableType::Features,   // features
                VariableType::Timestamp,  // timestamp
                VariableType::Bytes,      // addresses
            ],

            Self::BuildChannelUpdate { .. } => vec![
                VariableType::PrivateKey,     // node_sk
                VariableType::ChainHash,      // chain_hash
                VariableType::ShortChannelId, // short_channel_id
                VariableType::Timestamp,      // timestamp
                VariableType::U8,             // message_flags
                VariableType::U8,             // channel_flags
                VariableType::U16,            // cltv_expiry_delta
                VariableType::Amount,         // htlc_minimum_msat
                VariableType::ForwardingFee,  // fee_base_msat
                VariableType::ForwardingFee,  // fee_proportional_millionths
                VariableType::Amount,         // htlc_maximum_msat
            ],

            Self::BuildAnnouncementSignatures { .. } => vec![
                VariableType::ChannelId,      // channel_id
                VariableType::Features,       // features
                VariableType::ChainHash,      // chain_hash
                VariableType::ShortChannelId, // short_channel_id
                VariableType::PrivateKey,     // node_sk_1 (our node signing key)
                VariableType::Point,          // node_id_2 (target's node public key)
                VariableType::PrivateKey,     // bitcoin_sk_1 (our bitcoin signing key)
                VariableType::Point,          // bitcoin_key_2 (target's bitcoin public key)
            ],
            Self::SendMessage => vec![VariableType::Message],
            Self::SendOpenChannel => vec![VariableType::OpenChannelMessage],
            Self::SendFundingCreated { .. } => vec![
                VariableType::FundingTransaction, // funding_transaction
                VariableType::PrivateKey,         // opener_funding_privkey
                VariableType::PrivateKey,         // opener_htlc_basepoint_privkey
                VariableType::ChannelId,          // temporary_channel_id
            ],
            Self::SendChannelReady { .. } => vec![
                VariableType::ChannelId,      // channel_id
                VariableType::Point,          // second_per_commitment_point
                VariableType::ShortChannelId, // short_channel_id (alias)
            ],
            Self::SendUpdateAddHtlc { .. } => vec![
                VariableType::ChannelId,      // channel_id
                VariableType::HtlcId,         // htlc_id
                VariableType::Amount,         // amount_msat
                VariableType::PaymentHash,    // payment_hash
                VariableType::BlockHeight,    // cltv_expiry
                VariableType::PrivateKey,     // session_key
                VariableType::Point,          // node_id
                VariableType::PaymentSecret,  // payment_secret
                VariableType::ShortChannelId, // short_channel_id (forward hop)
                VariableType::Amount,         // forward_amount_msat
                VariableType::BlockHeight,    // forward_cltv_expiry
            ],
            Self::SendUpdateFulfillHtlc => vec![
                VariableType::ChannelId,       // channel_id
                VariableType::HtlcId,          // htlc_id
                VariableType::PaymentPreimage, // payment_preimage
            ],
            Self::SendUpdateFailHtlc => vec![
                VariableType::ChannelId, // channel_id
                VariableType::HtlcId,    // htlc_id
                VariableType::Bytes,     // reason
            ],
            Self::SendUpdateFailMalformedHtlc => vec![
                VariableType::ChannelId, // channel_id
                VariableType::HtlcId,    // htlc_id
                VariableType::Bytes,     // sha256_of_onion
                VariableType::U16,       // failure_code
            ],
            Self::SendUpdateFee => vec![
                VariableType::ChannelId,    // channel_id
                VariableType::FeeratePerKw, // feerate_per_kw
            ],
            Self::SendChannelReestablish { .. } => vec![
                VariableType::ChannelId,        // channel_id
                VariableType::CommitmentNumber, // next_commitment_number
                VariableType::CommitmentNumber, // next_revocation_number
                VariableType::Point,            // my_current_per_commitment_point
            ],
            Self::SendCommitmentSigned { .. } => vec![
                VariableType::ChannelId, // channel_id
            ],
            Self::SendRevokeAndAck => vec![
                VariableType::ChannelId,  // channel_id
                VariableType::PrivateKey, // per_commitment_secret
                VariableType::Point,      // next_per_commitment_point
            ],
            Self::SettleChannel => vec![
                VariableType::ChannelId,  // channel_id
                VariableType::PrivateKey, // per_commitment_seed
            ],
            Self::RecvShutdown => vec![VariableType::SentShutdown],
            Self::SendClosingComplete => vec![
                VariableType::ChannelId,   // channel_id
                VariableType::Bytes,       // closer_scriptpubkey
                VariableType::Bytes,       // closee_scriptpubkey
                VariableType::Amount,      // fee_satoshis
                VariableType::BlockHeight, // locktime
            ],
            Self::SendClosingSigned { .. } => vec![
                VariableType::ChannelId, // channel_id
                VariableType::Bytes,     // local_scriptpubkey
                VariableType::Bytes,     // remote_scriptpubkey
                VariableType::Amount,    // fee_satoshis
                VariableType::Amount,    // min_fee_satoshis
                VariableType::Amount,    // max_fee_satoshis
            ],
            Self::RecvClosingSigned => vec![
                VariableType::ChannelId, // channel_id
                VariableType::Bytes,     // local_scriptpubkey
                VariableType::Bytes,     // remote_scriptpubkey
                VariableType::Amount,    // fee_satoshis
            ],
            Self::SendGossipTimestampFilter => vec![
                VariableType::ChainHash, // chain_hash
                VariableType::Timestamp, // first_timestamp
                VariableType::Timestamp, // timestamp_range
            ],
            Self::SendQueryChannelRange { .. } => vec![
                VariableType::ChainHash,   // chain_hash
                VariableType::BlockHeight, // first_blocknum
                VariableType::BlockHeight, // number_of_blocks
                VariableType::U8,          // query_option_flags
                VariableType::Bytes,       // raw_query_option
            ],
            Self::SendReplyChannelRange => vec![
                VariableType::ChainHash,      // chain_hash
                VariableType::BlockHeight,    // first_blocknum
                VariableType::BlockHeight,    // number_of_blocks
                VariableType::U8,             // sync_complete
                VariableType::ShortChannelId, // short_channel_id
            ],
            Self::SendQueryShortChannelIds { .. } => vec![
                VariableType::ChainHash,      // chain_hash
                VariableType::ShortChannelId, // short_channel_id
                VariableType::U8,             // query_flag
                VariableType::Bytes,          // raw_encoded_short_ids
                VariableType::Bytes,          // raw_encoded_query_flags
            ],
            Self::SendReplyShortChannelIdsEnd => vec![
                VariableType::ChainHash, // chain_hash
                VariableType::U8,        // full_information
            ],
            Self::SendShutdown | Self::SendError | Self::SendWarning => vec![
                VariableType::ChannelId, // channel_id
                VariableType::Bytes,     // scriptpubkey or message data
            ],
            Self::RecvAcceptChannel => vec![VariableType::SentOpenChannel],
            Self::RecvFundingSigned => vec![VariableType::SentFundingCreated],
            Self::BroadcastTransaction | Self::LookupShortChannelId => {
                vec![VariableType::FundingTransaction]
            }
            Self::BroadcastCommitment { .. } => vec![VariableType::ChannelId],
        }
    }

    /// Returns extraction operations for compound variable types.
    ///
    /// For example, `RecvAcceptChannel` produces an `AcceptChannel` compound
    /// variable, so this returns `ExtractAcceptChannel` operations for each
    /// field.  Non-compound operations return an empty vec.
    #[must_use]
    pub fn extractable_fields(&self) -> Vec<(Operation, VariableType)> {
        match self {
            Self::LoadAmount(_)
            | Self::LoadShortChannelId(_)
            | Self::LoadFeeratePerKw(_)
            | Self::LoadBlockHeight(_)
            | Self::LoadTimestamp(_)
            | Self::LoadForwardingFee(_)
            | Self::LoadU16(_)
            | Self::LoadU8(_)
            | Self::LoadBytes(_)
            | Self::LoadFeatures(_)
            | Self::LoadPrivateKey(_)
            | Self::LoadChannelId(_)
            | Self::LoadHtlcId(_)
            | Self::LoadCommitmentNumber(_)
            | Self::LoadPaymentHash(_)
            | Self::LoadPaymentSecret(_)
            | Self::LoadPaymentPreimage(_)
            | Self::LoadShutdownScript(_)
            | Self::LoadChannelType(_)
            | Self::LoadTargetPubkeyFromContext
            | Self::LoadOurPubkeyFromContext
            | Self::LoadChainHashFromContext
            | Self::LoadChainHash(_)
            | Self::DerivePoint
            | Self::DerivePaymentHash
            | Self::DerivePerCommitmentSecret
            | Self::ExtractAcceptChannel(_)
            | Self::CreateFundingTransaction
            | Self::DeriveTemporaryChannelIdV2
            | Self::DeriveChannelIdV2
            | Self::BuildOpenChannel
            | Self::BuildChannelAnnouncement { .. }
            | Self::BuildNodeAnnouncement { .. }
            | Self::BuildChannelUpdate { .. }
            | Self::BuildAnnouncementSignatures { .. }
            | Self::SendMessage
            | Self::SendOpenChannel
            | Self::SendFundingCreated { .. }
            | Self::SendChannelReady { .. }
            | Self::SendUpdateAddHtlc { .. }
            | Self::SendUpdateFulfillHtlc
            | Self::SendUpdateFailHtlc
            | Self::SendUpdateFailMalformedHtlc
            | Self::SendUpdateFee
            | Self::SendChannelReestablish { .. }
            | Self::SendCommitmentSigned { .. }
            | Self::SendRevokeAndAck
            | Self::SettleChannel
            | Self::SendShutdown
            | Self::SendError
            | Self::SendWarning
            | Self::Reconnect
            | Self::RecvShutdown
            | Self::SendGossipTimestampFilter
            | Self::SendQueryChannelRange { .. }
            | Self::SendReplyChannelRange
            | Self::SendQueryShortChannelIds { .. }
            | Self::SendReplyShortChannelIdsEnd
            | Self::SendClosingComplete
            | Self::RecvClosingSig
            | Self::SendClosingSigned { .. }
            | Self::RecvClosingSigned
            | Self::RecvFundingSigned
            | Self::RecvChannelReady
            | Self::MineBlocks(_)
            | Self::BroadcastTransaction
            | Self::BroadcastCommitment { .. }
            | Self::LookupShortChannelId => vec![],

            Self::RecvAcceptChannel => AcceptChannelField::ALL
                .iter()
                .map(|&f| (Self::ExtractAcceptChannel(f), f.output_type()))
                .collect(),
        }
    }

    /// Returns `true` if this operation has I/O side effects and therefore
    /// cannot be dropped by DCE.
    #[must_use]
    pub fn has_side_effects(&self) -> bool {
        match self {
            Self::LoadAmount(_)
            | Self::LoadShortChannelId(_)
            | Self::LoadFeeratePerKw(_)
            | Self::LoadBlockHeight(_)
            | Self::LoadTimestamp(_)
            | Self::LoadForwardingFee(_)
            | Self::LoadU16(_)
            | Self::LoadU8(_)
            | Self::LoadBytes(_)
            | Self::LoadFeatures(_)
            | Self::LoadPrivateKey(_)
            | Self::LoadChannelId(_)
            | Self::LoadHtlcId(_)
            | Self::LoadCommitmentNumber(_)
            | Self::LoadPaymentHash(_)
            | Self::LoadPaymentSecret(_)
            | Self::LoadPaymentPreimage(_)
            | Self::LoadShutdownScript(_)
            | Self::LoadChannelType(_)
            | Self::LoadTargetPubkeyFromContext
            | Self::LoadOurPubkeyFromContext
            | Self::LoadChainHashFromContext
            | Self::LoadChainHash(_)
            | Self::DerivePoint
            | Self::DerivePaymentHash
            | Self::DerivePerCommitmentSecret
            | Self::ExtractAcceptChannel(_)
            | Self::DeriveTemporaryChannelIdV2
            | Self::DeriveChannelIdV2
            | Self::BuildOpenChannel
            | Self::BuildChannelAnnouncement { .. }
            | Self::BuildNodeAnnouncement { .. }
            | Self::BuildChannelUpdate { .. }
            | Self::BuildAnnouncementSignatures { .. }
            | Self::LookupShortChannelId => false,
            Self::CreateFundingTransaction
            | Self::SendMessage
            | Self::SendOpenChannel
            | Self::SendFundingCreated { .. }
            | Self::SendChannelReady { .. }
            | Self::SendUpdateAddHtlc { .. }
            | Self::SendUpdateFulfillHtlc
            | Self::SendUpdateFailHtlc
            | Self::SendUpdateFailMalformedHtlc
            | Self::SendUpdateFee
            | Self::SendChannelReestablish { .. }
            | Self::SendCommitmentSigned { .. }
            | Self::SendRevokeAndAck
            | Self::SettleChannel
            | Self::SendShutdown
            | Self::Reconnect
            | Self::RecvShutdown
            | Self::SendGossipTimestampFilter
            | Self::SendQueryChannelRange { .. }
            | Self::SendReplyChannelRange
            | Self::SendQueryShortChannelIds { .. }
            | Self::SendReplyShortChannelIdsEnd
            | Self::SendClosingComplete
            | Self::RecvClosingSig
            | Self::SendClosingSigned { .. }
            | Self::RecvClosingSigned
            | Self::SendError
            | Self::SendWarning
            | Self::RecvAcceptChannel
            | Self::RecvFundingSigned
            | Self::RecvChannelReady
            | Self::MineBlocks(_)
            | Self::BroadcastTransaction
            | Self::BroadcastCommitment { .. } => true,
        }
    }

    /// Returns `true` if this operation's result depends only on its inputs.
    /// An operation that also reads external state cannot be deduplicated by
    /// CSE even when it is free of side effects, and its position in the
    /// program is meaningful.
    #[must_use]
    pub fn depends_only_on_inputs(&self) -> bool {
        match self {
            // The program context is recorded before the Nyx snapshot and does
            // not change during execution, so the context loads behave like
            // the literal loads above.
            Self::LoadAmount(_)
            | Self::LoadShortChannelId(_)
            | Self::LoadFeeratePerKw(_)
            | Self::LoadBlockHeight(_)
            | Self::LoadTimestamp(_)
            | Self::LoadForwardingFee(_)
            | Self::LoadU16(_)
            | Self::LoadU8(_)
            | Self::LoadBytes(_)
            | Self::LoadFeatures(_)
            | Self::LoadPrivateKey(_)
            | Self::LoadChannelId(_)
            | Self::LoadHtlcId(_)
            | Self::LoadCommitmentNumber(_)
            | Self::LoadPaymentHash(_)
            | Self::LoadPaymentSecret(_)
            | Self::LoadPaymentPreimage(_)
            | Self::LoadShutdownScript(_)
            | Self::LoadChannelType(_)
            | Self::LoadTargetPubkeyFromContext
            | Self::LoadOurPubkeyFromContext
            | Self::LoadChainHashFromContext
            | Self::LoadChainHash(_)
            | Self::DerivePoint
            | Self::DerivePaymentHash
            | Self::DerivePerCommitmentSecret
            | Self::ExtractAcceptChannel(_)
            | Self::DeriveTemporaryChannelIdV2
            | Self::DeriveChannelIdV2
            | Self::BuildOpenChannel
            | Self::BuildChannelAnnouncement { .. }
            | Self::BuildNodeAnnouncement { .. }
            | Self::BuildChannelUpdate { .. }
            | Self::BuildAnnouncementSignatures { .. }
            | Self::SendMessage
            | Self::SendOpenChannel
            | Self::SendChannelReady { .. }
            | Self::SendUpdateAddHtlc { .. }
            | Self::SendUpdateFulfillHtlc
            | Self::SendUpdateFailHtlc
            | Self::SendUpdateFailMalformedHtlc
            | Self::SendUpdateFee
            | Self::SendChannelReestablish { .. }
            | Self::SendGossipTimestampFilter
            | Self::SendReplyChannelRange
            | Self::SendReplyShortChannelIdsEnd
            | Self::SendShutdown
            | Self::SendWarning => true,
            // `CreateFundingTransaction` selects coins from the wallet, whose
            // contents change as transactions are created and broadcast.
            // `SendFundingCreated` builds its message from the recorded
            // negotiation and channel state. The `Recv` operations read
            // whatever the target sends us. `MineBlocks` also mines whatever
            // the private mempool holds, `BroadcastTransaction` dedups against
            // it, and `LookupShortChannelId` reads chain state.
            Self::CreateFundingTransaction
            | Self::SendFundingCreated { .. }
            | Self::SendCommitmentSigned { .. }
            | Self::SendRevokeAndAck
            | Self::SettleChannel
            | Self::Reconnect
            | Self::SendQueryChannelRange { .. }
            | Self::SendQueryShortChannelIds { .. }
            | Self::RecvShutdown
            | Self::SendClosingComplete
            | Self::RecvClosingSig
            | Self::SendClosingSigned { .. }
            | Self::RecvClosingSigned
            | Self::SendError
            | Self::RecvAcceptChannel
            | Self::RecvFundingSigned
            | Self::RecvChannelReady
            | Self::MineBlocks(_)
            | Self::BroadcastTransaction
            | Self::BroadcastCommitment { .. }
            | Self::LookupShortChannelId => false,
        }
    }

    /// Returns `true` if this operation is free of side effects and depends
    /// only on its inputs. Only pure operations may be merged by CSE or
    /// reordered freely.
    #[must_use]
    pub fn is_pure(&self) -> bool {
        !self.has_side_effects() && self.depends_only_on_inputs()
    }

    /// Returns true if this operation has parameters that can be mutated
    /// by `OperationParamMutator`.
    #[must_use]
    pub fn is_param_mutable(&self) -> bool {
        match self {
            Self::LoadAmount(_)
            | Self::LoadShortChannelId(_)
            | Self::LoadFeeratePerKw(_)
            | Self::LoadBlockHeight(_)
            | Self::LoadTimestamp(_)
            | Self::LoadForwardingFee(_)
            | Self::LoadU16(_)
            | Self::LoadU8(_)
            | Self::LoadBytes(_)
            | Self::LoadFeatures(_)
            | Self::LoadPrivateKey(_)
            | Self::LoadChannelId(_)
            | Self::LoadHtlcId(_)
            | Self::LoadCommitmentNumber(_)
            | Self::LoadPaymentHash(_)
            | Self::LoadPaymentSecret(_)
            | Self::LoadPaymentPreimage(_)
            | Self::LoadShutdownScript(_)
            | Self::LoadChannelType(_)
            | Self::ExtractAcceptChannel(_)
            | Self::BuildNodeAnnouncement { .. }
            | Self::BuildChannelAnnouncement { .. }
            | Self::BuildChannelUpdate { .. }
            | Self::BuildAnnouncementSignatures { .. }
            | Self::SendChannelReady { .. }
            | Self::SendUpdateAddHtlc { .. }
            | Self::SendFundingCreated { .. }
            | Self::SendCommitmentSigned { .. }
            | Self::SendClosingSigned { .. }
            | Self::SendChannelReestablish { .. }
            | Self::SendQueryChannelRange { .. }
            | Self::SendQueryShortChannelIds { .. }
            | Self::LoadChainHash(_)
            | Self::MineBlocks(_) => true,

            Self::LoadTargetPubkeyFromContext
            | Self::LoadOurPubkeyFromContext
            | Self::LoadChainHashFromContext
            | Self::DerivePoint
            | Self::DerivePaymentHash
            | Self::DerivePerCommitmentSecret
            | Self::CreateFundingTransaction
            | Self::DeriveTemporaryChannelIdV2
            | Self::DeriveChannelIdV2
            | Self::BuildOpenChannel
            | Self::SendMessage
            | Self::SendOpenChannel
            | Self::SendUpdateFulfillHtlc
            | Self::SendUpdateFailHtlc
            | Self::SendUpdateFailMalformedHtlc
            | Self::SendUpdateFee
            | Self::Reconnect
            | Self::SendGossipTimestampFilter
            | Self::SendReplyChannelRange
            | Self::SendReplyShortChannelIdsEnd
            | Self::RecvShutdown
            | Self::SendClosingComplete
            | Self::RecvClosingSig
            | Self::RecvClosingSigned
            | Self::SendRevokeAndAck
            | Self::SettleChannel
            | Self::SendShutdown
            | Self::SendError
            | Self::SendWarning
            | Self::RecvAcceptChannel
            | Self::RecvFundingSigned
            | Self::RecvChannelReady
            | Self::BroadcastTransaction
            | Self::BroadcastCommitment { .. }
            | Self::LookupShortChannelId => false,
        }
    }
}

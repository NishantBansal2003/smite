//! IR program executor.
//!
//! Executes an IR program against a target node over an established connection,
//! producing side effects (sending/receiving messages).

use bitcoin::hashes::{Hash, sha256::Hash as Sha256};
use bitcoin::secp256k1::ecdsa::Signature;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::{OutPoint, ScriptBuf, Txid};
use smite::bitcoin::{BitcoinCli, TxBlockPosition, Utxo};
use smite::bolt::{
    AcceptChannel, AnnouncementSignatures, BigSize, ChannelAnnouncement, ChannelId, ChannelReady,
    ChannelReadyTlvs, ChannelReestablish, ChannelReestablishTlvs, ChannelUpdate, ClosingComplete,
    ClosingSig, ClosingSigned, ClosingSignedTlvs, ClosingTlvs, CommitmentSigned,
    CommitmentSignedTlvs, EncodedShortIds, Features, FromMessage, FundingCreated, FundingSigned,
    GossipTimestampFilter, Init, InitTlvs, Message, MessageType, NodeAnnouncement, OpenChannel,
    OpenChannelTlvs, Pong, QueryChannelRange, QueryChannelRangeTlvs, QueryShortChannelIds,
    QueryShortChannelIdsTlvs, ReplyChannelRange, ReplyChannelRangeTlvs, ReplyShortChannelIdsEnd,
    RevokeAndAck, ShortChannelId, Shutdown, TemporaryChannelId, UpdateAddHtlc, UpdateAddHtlcTlvs,
    UpdateFailHtlc, UpdateFailHtlcTlvs, UpdateFailMalformedHtlc, UpdateFee, UpdateFulfillHtlc,
    UpdateFulfillHtlcTlvs, Warning, WireFormat,
};
use smite::channel_state::ChannelState;
use smite::channel_tx::{
    ChannelConfig, FundingTransaction, HolderCommitmentSig, HolderIdentity, Htlc,
    PendingHtlcUpdate, Side, build_funding_transaction, per_commitment_secret,
};
use smite::noise::{ConnectionError, NoiseConnection};
use smite::onion::{HopPayload, OnionBuilder};
use smite::oracles::{
    AcceptChannelContext, AcceptChannelOracle, ChannelReadyContext, ChannelReadyOracle,
    FundingSignedContext, FundingSignedOracle, Oracle,
};
use smite::pending_channel::{KeyOrigin, PendingChannel};
use smite::violation::Violation;

use super::targets::TargetRpc;
use smite_ir::operation::{AcceptChannelField, CommitmentSource};
use smite_ir::{Malformation, Operation, Program, Variable, VariableType};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

/// The timeout used when receiving messages from the target. We will wait this
/// long to receive an expected message before aborting program execution.
///
/// To determine the timeout value, we measured target response times to
/// `open_channel` (`accept_channel` response) and `funding_created`
/// (`funding_signed` response) within the Nyx VM while running a fuzzing
/// campaign that saturated all CPU cores. The *maximum* response times observed
/// were:
/// - LDK: 3ms `accept_channel`; 3ms `funding_signed`
/// - LND: 68ms `accept_channel`; 5ms `funding_signed`
/// - CLN: 142ms `accept_channel`; 179ms `funding_signed`
/// - Eclair: 444ms `accept_channel`; 288ms `funding_signed`
///
/// Thus a timeout of 1s provides more than a 2x buffer over the slowest
/// observed response times.
///
/// TODO: Once HTLC/commitment operations are supported, measure response times
/// for commitment operations and increase timeout if needed.
///
/// TODO: Investigate optimizations to the Eclair workload and remeasure
/// response times to see if timeout can be decreased further.
pub const RECV_IDLE_TIMEOUT: Duration = Duration::from_secs(1);

/// The timeout used when receiving a `channel_ready` message from the target.
///
/// Most targets poll for new blocks every 2s or less, so 5s is enough time to
/// wait for their `channel_ready` after mining the funding transaction.
///
/// FIXME: CLN polls every 30s, so this timeout is not enough for CLN. Look into
/// reconfiguring or patching CLN to poll more frequently.
pub const RECV_CHANNEL_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for the waits inside [`settle_channel`], where the counterparty may
/// resolve or relay an HTLC back to us.
///
/// Longer than [`RECV_IDLE_TIMEOUT`] because a target may hold an HTLC behind a
/// forwarding delay before relaying it: ldk-node forwards a `route_to_self` HTLC
/// only after its background processor's initial ~2s batch delay. Like
/// [`RECV_CHANNEL_READY_TIMEOUT`], this only costs its full duration when nothing
/// arrives; a target that resolves promptly returns well before it, so fuzzing
/// throughput is unaffected in the common case.
pub const SETTLE_RESOLUTION_TIMEOUT: Duration = Duration::from_secs(5);

/// Abstraction over bitcoin-cli operations, allowing mock implementations in tests.
pub trait BitcoinRpc {
    /// Mines the given number of blocks, including any transactions in the
    /// `private_mempool` in the first block.
    fn mine_blocks(&mut self, num_blocks: u8, private_mempool: &[String]);

    /// Returns the wallet's spendable UTXOs.
    #[must_use]
    fn get_utxos(&mut self) -> Vec<Utxo>;

    /// Returns the scriptPubKey for a newly generated wallet address.
    #[must_use]
    fn get_new_address_script_pubkey(&mut self) -> ScriptBuf;

    /// Signs and broadcasts a transaction. Returns hex-encoded raw transaction
    /// if it is consensus-valid but rejected by mempool policy, so it can be
    /// added to the `private_mempool`; returns `None` if it was broadcast or is
    /// already confirmed.
    #[must_use]
    fn sign_and_broadcast_tx(&mut self, tx: &bitcoin::Transaction) -> Option<String>;

    /// Locks the given outpoints so subsequent [`get_utxos`](Self::get_utxos)
    /// calls exclude them, preventing independently built transactions from
    /// reusing the same coins.
    fn lock_utxos(&mut self, outpoints: &[OutPoint]);

    /// Returns the number of confirmations for the transaction with the given
    /// txid, or `0` if it is unconfirmed or unknown to the node.
    #[must_use]
    fn get_transaction_confirmations(&mut self, txid: Txid) -> u32;

    /// Returns the current best-chain block height.
    #[must_use]
    fn get_block_count(&mut self) -> u32;

    /// Returns the confirmed block position of the transaction with the given
    /// txid, or `None` if it is unconfirmed or unknown to the node.
    fn get_transaction_block_position(&mut self, txid: Txid) -> Option<TxBlockPosition>;
}

impl BitcoinRpc for BitcoinCli {
    fn mine_blocks(&mut self, num_blocks: u8, private_mempool: &[String]) {
        BitcoinCli::mine_blocks(self, num_blocks, private_mempool);
    }

    fn get_utxos(&mut self) -> Vec<Utxo> {
        BitcoinCli::get_utxos(self)
    }

    fn get_new_address_script_pubkey(&mut self) -> ScriptBuf {
        BitcoinCli::get_new_address_script_pubkey(self)
    }

    fn sign_and_broadcast_tx(&mut self, tx: &bitcoin::Transaction) -> Option<String> {
        BitcoinCli::sign_and_broadcast_tx(self, tx)
    }

    fn lock_utxos(&mut self, outpoints: &[OutPoint]) {
        BitcoinCli::lock_utxos(self, outpoints);
    }

    fn get_transaction_confirmations(&mut self, txid: Txid) -> u32 {
        BitcoinCli::get_transaction_confirmations(self, txid)
    }

    fn get_block_count(&mut self) -> u32 {
        BitcoinCli::get_block_count(self)
    }

    fn get_transaction_block_position(&mut self, txid: Txid) -> Option<TxBlockPosition> {
        BitcoinCli::get_transaction_block_position(self, txid)
    }
}

/// State captured during snapshot setup, available to IR programs at execution
/// time via `LoadContext*` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramContext {
    /// Target node's identity public key.
    pub target_pubkey: PublicKey,
    /// Our own node identity public key, as the Noise handshake presented it.
    pub our_pubkey: PublicKey,
    /// Chain hash (genesis block hash).
    pub chain_hash: [u8; 32],
    /// Current block height at snapshot time.
    pub block_height: u32,
    /// Features negotiated between the target node and Smite. Even and odd
    /// feature bits are treated equivalently, and the distinction carries no
    /// meaning here.
    pub negotiated_features: Features,
}

/// Abstraction over a Noise-encrypted connection, allowing mock implementations
/// in tests.
pub trait Connection {
    /// Sends an encrypted message.
    ///
    /// # Errors
    ///
    /// Returns an error if the send fails.
    fn send_message(&mut self, msg: &[u8]) -> Result<(), ConnectionError>;

    /// Receives and decrypts the next message.
    ///
    /// # Errors
    ///
    /// Returns an error if the receive fails.
    fn recv_message(&mut self) -> Result<Vec<u8>, ConnectionError>;

    /// Sets the read timeout applied to subsequent `recv_message` calls. `None`
    /// makes reads block indefinitely.
    ///
    /// # Errors
    ///
    /// Returns an error if the timeout cannot be set.
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<(), ConnectionError>;

    /// Returns the current read timeout or `None` if reads block indefinitely.
    ///
    /// # Errors
    ///
    /// Returns an error if the timeout cannot be read.
    fn read_timeout(&self) -> Result<Option<Duration>, ConnectionError>;

    /// Drops this connection and dials the same peer again.
    ///
    /// # Errors
    ///
    /// Returns an error if the reconnect fails, leaving the connection
    /// unusable.
    fn reconnect(&mut self) -> Result<(), ConnectionError>;
}

impl Connection for NoiseConnection {
    fn send_message(&mut self, msg: &[u8]) -> Result<(), ConnectionError> {
        NoiseConnection::send_message(self, msg)
    }

    fn recv_message(&mut self) -> Result<Vec<u8>, ConnectionError> {
        NoiseConnection::recv_message(self)
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<(), ConnectionError> {
        NoiseConnection::set_read_timeout(self, timeout)
    }

    fn read_timeout(&self) -> Result<Option<Duration>, ConnectionError> {
        NoiseConnection::read_timeout(self)
    }

    fn reconnect(&mut self) -> Result<(), ConnectionError> {
        NoiseConnection::reconnect(self)
    }
}

/// Error from executing an IR program.
///
/// These represent target-side behavior or transport failures. Invariant
/// violations of the program itself cause panics instead.
#[derive(Debug, thiserror::Error)]
pub enum ExecuteError {
    /// Connection or send/receive failure.
    #[error("connection: {0}")]
    Connection(#[from] smite::noise::ConnectionError),

    /// Failed to decode a received message.
    #[error("decode: {0}")]
    Decode(#[from] smite::bolt::BoltError),

    /// Received a different message type than expected.
    #[error("unexpected message: expected {expected}, got {got}")]
    UnexpectedMessage {
        expected: MessageType,
        got: MessageType,
    },

    /// The target sent a BOLT `error`.
    #[error("peer error on {:?}: {}", .0.channel_id, .0.message().unwrap_or("<non-utf8>"))]
    PeerError(smite::bolt::Error),

    /// Wallet UTXOs could not cover the funding amount and fees.
    #[error("funding: {0}")]
    InsufficientFunds(#[from] smite::channel_tx::InsufficientFunds),

    /// Failed to apply a queued HTLC update to a commitment.
    #[error("commitment: {0}")]
    Commitment(#[from] smite::channel_tx::CommitmentError),

    /// The target broke a protocol invariant. Surfaced to the scenario as a
    /// failure; see [`Violation`] for the full catalog of target-bug findings.
    #[error(transparent)]
    Violation(#[from] Violation),
}

/// Gossip the target has told us about, and the gossip queries we have sent it
/// that still await their answers.
#[derive(Debug, Default)]
pub struct GossipState {
    /// `short_channel_id`s learnt from `reply_channel_range`,
    /// `channel_announcement` and `channel_update`.
    pub known_short_channel_ids: HashSet<ShortChannelId>,
    /// Node ids learnt from `channel_announcement` and `node_announcement`.
    pub known_node_ids: HashSet<PublicKey>,
    /// Block after the last one our outstanding `query_channel_range` asks
    /// about, until a `reply_channel_range` reaching it arrives. BOLT 7 forbids
    /// sending another query until then.
    pub channel_range_query_end: Option<u64>,
    /// Whether our outstanding `query_short_channel_ids` still awaits its
    /// `reply_short_channel_ids_end`. BOLT 7 forbids sending another until it
    /// arrives.
    pub short_channel_ids_query_pending: bool,
}

/// Negotiations associated with one `temporary_channel_id`.
#[derive(Default)]
struct ChannelNegotiation {
    /// Current negotiation, if any.
    live: Option<PendingChannel>,
    /// Failed negotiations whose `accept_channel` may still be in flight.
    awaiting_orphan_reply: VecDeque<PendingChannel>,
}

impl ChannelNegotiation {
    /// Fails the live negotiation, preserving it only if its reply may be in flight.
    fn fail(&mut self) {
        if let Some(pending) = self.live.take()
            && pending.accept_channel.is_none()
        {
            self.awaiting_orphan_reply.push_back(pending);
        }
    }
}

/// Executes IR programs against a target over an established connection.
pub struct Executor<C, B, R> {
    /// Connection used to send and receive Lightning messages.
    conn: C,
    /// Interface to bitcoind for wallet and chain operations.
    bitcoin_cli: B,
    /// Interface for interacting with the target node through RPC.
    rpc: R,
    /// Immutable state captured during snapshot setup.
    context: ProgramContext,
    /// Channel states maintained implicitly across program execution, keyed by
    /// `ChannelId`. Created by the funding flow and initialized with the
    /// channel's static configuration and initial commitment state, then
    /// updated as commitments are exchanged and revoked.
    channel_states: HashMap<ChannelId, ChannelState>,
    /// Every pubkey revealed on the wire by either side, mapped to its origin.
    /// We may send the same pubkey more than once, keeping its first origin.
    /// The target must not send a pubkey whose private key is or will be known.
    revealed_pubkeys: HashMap<PublicKey, KeyOrigin>,
    /// Every `short_channel_id` revealed on the wire, both advertised aliases
    /// and derived real ones, mapped to the channel that owns it. The target
    /// must not reuse one across channels.
    revealed_scids: HashMap<ShortChannelId, ChannelId>,
    /// Negotiation state captured during program execution, keyed by
    /// `temporary_channel_id`, so the funding flow can build commitments from
    /// the parameters actually sent on the wire.
    negotiations: HashMap<TemporaryChannelId, ChannelNegotiation>,
    /// Transactions stored outside Bitcoin Core's mempool, typically because they
    /// were rejected by mempool policy, to be included in the next `MineBlocks`
    /// operation. Each is stored as `(txid, raw_hex)`: re-signing the same
    /// transaction can change its raw hex, but the txid stays the same, so
    /// deduplication keys on the txid while the raw hex is what gets mined.
    private_mempool: Vec<(Txid, String)>,
    /// Transactions broadcast but not yet mined. Unlike `private_mempool`,
    /// which only holds what Bitcoin Core's mempool rejected, this tracks every
    /// broadcast.
    unmined_txids: HashSet<Txid>,
    /// Transactions broadcast and since mined.
    mined_txids: HashSet<Txid>,
    /// Gossip learnt from the target and gossip queries awaiting its answers,
    /// updated wherever a message is received.
    gossip: GossipState,
    /// Channels which the target has closed or we have failed. Remembered so an
    /// already-in-flight `channel_ready` is ignored rather than reported as an
    /// unknown-channel violation.
    closed_channels: HashSet<ChannelId>,
    /// Payment preimages learnt during execution, keyed by their payment hash,
    /// so received-HTLC outputs can be swept on-chain after a force close.
    known_preimages: HashMap<[u8; 32], [u8; 32]>,
    /// HTLC-success transactions queued by a `BroadcastCommitment`, held back
    /// until the commitment they spend is confirmed, since a second-stage HTLC
    /// tx cannot enter the mempool before then (its relative timelock).
    pending_htlc_sweeps: Vec<PendingHtlcSweep>,
    /// Counterparty HTLC-timeout claims on outputs the target was meant to
    /// sweep, queued by a `BroadcastCommitment` and broadcast once their
    /// timelock matures. If one confirms, we (the counterparty) took an output
    /// the target should have recovered — the target lost those funds, which
    /// `verify_settlement` reports.
    adversary_sweeps: Vec<AdversarySweep>,
}

/// A counterparty HTLC-timeout claim on a target-owed output, broadcast once
/// its timelock matures. If it confirms, the target failed to claim the output
/// in time and we took it: a settlement loss.
struct AdversarySweep {
    /// The fully-witnessed second-stage HTLC-timeout transaction.
    tx: bitcoin::Transaction,
    /// Txid of the commitment whose HTLC output it spends.
    commitment_txid: Txid,
    /// The HTLC output on that commitment it claims.
    target_vout: u32,
    /// Absolute height (`cltv_expiry`) before which the transaction is
    /// non-final, so it cannot be broadcast until the chain reaches it.
    cltv_expiry: u32,
    /// Set once broadcast, so it is not re-sent — bitcoind would reject a
    /// duplicate, and the one broadcast is what `verify_settlement` checks.
    broadcast: bool,
}

/// An HTLC-success transaction awaiting its commitment's confirmation before it
/// can be broadcast.
struct PendingHtlcSweep {
    /// The second-stage HTLC-success transaction to broadcast once valid.
    tx: bitcoin::Transaction,
    /// Txid of the commitment whose output it spends; it can be broadcast once
    /// that commitment is confirmed.
    commitment_txid: Txid,
    /// Output on the commitment the counterparty becomes entitled to claim once
    /// this sweep reveals the preimage on-chain: the forward HTLC we offered it.
    forward_vout: Option<u32>,
}

impl<C: Connection, B: BitcoinRpc, R: TargetRpc> Executor<C, B, R> {
    /// Creates an executor with the given connection, bitcoin-cli handle,
    /// program context, and target RPC handle. Channel state and negotiations
    /// start empty.
    pub fn new(conn: C, bitcoin_cli: B, rpc: R, context: ProgramContext) -> Self {
        let revealed_pubkeys = HashMap::from([(
            context.target_pubkey,
            KeyOrigin::TargetStatic {
                channel: TemporaryChannelId::ALL,
                field: "node_pubkey",
            },
        )]);

        Self {
            conn,
            bitcoin_cli,
            rpc,
            context,
            channel_states: HashMap::new(),
            negotiations: HashMap::new(),
            revealed_pubkeys,
            revealed_scids: HashMap::new(),
            private_mempool: Vec::new(),
            unmined_txids: HashSet::new(),
            mined_txids: HashSet::new(),
            gossip: GossipState::default(),
            closed_channels: HashSet::new(),
            known_preimages: HashMap::new(),
            pending_htlc_sweeps: Vec::new(),
            adversary_sweeps: Vec::new(),
        }
    }

    /// Returns a mutable reference to the underlying connection.
    pub fn conn_mut(&mut self) -> &mut C {
        &mut self.conn
    }

    /// Broadcasts any queued HTLC-success transactions whose commitment has
    /// since confirmed, so their relative timelock is satisfied. Each one that
    /// goes out reveals its preimage on-chain, so the forward HTLC we offered
    /// the counterparty becomes an output it is now entitled to claim: that
    /// output is added to the matching commitment's settlement record.
    fn flush_pending_htlc_sweeps(&mut self) {
        let mut still_pending = Vec::new();
        for sweep in std::mem::take(&mut self.pending_htlc_sweeps) {
            if self
                .bitcoin_cli
                .get_transaction_confirmations(sweep.commitment_txid)
                == 0
            {
                still_pending.push(sweep);
                continue;
            }

            let txid = sweep.tx.compute_txid();
            if let Some(hex) = self.bitcoin_cli.sign_and_broadcast_tx(&sweep.tx)
                && !self.private_mempool.iter().any(|(t, _)| *t == txid)
            {
                self.private_mempool.push((txid, hex));
            }
            self.unmined_txids.insert(txid);
            log::debug!(
                "released htlc-success sweep {txid} for commitment {}; paired forward leg vout {:?}",
                sweep.commitment_txid,
                sweep.forward_vout,
            );
        }
        self.pending_htlc_sweeps = still_pending;
    }

    /// Broadcasts any queued counterparty HTLC-timeout claims whose commitment
    /// has confirmed and whose `cltv_expiry` height the chain has reached, so
    /// they are final. Each spends an output the target was meant to sweep; a
    /// claim that then confirms is a settlement loss, reported by
    /// [`Self::verify_settlement`]. A sweep is attempted once: if the target
    /// already took the output, our broadcast is simply rejected and never
    /// confirms, so it is not counted as a loss.
    fn release_adversary_sweeps(&mut self) {
        let height = self.bitcoin_cli.get_block_count();
        for sweep in &mut self.adversary_sweeps {
            if sweep.broadcast
                || height < sweep.cltv_expiry
                || self
                    .bitcoin_cli
                    .get_transaction_confirmations(sweep.commitment_txid)
                    == 0
            {
                continue;
            }
            let txid = sweep.tx.compute_txid();
            if let Some(hex) = self.bitcoin_cli.sign_and_broadcast_tx(&sweep.tx)
                && !self.private_mempool.iter().any(|(t, _)| *t == txid)
            {
                self.private_mempool.push((txid, hex));
            }
            self.unmined_txids.insert(txid);
            sweep.broadcast = true;
            log::debug!(
                "broadcast adversary htlc-timeout {txid} for commitment {} vout {}",
                sweep.commitment_txid,
                sweep.target_vout,
            );
        }
    }

    /// Checks that no commitment we broadcast let us take an output the target
    /// should have recovered — the actual fund-loss property, decided from chain
    /// state alone (the check mines nothing and waits for nothing, so advancing
    /// timelocks and giving the target room to act are the program's
    /// responsibility).
    ///
    /// For an HTLC we offered on a commitment we force-closed, rather than demand
    /// the target sweep it within an arbitrary window (it may economically defer
    /// a non-urgent claim), we queue our own HTLC-timeout claim on it. If that
    /// claim *confirmed*, we took the output the target should have had — a loss.
    /// If the target claimed it first, our claim never confirmed.
    ///
    /// # Errors
    ///
    /// Returns [`Violation::UnclaimedOutput`] for the first such output.
    pub fn verify_settlement(&mut self) -> Result<(), Violation> {
        // A counterparty HTLC-timeout claim that confirmed means we took an
        // output the target should have swept: the target lost those funds.
        for sweep in &self.adversary_sweeps {
            if self
                .bitcoin_cli
                .get_transaction_confirmations(sweep.tx.compute_txid())
                > 0
            {
                return Err(Violation::UnclaimedOutput(
                    sweep.commitment_txid,
                    sweep.target_vout,
                ));
            }
        }
        Ok(())
    }

    /// Returns `true` if `gossip_queries` was negotiated, without which a
    /// target owes no answer to our gossip queries.
    fn gossip_queries_negotiated(&self) -> bool {
        self.context
            .negotiated_features
            .supports_feature(Features::GOSSIP_QUERIES)
    }

    /// Executes an IR program against the target.
    ///
    /// # Errors
    ///
    /// Returns an error when:
    /// - a connection/send/receive operation fails
    /// - a received message fails to decode
    /// - the target sends an unexpected message type
    /// - wallet funds are insufficient to perform a channel operation
    /// - the initial commitment transaction cannot be constructed
    /// - the target commits a [`Violation`] (unknown channel, temporary
    ///   channel id reuse, opener cannot afford the commitment feerate, or
    ///   invalid counterparty signature)
    ///
    /// # Panics
    ///
    /// Panics on any invariant violation of the program:
    /// - input count does not match the operation's expected input count
    /// - input variable index out of bounds
    /// - input variable refers to a void instruction
    /// - input variable has the wrong type
    /// - `MineBlocks(0)` (panics inside `BitcoinCli::mine_blocks`)
    /// - `LoadShutdownScript(AnySegwit { .. })` with an out-of-range version or
    ///   program length (panics inside the encoder)
    /// - `LoadBytes` / `LoadFeatures` payload exceeding `MAX_MESSAGE_SIZE` (panics
    ///   inside the encoder)
    /// - `LoadPrivateKey` whose bytes are all-zero or >= the secp256k1 curve
    ///   order. Program producers keep keys in range: the builder draws them
    ///   uniformly (out of range with probability ~2^-128) and the mutator
    ///   repairs any out-of-range result.
    #[allow(clippy::too_many_lines)]
    pub fn execute(
        &mut self,
        program: &Program,
        start: std::time::Instant,
    ) -> Result<(), ExecuteError> {
        let secp = Secp256k1::new();
        let mut variables: Vec<Option<Variable>> = Vec::with_capacity(program.instructions.len());

        for instr in &program.instructions {
            let expected_count = instr.operation.input_types().len();
            assert_eq!(
                instr.inputs.len(),
                expected_count,
                "{:?}: expected {expected_count} inputs, got {}",
                instr.operation,
                instr.inputs.len(),
            );

            let result = match &instr.operation {
                // -- Load operations --
                Operation::LoadAmount(v) => Some(Variable::Amount(*v)),
                Operation::LoadShortChannelId(v) => {
                    Some(Variable::ShortChannelId(ShortChannelId::from_u64(*v)))
                }
                Operation::LoadFeeratePerKw(v) => Some(Variable::FeeratePerKw(*v)),
                Operation::LoadBlockHeight(v) => Some(Variable::BlockHeight(*v)),
                Operation::LoadTimestamp(v) => Some(Variable::Timestamp(*v)),
                Operation::LoadForwardingFee(v) => Some(Variable::ForwardingFee(*v)),
                Operation::LoadU16(v) => Some(Variable::U16(*v)),
                Operation::LoadU8(v) => Some(Variable::U8(*v)),
                Operation::LoadBytes(b) => Some(Variable::Bytes(b.clone())),
                Operation::LoadFeatures(b) => Some(Variable::Features(b.clone())),
                Operation::LoadPrivateKey(k) => Some(Variable::PrivateKey(*k)),
                Operation::LoadChannelId(id) => Some(Variable::ChannelId(ChannelId::new(*id))),
                Operation::LoadHtlcId(v) => Some(Variable::HtlcId(*v)),
                Operation::LoadCommitmentNumber(v) => Some(Variable::CommitmentNumber(*v)),
                Operation::LoadPaymentHash(h) => Some(Variable::PaymentHash(*h)),
                Operation::LoadPaymentSecret(s) => Some(Variable::PaymentSecret(*s)),
                Operation::LoadPaymentPreimage(p) => Some(Variable::PaymentPreimage(*p)),
                Operation::LoadShutdownScript(variant) => Some(Variable::Bytes(variant.encode())),
                Operation::LoadChannelType(variant) => Some(Variable::Features(variant.encode())),
                Operation::LoadTargetPubkeyFromContext => {
                    Some(Variable::Point(self.context.target_pubkey))
                }
                Operation::LoadOurPubkeyFromContext => {
                    Some(Variable::Point(self.context.our_pubkey))
                }
                Operation::LoadChainHash(h) => Some(Variable::ChainHash(*h)),
                Operation::LoadChainHashFromContext => {
                    Some(Variable::ChainHash(self.context.chain_hash))
                }

                // -- Compute operations --
                Operation::DerivePoint => {
                    let key_bytes = resolve_private_key(&variables, instr.inputs[0]);
                    let sk = SecretKey::from_slice(&key_bytes).expect("valid private key");
                    let pk = PublicKey::from_secret_key(&secp, &sk);
                    Some(Variable::Point(pk))
                }

                Operation::DerivePerCommitmentSecret => {
                    let seed = resolve_private_key(&variables, instr.inputs[0]);
                    let commitment_number = resolve_commitment_number(&variables, instr.inputs[1]);
                    Some(Variable::PrivateKey(per_commitment_secret(
                        &seed,
                        commitment_number,
                    )))
                }

                Operation::DerivePaymentHash => {
                    let preimage = resolve_payment_preimage(&variables, instr.inputs[0]);
                    let payment_hash = Sha256::hash(&preimage).to_byte_array();
                    // Remember the preimage so a received HTLC against this hash
                    // can be swept on-chain after a force close.
                    self.known_preimages.insert(payment_hash, preimage);
                    Some(Variable::PaymentHash(payment_hash))
                }

                Operation::ExtractAcceptChannel(field) => {
                    let ac = resolve_accept_channel(&variables, instr.inputs[0]);
                    Some(extract_field(ac, *field))
                }

                Operation::CreateFundingTransaction => {
                    let ft = create_funding_transaction(
                        &variables,
                        &instr.inputs,
                        &mut self.bitcoin_cli,
                    )?;
                    Some(Variable::FundingTransaction(ft))
                }

                Operation::DeriveTemporaryChannelIdV2 => {
                    let revocation_basepoint = resolve_pubkey(&variables, instr.inputs[0]);
                    Some(Variable::ChannelId(
                        ChannelId::v2_temporary_from_revocation_basepoint(&revocation_basepoint),
                    ))
                }

                Operation::DeriveChannelIdV2 => {
                    let ours = resolve_pubkey(&variables, instr.inputs[0]);
                    let theirs = resolve_pubkey(&variables, instr.inputs[1]);
                    Some(Variable::ChannelId(
                        ChannelId::v2_from_revocation_basepoints(&ours, &theirs),
                    ))
                }

                // -- Build operations --
                Operation::BuildOpenChannel => {
                    let oc = build_open_channel(&variables, &instr.inputs);
                    Some(Variable::OpenChannelMessage(oc))
                }

                Operation::BuildChannelAnnouncement { malformation } => {
                    let ca = build_channel_announcement(&variables, &instr.inputs);
                    let mut encoded = Message::ChannelAnnouncement(ca).encode();
                    apply_malformation(&mut encoded, malformation.as_ref());
                    Some(Variable::Message(encoded))
                }

                Operation::BuildNodeAnnouncement {
                    rgb_color,
                    alias,
                    malformation,
                } => {
                    let na = build_node_announcement(&variables, &instr.inputs, *rgb_color, *alias);
                    let mut encoded = Message::NodeAnnouncement(na).encode();
                    apply_malformation(&mut encoded, malformation.as_ref());
                    Some(Variable::Message(encoded))
                }

                Operation::BuildChannelUpdate { malformation } => {
                    let cu = build_channel_update(&variables, &instr.inputs);
                    let mut encoded = Message::ChannelUpdate(cu).encode();
                    apply_malformation(&mut encoded, malformation.as_ref());
                    Some(Variable::Message(encoded))
                }

                Operation::BuildAnnouncementSignatures { malformation } => {
                    let ann_sigs = build_announcement_signatures(&variables, &instr.inputs);
                    let mut encoded = Message::AnnouncementSignatures(ann_sigs).encode();
                    apply_malformation(&mut encoded, malformation.as_ref());
                    Some(Variable::Message(encoded))
                }

                // -- Act operations --
                Operation::SendMessage => {
                    let bytes = resolve_message(&variables, instr.inputs[0]);
                    let ty = u16::from_be_bytes(
                        *bytes
                            .first_chunk::<2>()
                            .expect("encoded message has a 2-byte type prefix"),
                    );
                    log::debug!(
                        "[{:?}] SendMessage: {}, {} bytes",
                        start.elapsed(),
                        MessageType::from_u16(ty),
                        bytes.len(),
                    );
                    self.conn.send_message(bytes)?;
                    None
                }

                Operation::SendOpenChannel => {
                    let oc = resolve_open_channel_message(&variables, instr.inputs[0]);
                    record_send_open_channel(
                        &mut self.negotiations,
                        &mut self.revealed_pubkeys,
                        oc,
                        variables.len(),
                    );
                    let encoded = Message::OpenChannel(oc.clone()).encode();
                    log::debug!(
                        "[{:?}] SendOpenChannel: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    Some(Variable::SentOpenChannel)
                }

                Operation::SendFundingCreated { malformation } => {
                    let encoded = build_funding_created(
                        &variables,
                        &instr.inputs,
                        &mut self.channel_states,
                        &self.closed_channels,
                        &mut self.negotiations,
                        &self.mined_txids,
                        malformation.as_ref(),
                    );
                    log::debug!(
                        "[{:?}] SendFundingCreated: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    Some(Variable::SentFundingCreated)
                }

                Operation::SendChannelReady { include_alias } => {
                    let cr = build_channel_ready(
                        &variables,
                        &instr.inputs,
                        *include_alias,
                        &mut self.channel_states,
                        &mut self.revealed_pubkeys,
                        variables.len(),
                    );
                    let encoded = Message::ChannelReady(cr).encode();
                    log::debug!(
                        "[{:?}] SendChannelReady: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendUpdateAddHtlc {
                    route_to_self,
                    malformation,
                } => {
                    let add = build_update_add_htlc(
                        &variables,
                        &instr.inputs,
                        *route_to_self,
                        &self.context,
                        &mut self.channel_states,
                    );
                    // A malformed onion still rides a well-formed `update_add_htlc`,
                    // so the HTLC is added as normal and the target fails it back
                    // as malformed; only the wire bytes are overwritten.
                    let mut encoded = Message::UpdateAddHtlc(add).encode();
                    apply_malformation(&mut encoded, malformation.as_ref());
                    log::debug!(
                        "[{:?}] SendUpdateAddHtlc: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendUpdateFulfillHtlc => {
                    let fulfill = build_update_fulfill_htlc(
                        &variables,
                        &instr.inputs,
                        &mut self.channel_states,
                    );
                    // Revealing a preimage to the target also lets us sweep the
                    // matching received HTLC on-chain after a force close.
                    let payment_hash = Sha256::hash(&fulfill.payment_preimage).to_byte_array();
                    self.known_preimages
                        .insert(payment_hash, fulfill.payment_preimage);
                    let encoded = Message::UpdateFulfillHtlc(fulfill).encode();
                    log::debug!(
                        "[{:?}] SendUpdateFulfillHtlc: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendUpdateFailHtlc => {
                    let fail =
                        build_update_fail_htlc(&variables, &instr.inputs, &mut self.channel_states);
                    let encoded = Message::UpdateFailHtlc(fail).encode();
                    log::debug!(
                        "[{:?}] SendUpdateFailHtlc: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendUpdateFailMalformedHtlc => {
                    let fail = build_update_fail_malformed_htlc(
                        &variables,
                        &instr.inputs,
                        &mut self.channel_states,
                    );
                    let encoded = Message::UpdateFailMalformedHtlc(fail).encode();
                    log::debug!(
                        "[{:?}] SendUpdateFailMalformedHtlc: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendUpdateFee => {
                    let fee = build_update_fee(&variables, &instr.inputs, &mut self.channel_states);
                    let encoded = Message::UpdateFee(fee).encode();
                    log::debug!(
                        "[{:?}] SendUpdateFee: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendCommitmentSigned { malformation } => {
                    let encoded = if let Some(m) = malformation {
                        // A malformed signature will be rejected, so the target's
                        // commitment does not advance; leave ours untouched too
                        // and send a throwaway message carrying the bad bytes.
                        let channel_id = resolve_channel_id(&variables, instr.inputs[0]);
                        let cs = CommitmentSigned {
                            channel_id,
                            signature: Signature::from_compact(&[0u8; 64])
                                .expect("zero bytes parse as a signature"),
                            htlc_signatures: Vec::new(),
                            tlvs: CommitmentSignedTlvs::default(),
                        };
                        let mut encoded = Message::CommitmentSigned(cs).encode();
                        m.apply(&mut encoded);
                        encoded
                    } else {
                        let cs = build_commitment_signed(
                            &variables,
                            &instr.inputs,
                            &mut self.conn,
                            &mut self.channel_states,
                            &mut self.revealed_pubkeys,
                            &self.closed_channels,
                            &mut ImplicitRecvState {
                                gossip: &mut self.gossip,
                                bitcoin_cli: &mut self.bitcoin_cli,
                                negotiated_features: &self.context.negotiated_features,
                                revealed_scids: &mut self.revealed_scids,
                            },
                        )?;
                        Message::CommitmentSigned(cs).encode()
                    };
                    log::debug!(
                        "[{:?}] SendCommitmentSigned: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendRevokeAndAck => {
                    let ra = build_revoke_and_ack(
                        &variables,
                        &instr.inputs,
                        &mut self.conn,
                        &mut self.channel_states,
                        &mut self.revealed_pubkeys,
                        &self.closed_channels,
                        &mut ImplicitRecvState {
                            gossip: &mut self.gossip,
                            bitcoin_cli: &mut self.bitcoin_cli,
                            negotiated_features: &self.context.negotiated_features,
                            revealed_scids: &mut self.revealed_scids,
                        },
                    )?;
                    let encoded = Message::RevokeAndAck(ra).encode();
                    log::debug!(
                        "[{:?}] SendRevokeAndAck: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SettleChannel => {
                    settle_channel(
                        &variables,
                        &instr.inputs,
                        &mut self.conn,
                        &mut self.channel_states,
                        &mut self.revealed_pubkeys,
                        &self.closed_channels,
                        &mut ImplicitRecvState {
                            gossip: &mut self.gossip,
                            bitcoin_cli: &mut self.bitcoin_cli,
                            negotiated_features: &self.context.negotiated_features,
                            revealed_scids: &mut self.revealed_scids,
                        },
                    )?;
                    log::debug!("[{:?}] SettleChannel: settled", start.elapsed());
                    None
                }

                Operation::Reconnect => {
                    log::debug!("[{:?}] Reconnect: dialling", start.elapsed());
                    reconnect(
                        &mut self.conn,
                        &mut self.channel_states,
                        &self.closed_channels,
                        &mut self.negotiations,
                        &mut self.revealed_pubkeys,
                        &mut ImplicitRecvState {
                            gossip: &mut self.gossip,
                            bitcoin_cli: &mut self.bitcoin_cli,
                            negotiated_features: &self.context.negotiated_features,
                            revealed_scids: &mut self.revealed_scids,
                        },
                        &self.context,
                    )?;
                    log::debug!("[{:?}] Reconnect: init exchanged", start.elapsed());
                    None
                }

                Operation::SendChannelReestablish { malformation } => {
                    let re =
                        build_channel_reestablish(&variables, &instr.inputs, &self.channel_states);
                    // `your_last_per_commitment_secret` is filled correctly from
                    // tracked state; a malformation overwrites it on the wire.
                    let mut encoded = Message::ChannelReestablish(re).encode();
                    apply_malformation(&mut encoded, malformation.as_ref());
                    log::debug!(
                        "[{:?}] SendChannelReestablish: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendGossipTimestampFilter => {
                    let filter = build_gossip_timestamp_filter(&variables, &instr.inputs);
                    let encoded = Message::GossipTimestampFilter(filter).encode();
                    log::debug!(
                        "[{:?}] SendGossipTimestampFilter: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendQueryChannelRange {
                    include_query_option,
                    raw_query_option,
                    await_answer,
                } => {
                    if *await_answer {
                        drain_until_channel_range_answered(
                            &mut self.conn,
                            &mut self.channel_states,
                            &mut self.revealed_pubkeys,
                            &self.closed_channels,
                            &mut ImplicitRecvState {
                                gossip: &mut self.gossip,
                                bitcoin_cli: &mut self.bitcoin_cli,
                                negotiated_features: &self.context.negotiated_features,
                                revealed_scids: &mut self.revealed_scids,
                            },
                        )?;
                    }
                    let raw = *include_query_option && *raw_query_option;
                    let query = build_query_channel_range(
                        &variables,
                        &instr.inputs,
                        *include_query_option,
                        raw,
                    );
                    // Only a well-formed query on our chain, sent with nothing
                    // outstanding once `gossip_queries` is negotiated, is owed
                    // replies. Awaiting any other would leave the next query
                    // waiting on replies the target never had to send.
                    let owed = !raw
                        && query.number_of_blocks > 0
                        && query.chain_hash == self.context.chain_hash
                        && self.gossip.channel_range_query_end.is_none()
                        && self.gossip_queries_negotiated();
                    if owed {
                        self.gossip.channel_range_query_end = Some(query.end_blocknum());
                    }
                    let encoded = Message::QueryChannelRange(query).encode();
                    log::debug!(
                        "[{:?}] SendQueryChannelRange: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendReplyChannelRange => {
                    let reply = build_reply_channel_range(&variables, &instr.inputs);
                    let encoded = Message::ReplyChannelRange(reply).encode();
                    log::debug!(
                        "[{:?}] SendReplyChannelRange: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendQueryShortChannelIds {
                    include_query_flags,
                    raw_encoding,
                    await_answer,
                } => {
                    if *await_answer {
                        drain_until_short_channel_ids_answered(
                            &mut self.conn,
                            &mut self.channel_states,
                            &mut self.revealed_pubkeys,
                            &self.closed_channels,
                            &mut ImplicitRecvState {
                                gossip: &mut self.gossip,
                                bitcoin_cli: &mut self.bitcoin_cli,
                                negotiated_features: &self.context.negotiated_features,
                                revealed_scids: &mut self.revealed_scids,
                            },
                        )?;
                    }
                    let query = build_query_short_channel_ids(
                        &variables,
                        &instr.inputs,
                        *include_query_flags,
                        *raw_encoding,
                    );
                    // As for `query_channel_range`, only a query the target
                    // must answer is awaited.
                    let owed = !*raw_encoding
                        && query.chain_hash == self.context.chain_hash
                        && !self.gossip.short_channel_ids_query_pending
                        && self.gossip_queries_negotiated();
                    if owed {
                        self.gossip.short_channel_ids_query_pending = true;
                    }
                    let encoded = Message::QueryShortChannelIds(query).encode();
                    log::debug!(
                        "[{:?}] SendQueryShortChannelIds: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendReplyShortChannelIdsEnd => {
                    let reply = build_reply_short_channel_ids_end(&variables, &instr.inputs);
                    let encoded = Message::ReplyShortChannelIdsEnd(reply).encode();
                    log::debug!(
                        "[{:?}] SendReplyShortChannelIdsEnd: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::SendShutdown => {
                    let sd = build_shutdown(&variables, &instr.inputs);
                    let channel_id = sd.channel_id;
                    let encoded = Message::Shutdown(sd).encode();
                    log::debug!(
                        "[{:?}] SendShutdown: {} bytes",
                        start.elapsed(),
                        encoded.len()
                    );
                    self.conn.send_message(&encoded)?;
                    // A target may discard a channel shut down before
                    // `funding_created` (LDK does), so a later `open_channel`
                    // may reuse its `temporary_channel_id`.
                    if let Some(negotiation) = self.negotiations.get_mut(&channel_id)
                        && negotiation
                            .live
                            .as_ref()
                            .is_some_and(|pending| !pending.funding_built)
                    {
                        negotiation.fail();
                    }
                    Some(Variable::SentShutdown)
                }

                Operation::SendError => {
                    let error = build_error(&variables, &instr.inputs);
                    let channel_id = error.channel_id;
                    let encoded = Message::Error(error).encode();
                    log::debug!("[{:?}] SendError: {} bytes", start.elapsed(), encoded.len());
                    self.conn.send_message(&encoded)?;
                    record_send_error(
                        &mut self.negotiations,
                        &mut self.channel_states,
                        &mut self.closed_channels,
                        channel_id,
                    );
                    None
                }

                Operation::SendWarning => {
                    let warning = build_warning(&variables, &instr.inputs);
                    let encoded = Message::Warning(warning).encode();
                    log::debug!(
                        "[{:?}] SendWarning: {} bytes",
                        start.elapsed(),
                        encoded.len()
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::BroadcastCommitment {
                    source,
                    sweep_htlcs,
                } => {
                    let channel_id = resolve_channel_id(&variables, instr.inputs[0]);
                    if let Some(plan) = plan_commitment_broadcast(
                        &self.channel_states,
                        &self.known_preimages,
                        channel_id,
                        *source,
                        *sweep_htlcs,
                    ) {
                        log::debug!(
                            "[{:?}] BroadcastCommitment: {} on {channel_id}, {} htlc sweep(s) queued",
                            start.elapsed(),
                            plan.commitment_tx.compute_txid(),
                            plan.pending_sweeps.len(),
                        );
                        // Broadcast only the commitment now. Its second-stage
                        // HTLC-success sweeps are held back until the commitment
                        // confirms, then released by the next `MineBlocks`.
                        let txid = plan.commitment_tx.compute_txid();
                        if let Some(hex) =
                            self.bitcoin_cli.sign_and_broadcast_tx(&plan.commitment_tx)
                            && !self.private_mempool.iter().any(|(t, _)| *t == txid)
                        {
                            self.private_mempool.push((txid, hex));
                        }
                        self.unmined_txids.insert(txid);
                        self.pending_htlc_sweeps.extend(plan.pending_sweeps);
                        self.adversary_sweeps.extend(plan.adversary_sweeps);

                        // The funding output is now spent: the channel is
                        // force-closed, so stop tracking it and remember it as
                        // closed, like a cooperative close.
                        self.channel_states.remove(&channel_id);
                        self.closed_channels.insert(channel_id);
                    } else {
                        log::debug!(
                            "[{:?}] BroadcastCommitment: no broadcastable commitment on {channel_id}",
                            start.elapsed(),
                        );
                    }
                    None
                }

                Operation::RecvAcceptChannel => {
                    consume_affine(
                        &mut variables,
                        instr.inputs[0],
                        instr.operation.input_types()[0],
                    );
                    log::debug!("[{:?}] RecvAcceptChannel: waiting", start.elapsed());
                    let ac: AcceptChannel = recv_explicit_bolt(
                        &mut self.conn,
                        &mut self.channel_states,
                        &mut self.revealed_pubkeys,
                        &self.closed_channels,
                        &mut ImplicitRecvState {
                            gossip: &mut self.gossip,
                            bitcoin_cli: &mut self.bitcoin_cli,
                            negotiated_features: &self.context.negotiated_features,
                            revealed_scids: &mut self.revealed_scids,
                        },
                        RECV_IDLE_TIMEOUT,
                    )?;
                    log::debug!("[{:?}] RecvAcceptChannel: received", start.elapsed());
                    record_recv_accept_channel(
                        &mut self.negotiations,
                        &mut self.revealed_pubkeys,
                        &ac,
                        &self.context.negotiated_features,
                    )?;
                    Some(Variable::AcceptChannel(ac))
                }

                Operation::RecvFundingSigned => {
                    consume_affine(
                        &mut variables,
                        instr.inputs[0],
                        instr.operation.input_types()[0],
                    );
                    log::debug!("[{:?}] RecvFundingSigned: waiting", start.elapsed());
                    let fs: FundingSigned = recv_explicit_bolt(
                        &mut self.conn,
                        &mut self.channel_states,
                        &mut self.revealed_pubkeys,
                        &self.closed_channels,
                        &mut ImplicitRecvState {
                            gossip: &mut self.gossip,
                            bitcoin_cli: &mut self.bitcoin_cli,
                            negotiated_features: &self.context.negotiated_features,
                            revealed_scids: &mut self.revealed_scids,
                        },
                        RECV_IDLE_TIMEOUT,
                    )?;
                    log::debug!("[{:?}] RecvFundingSigned: received", start.elapsed());
                    settle_colliding_channel(&mut self.channel_states, &fs);
                    FundingSignedOracle.evaluate(&FundingSignedContext {
                        funding_signed: &fs,
                        channel: self.channel_states.get(&fs.channel_id),
                    })?;
                    record_recv_funding_signed(&mut self.channel_states, &fs);
                    Some(Variable::ChannelId(fs.channel_id))
                }

                Operation::RecvShutdown => {
                    consume_affine(
                        &mut variables,
                        instr.inputs[0],
                        instr.operation.input_types()[0],
                    );
                    log::debug!("[{:?}] RecvShutdown: waiting", start.elapsed());
                    let sd: Shutdown = recv_explicit_bolt(
                        &mut self.conn,
                        &mut self.channel_states,
                        &mut self.revealed_pubkeys,
                        &self.closed_channels,
                        &mut ImplicitRecvState {
                            gossip: &mut self.gossip,
                            bitcoin_cli: &mut self.bitcoin_cli,
                            negotiated_features: &self.context.negotiated_features,
                            revealed_scids: &mut self.revealed_scids,
                        },
                        RECV_IDLE_TIMEOUT,
                    )?;
                    log::debug!("[{:?}] RecvShutdown: received", start.elapsed());
                    Some(Variable::Bytes(sd.scriptpubkey))
                }

                Operation::SendClosingComplete => {
                    let cc =
                        build_closing_complete(&variables, &instr.inputs, &self.channel_states);
                    let encoded = Message::ClosingComplete(cc).encode();
                    log::debug!(
                        "[{:?}] SendClosingComplete: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::RecvClosingSig => {
                    log::debug!("[{:?}] RecvClosingSig: waiting", start.elapsed());
                    let cs: ClosingSig = recv_explicit_bolt(
                        &mut self.conn,
                        &mut self.channel_states,
                        &mut self.revealed_pubkeys,
                        &self.closed_channels,
                        &mut ImplicitRecvState {
                            gossip: &mut self.gossip,
                            bitcoin_cli: &mut self.bitcoin_cli,
                            negotiated_features: &self.context.negotiated_features,
                            revealed_scids: &mut self.revealed_scids,
                        },
                        RECV_IDLE_TIMEOUT,
                    )?;
                    log::debug!(
                        "[{:?}] RecvClosingSig: received on {}",
                        start.elapsed(),
                        cs.channel_id
                    );
                    // The close is signed on both sides, so the channel is gone:
                    // stop tracking it, as a later operation naming it must
                    // treat it as the unknown channel it now is. It is remembered
                    // as closed so a `channel_ready` still in flight from before
                    // the close is not mistaken for one on an unknown channel.
                    self.channel_states.remove(&cs.channel_id);
                    self.closed_channels.insert(cs.channel_id);
                    None
                }

                Operation::SendClosingSigned { malformation } => {
                    let cs = build_closing_signed(&variables, &instr.inputs, &self.channel_states);
                    // `closing_signed` mutates no channel state, so a malformed
                    // signature only overwrites the wire bytes.
                    let mut encoded = Message::ClosingSigned(cs).encode();
                    apply_malformation(&mut encoded, malformation.as_ref());
                    log::debug!(
                        "[{:?}] SendClosingSigned: {} bytes",
                        start.elapsed(),
                        encoded.len(),
                    );
                    self.conn.send_message(&encoded)?;
                    None
                }

                Operation::RecvClosingSigned => {
                    log::debug!("[{:?}] RecvClosingSigned: waiting", start.elapsed());
                    recv_closing_signed(
                        &variables,
                        &instr.inputs,
                        &mut self.conn,
                        &mut self.channel_states,
                        &mut self.revealed_pubkeys,
                        &mut self.closed_channels,
                        &mut ImplicitRecvState {
                            gossip: &mut self.gossip,
                            bitcoin_cli: &mut self.bitcoin_cli,
                            negotiated_features: &self.context.negotiated_features,
                            revealed_scids: &mut self.revealed_scids,
                        },
                    )?;
                    log::debug!("[{:?}] RecvClosingSigned: fee agreed", start.elapsed());
                    None
                }

                Operation::RecvChannelReady => {
                    if is_channel_ready_expected(&self.channel_states, &mut self.bitcoin_cli) {
                        log::debug!("[{:?}] RecvChannelReady: waiting", start.elapsed());
                        recv_implicit_bolt::<ChannelReady>(
                            &mut self.conn,
                            &mut self.channel_states,
                            &mut self.revealed_pubkeys,
                            &self.closed_channels,
                            &mut ImplicitRecvState {
                                gossip: &mut self.gossip,
                                bitcoin_cli: &mut self.bitcoin_cli,
                                negotiated_features: &self.context.negotiated_features,
                                revealed_scids: &mut self.revealed_scids,
                            },
                            RECV_CHANNEL_READY_TIMEOUT,
                        )?;
                        log::debug!("[{:?}] RecvChannelReady: received", start.elapsed());
                    }
                    None
                }

                Operation::MineBlocks(v) => {
                    // Release any queued HTLC-success sweeps whose commitment has
                    // now confirmed, so this mine includes them.
                    self.flush_pending_htlc_sweeps();
                    // Release any counterparty HTLC-timeout claims whose timelock
                    // has now matured, so this mine includes them.
                    self.release_adversary_sweeps();
                    // Clear the private mempool and mine the requested blocks,
                    // adding those transactions to the first block.
                    let private_mempool: Vec<String> = std::mem::take(&mut self.private_mempool)
                        .into_iter()
                        .map(|(_, hex)| hex)
                        .collect();
                    self.bitcoin_cli.mine_blocks(*v, &private_mempool);
                    self.rpc.chain_sync();
                    self.mined_txids.extend(self.unmined_txids.drain());
                    log::debug!("[{:?}] MineBlocks: mined {} block(s)", start.elapsed(), v);
                    None
                }

                Operation::BroadcastTransaction => {
                    let ft = resolve_funding_transaction(&variables, instr.inputs[0]);
                    let txid = ft.tx.compute_txid();
                    log::debug!(
                        "[{:?}] BroadcastTransaction: txid={}",
                        start.elapsed(),
                        txid
                    );
                    // Queue transactions rejected by the mempool in the private
                    // mempool so they can be mined later. Dedup on txid so the
                    // same transaction broadcast again before then is queued
                    // once, regardless of any change to its signed hex.
                    if let Some(hex) = self.bitcoin_cli.sign_and_broadcast_tx(&ft.tx)
                        && !self.private_mempool.iter().any(|(t, _)| *t == txid)
                    {
                        self.private_mempool.push((txid, hex));
                    }
                    self.unmined_txids.insert(txid);
                    None
                }

                Operation::LookupShortChannelId => {
                    let ft = resolve_funding_transaction(&variables, instr.inputs[0]);
                    let txid = ft.tx.compute_txid();
                    // Fall back to a sentinel SCID when the transaction is
                    // unknown to the node or still in the mempool (e.g. a
                    // mutator dropped `MineBlocks`). The resulting gossip
                    // message will simply fail on-chain validation, which is
                    // the intended fuzzing behaviour for a valid but
                    // unconfirmed program.
                    let scid = lookup_short_channel_id(
                        &mut self.bitcoin_cli,
                        OutPoint::new(txid, ft.vout),
                    )
                    .unwrap_or_default();
                    log::debug!(
                        "[{:?}] LookupShortChannelId: txid={} scid={}",
                        start.elapsed(),
                        txid,
                        scid,
                    );
                    Some(Variable::ShortChannelId(scid))
                }
            };

            variables.push(result);
        }

        Ok(())
    }
}

// -- Variable resolution --
//
// Each resolver looks up a variable by index and checks its type, panicking on
// any invariant violation. Any panic from a resolver indicates that either our
// custom mutators aren't being used or that there's a bug in our custom
// mutators or generators.

fn resolve(variables: &[Option<Variable>], index: usize) -> &Variable {
    let slot = variables
        .get(index)
        .unwrap_or_else(|| panic!("variable {index} out of bounds (have {})", variables.len()));
    slot.as_ref()
        .unwrap_or_else(|| panic!("variable {index} is void"))
}

/// Panics with a diagnostic naming the variable slot, the [`VariableType`] an
/// operation required, and the type actually found there.
fn type_mismatch(index: usize, expected: VariableType, actual: VariableType) -> ! {
    panic!("variable {index}: expected {expected:?}, got {actual:?}")
}

/// Defines a resolver for a single [`Variable`] variant, panicking on a type
/// mismatch. A `&T` return type borrows the payload from the variable slice;
/// any other return type copies it out.
macro_rules! define_resolver {
    ($name:ident, $variant:ident, &$ret:ty) => {
        fn $name(variables: &[Option<Variable>], index: usize) -> &$ret {
            match resolve(variables, index) {
                Variable::$variant(v) => v,
                other => type_mismatch(index, VariableType::$variant, other.var_type()),
            }
        }
    };
    ($name:ident, $variant:ident, $ret:ty) => {
        fn $name(variables: &[Option<Variable>], index: usize) -> $ret {
            match resolve(variables, index) {
                Variable::$variant(v) => *v,
                other => type_mismatch(index, VariableType::$variant, other.var_type()),
            }
        }
    };
}

define_resolver!(resolve_amount, Amount, u64);
define_resolver!(resolve_feerate, FeeratePerKw, u32);
define_resolver!(resolve_forwarding_fee, ForwardingFee, u32);
define_resolver!(resolve_timestamp, Timestamp, u32);
define_resolver!(resolve_u16, U16, u16);
define_resolver!(resolve_u8, U8, u8);
define_resolver!(resolve_bytes, Bytes, &[u8]);
define_resolver!(resolve_features, Features, &[u8]);
define_resolver!(resolve_chain_hash, ChainHash, [u8; 32]);
define_resolver!(resolve_channel_id, ChannelId, ChannelId);
define_resolver!(resolve_htlc_id, HtlcId, u64);
define_resolver!(resolve_commitment_number, CommitmentNumber, u64);
define_resolver!(resolve_payment_hash, PaymentHash, [u8; 32]);
define_resolver!(resolve_payment_secret, PaymentSecret, [u8; 32]);
define_resolver!(resolve_payment_preimage, PaymentPreimage, [u8; 32]);
define_resolver!(resolve_block_height, BlockHeight, u32);
define_resolver!(resolve_pubkey, Point, PublicKey);
define_resolver!(resolve_short_channel_id, ShortChannelId, ShortChannelId);
define_resolver!(resolve_private_key, PrivateKey, [u8; 32]);
define_resolver!(resolve_message, Message, &[u8]);
define_resolver!(
    resolve_open_channel_message,
    OpenChannelMessage,
    &OpenChannel
);
define_resolver!(resolve_accept_channel, AcceptChannel, &AcceptChannel);
define_resolver!(
    resolve_funding_transaction,
    FundingTransaction,
    &FundingTransaction
);

/// Consumes an affine variable, leaving its slot void so it cannot be used
/// again.
fn consume_affine(variables: &mut [Option<Variable>], index: usize, expected: VariableType) {
    assert!(
        expected.is_affine(),
        "consume_affine called with non-affine type {expected:?}; voiding the slot would break later reads"
    );
    let actual = resolve(variables, index).var_type();
    if actual != expected {
        type_mismatch(index, expected, actual);
    }
    variables[index] = None;
}

// -- Operation handlers --

/// Create a funding transaction by querying the bitcoind for UTXOs and a
/// change address, then calling [`build_funding_transaction`]. Locks the
/// selected inputs so a subsequently built transaction cannot reselect them.
fn create_funding_transaction(
    variables: &[Option<Variable>],
    inputs: &[usize],
    cli: &mut impl BitcoinRpc,
) -> Result<FundingTransaction, ExecuteError> {
    let opener_pubkey = resolve_pubkey(variables, inputs[0]);
    let acceptor_pubkey = resolve_pubkey(variables, inputs[1]);
    let funding_satoshis = resolve_amount(variables, inputs[2]);
    let feerate_per_kw = resolve_feerate(variables, inputs[3]);

    // Query wallet state from bitcoind for coin selection and change.
    let utxos = cli.get_utxos();
    let change_spk = cli.get_new_address_script_pubkey();

    // Create the funding transaction.
    let funding = build_funding_transaction(
        &opener_pubkey,
        &acceptor_pubkey,
        funding_satoshis,
        feerate_per_kw,
        utxos,
        change_spk,
    )?;

    // Lock the selected inputs so a subsequently built transaction does not
    // reselect the same UTXOs.
    let selected: Vec<OutPoint> = funding
        .tx
        .input
        .iter()
        .map(|txin| txin.previous_output)
        .collect();
    cli.lock_utxos(&selected);

    Ok(funding)
}

/// Applies `malformation` (if any) to already-encoded message bytes in place,
/// overwriting a field that no IR parameter can reach. Returns whether the
/// bytes changed.
fn apply_malformation(encoded: &mut [u8], malformation: Option<&Malformation>) -> bool {
    malformation.is_some_and(|m| m.apply(encoded))
}

/// Builds an `OpenChannel` from 20 input variables (wire order).
fn build_open_channel(variables: &[Option<Variable>], inputs: &[usize]) -> OpenChannel {
    OpenChannel {
        chain_hash: resolve_chain_hash(variables, inputs[0]),
        temporary_channel_id: resolve_channel_id(variables, inputs[1]),
        funding_satoshis: resolve_amount(variables, inputs[2]),
        push_msat: resolve_amount(variables, inputs[3]),
        dust_limit_satoshis: resolve_amount(variables, inputs[4]),
        max_htlc_value_in_flight_msat: resolve_amount(variables, inputs[5]),
        channel_reserve_satoshis: resolve_amount(variables, inputs[6]),
        htlc_minimum_msat: resolve_amount(variables, inputs[7]),
        feerate_per_kw: resolve_feerate(variables, inputs[8]),
        to_self_delay: resolve_u16(variables, inputs[9]),
        max_accepted_htlcs: resolve_u16(variables, inputs[10]),
        funding_pubkey: resolve_pubkey(variables, inputs[11]),
        revocation_basepoint: resolve_pubkey(variables, inputs[12]),
        payment_basepoint: resolve_pubkey(variables, inputs[13]),
        delayed_payment_basepoint: resolve_pubkey(variables, inputs[14]),
        htlc_basepoint: resolve_pubkey(variables, inputs[15]),
        first_per_commitment_point: resolve_pubkey(variables, inputs[16]),
        channel_flags: resolve_u8(variables, inputs[17]),
        tlvs: OpenChannelTlvs {
            // Always send the TLV: a zero-length value is the BOLT 2 opt-out
            // signal when option_upfront_shutdown_script is negotiated.
            // Omitting it is a protocol violation in that case. Including if
            // not negotiated is not.
            upfront_shutdown_script: Some(resolve_bytes(variables, inputs[18]).to_vec()),
            channel_type: nonempty_or_none(resolve_features(variables, inputs[19])),
        },
    }
}

/// Builds and encodes a `funding_created` message from 4 input variables.
///
/// Channel parameters are read from the negotiated `open_channel` and
/// `accept_channel` messages recorded in `negotiations`, ensuring the
/// commitment is built from the negotiated values. `mined_txids` is used to
/// determine whether the funding transaction has already been mined.
///
/// `malformation` overwrites one allowlisted field (the derived outpoint or the
/// computed signature) before the commitment is built, so `channel_states`
/// describes the message that actually goes on the wire. A signature
/// malformation may produce bytes that no longer decode; those go out as-is and
/// the channel is still recorded from the negotiated parameters with the
/// signature flagged invalid.
///
/// If the negotiation for `temporary_channel_id` is incomplete, emits the
/// unsigned message with any malformation applied and leaves `channel_states`
/// untouched.
///
/// # Panics
///
/// Panics if the negotiated parameters cannot form the initial commitments.
/// This should be unreachable: the commitments are only built once the
/// negotiation has an `accept_channel`, which is only recorded after
/// `AcceptChannelOracle` has validated the `open_channel` parameters.
#[allow(clippy::too_many_lines)]
fn build_funding_created(
    variables: &[Option<Variable>],
    inputs: &[usize],
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    closed_channels: &HashSet<ChannelId>,
    negotiations: &mut HashMap<TemporaryChannelId, ChannelNegotiation>,
    mined_txids: &HashSet<Txid>,
    malformation: Option<&Malformation>,
) -> Vec<u8> {
    let funding_tx = resolve_funding_transaction(variables, inputs[0]);
    let opener_funding_privkey_bytes = resolve_private_key(variables, inputs[1]);
    let opener_htlc_basepoint_privkey_bytes = resolve_private_key(variables, inputs[2]);
    let temporary_channel_id = resolve_channel_id(variables, inputs[3]);

    let resolved_outpoint = OutPoint {
        txid: funding_tx.tx.compute_txid(),
        vout: funding_tx.vout,
    };

    // Malform the message before building the commitment, so the commitment we
    // sign and the `channel_id` we track are both derived from the outpoint the
    // target sees.
    let mut fc = FundingCreated {
        temporary_channel_id,
        funding_txid: resolved_outpoint.txid,
        funding_output_index: u16::try_from(resolved_outpoint.vout)
            .expect("funding output index of a funding tx must fit in u16"),
        signature: Signature::from_compact(&[0u8; 64]).expect("zero bytes parse as a signature"),
    };
    let mut encoded = Message::FundingCreated(fc.clone()).encode();
    if apply_malformation(&mut encoded, malformation)
        && let Ok(Message::FundingCreated(malformed)) = Message::decode(&encoded)
    {
        fc = malformed;
    }

    // Without both the recorded `open_channel` and the peer's `accept_channel`
    // we cannot build the commitment to sign, so fall back to the unsigned
    // message with any malformation applied and leave `channel_states` untouched.
    let Some(pending) = negotiations
        .get_mut(&temporary_channel_id)
        .and_then(|negotiation| negotiation.live.as_mut())
    else {
        return encoded;
    };
    let open_channel = &pending.open_channel;
    let Some(accept_channel) = pending.accept_channel.as_ref() else {
        return encoded;
    };

    // Resolve what the target will derive from the message on the wire.
    //
    // Malforming `funding_txid` or `funding_output_index` repoints the outpoint,
    // so it no longer belongs to the resolved funding transaction. A signature
    // malformation is identified by its targeted field, since overwriting the
    // all-zero placeholder with zeros leaves the bytes unchanged.
    let advertised_outpoint = OutPoint {
        txid: fc.funding_txid,
        vout: u32::from(fc.funding_output_index),
    };
    let is_outpoint_malformed = advertised_outpoint != resolved_outpoint;
    let is_signature_malformed =
        malformation.is_some_and(|m| m.offset == FundingCreated::SIGNATURE_FIELD.offset);

    let opener_funding_privkey =
        SecretKey::from_slice(&opener_funding_privkey_bytes).expect("valid private key");
    let opener_htlc_basepoint_privkey =
        SecretKey::from_slice(&opener_htlc_basepoint_privkey_bytes).expect("valid private key");

    let (config, commitments) =
        ChannelConfig::from_negotiation(open_channel, accept_channel, advertised_outpoint)
            .expect("valid initial commitment amounts");
    let holder = HolderIdentity {
        side: Side::Opener,
        funding_privkey: opener_funding_privkey,
        htlc_basepoint_privkey: opener_htlc_basepoint_privkey,
    };

    // Sign unless the malformation targeted the signature itself, in which case
    // the malformed bytes already in `encoded` are what goes on the wire.
    // Re-encoding from the decoded message keeps any outpoint malformation while
    // replacing the all-zero placeholder with the real signature.
    if !is_signature_malformed {
        let (signature, htlc_signature) =
            config.sign_counterparty_commitment(&commitments, &holder);
        assert_eq!(htlc_signature, Vec::<Signature>::new()); // No HTLCs in the initial commitment.
        fc.signature = signature;
        encoded = Message::FundingCreated(fc).encode();
    }

    // Only track a new channel when this negotiation has not built a
    // `funding_created` yet. If it has, we are likely resending one for the
    // same `temporary_channel_id` with a different outpoint, which the target
    // may ignore (LND and Eclair currently do), leaving us tracking a channel
    // it never opened.
    //
    // This also means that building the same message again must not clobber a
    // channel whose state has already been established (and possibly advanced).
    if !pending.funding_built {
        let channel_id = ChannelId::v1_from_funding_outpoint(config.funding_outpoint);

        // Record how faithful the sent message is, so the tracked channel
        // reflects what the target received.
        //
        // The outpoint is valid only if it survived malformation and the
        // resolved transaction pays the negotiated amount to the negotiated
        // funding script; otherwise the target may neither complete the funding
        // flow nor send an error.
        //
        // The signature is invalid if it was malformed or was computed with a
        // funding key the peer was never told about.
        let is_funding_outpoint_valid = !is_outpoint_malformed
            && funding_tx.matches_funding_output(
                &open_channel.funding_pubkey,
                &accept_channel.funding_pubkey,
                open_channel.funding_satoshis,
            );
        let was_funding_mined_prematurely = mined_txids.contains(&config.funding_outpoint.txid);
        let opener_funding_pubkey =
            PublicKey::from_secret_key(&Secp256k1::new(), &opener_funding_privkey);
        let sent_invalid_signature =
            is_signature_malformed || opener_funding_pubkey != open_channel.funding_pubkey;

        let channel = ChannelState::new(
            config,
            holder,
            commitments,
            is_funding_outpoint_valid,
            was_funding_mined_prematurely,
            sent_invalid_signature,
        );
        match channel_states.get_mut(&channel_id) {
            // The outpoint is a closed channel's, whose `channel_id` the target
            // still knows, so it must refuse this channel. Messages it sends
            // under that `channel_id` belong to the closed channel.
            None if closed_channels.contains(&channel_id) => {}
            // A channel the target may have forgotten across a reconnect is
            // replaced, as this `funding_created` may open it afresh.
            None => {
                channel_states.insert(channel_id, channel);
            }
            Some(state) if state.reconnected_before_funding_signed => {
                *state = channel;
            }
            // Another negotiation's `funding_created` for the same outpoint is
            // kept aside until a `funding_signed` shows which one the target
            // opened.
            Some(state) => {
                if !state.funding_signed_received && state.colliding_channel.is_none() {
                    state.colliding_channel = Some(Box::new(channel));
                }
            }
        }
    }

    // Mark this negotiation as having built `funding_created`. It is retained
    // so repeated `funding_created` messages can still be built, but a later
    // `open_channel` reusing this `temporary_channel_id` starts a fresh
    // negotiation.
    pending.funding_built = true;

    encoded
}

/// Builds a `ChannelReady` from 3 input variables (wire order).
///
/// `instruction` is the index of the `SendChannelReady` instruction, recorded
/// as the origin of the `second_per_commitment_point` we reveal.
fn build_channel_ready(
    variables: &[Option<Variable>],
    inputs: &[usize],
    include_alias: bool,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    instruction: usize,
) -> ChannelReady {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let second_per_commitment_point = resolve_pubkey(variables, inputs[1]);
    let short_channel_id = include_alias.then(|| resolve_short_channel_id(variables, inputs[2]));

    // Record the holder's next per-commitment point from the first locally-sent
    // `channel_ready`'s `second_per_commitment_point`, while the channel is
    // tracked and the holder's commitment number is still 0.
    //
    // A later `channel_ready` naming a different point contradicts it, which
    // BOLT 2 forbids of us but leaves the receiver free to resolve: eclair
    // keeps the last one it gets before the funding confirms. Keep such a
    // point as an alternative rather than dropping it, so a commitment #1
    // signed with it is not reported as invalid.
    if let Some(state) = channel_states.get_mut(&channel_id)
        && state.holder_commitment_state().commitment_number == 0
    {
        match *state.next_holder_per_commitment_point() {
            None => {
                *state.next_holder_per_commitment_point_mut() = Some(second_per_commitment_point);
            }
            Some(recorded)
                if recorded != second_per_commitment_point
                    && !state
                        .alternative_holder_points
                        .contains(&second_per_commitment_point) =>
            {
                state
                    .alternative_holder_points
                    .push(second_per_commitment_point);
            }
            Some(_) => {}
        }
    }

    // Record the sent `second_per_commitment_point` as ours, whether or not the
    // channel state above is updated. We may send a pubkey many times, but only
    // its first origin is recorded.
    revealed_pubkeys
        .entry(second_per_commitment_point)
        .or_insert(KeyOrigin::Ours { instruction });

    ChannelReady {
        channel_id,
        second_per_commitment_point,
        tlvs: ChannelReadyTlvs { short_channel_id },
    }
}

/// Builds an `UpdateAddHtlc` from 11 input variables (wire order). If the channel
/// identified by `channel_id` is tracked, the HTLC offered by the holder is
/// queued for the counterparty's commitment, otherwise the message is built
/// without updating any state.
///
/// With `route_to_self`, the onion gains a forwarding hop for the target ahead
/// of the final hop, over the alias its `channel_ready` gave us or else input
/// 8's channel, so the target relays an
/// `update_add_htlc` back to us instead of being the payee. The final hop is
/// then paid inputs 9 and 10 rather than the incoming amount and expiry, the
/// differences being the target's routing fee and CLTV delta.
fn build_update_add_htlc(
    variables: &[Option<Variable>],
    inputs: &[usize],
    route_to_self: bool,
    context: &ProgramContext,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
) -> UpdateAddHtlc {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let id = resolve_htlc_id(variables, inputs[1]);
    let amount_msat = resolve_amount(variables, inputs[2]);
    let payment_hash = resolve_payment_hash(variables, inputs[3]);
    let cltv_expiry = resolve_block_height(variables, inputs[4]);
    let session_key_bytes = resolve_private_key(variables, inputs[5]);
    let node_id = resolve_pubkey(variables, inputs[6]);
    let payment_secret = resolve_payment_secret(variables, inputs[7]);

    // The onion ends at `node_id`, which is the payee. Routing to ourselves
    // prepends a hop telling the target to forward over input 8's channel,
    // which is the one it shares with us, so the payment comes back. The final
    // hop is then paid what the target forwards on, not what it received.
    let session_key = SecretKey::from_slice(&session_key_bytes).expect("valid private key");
    let mut builder = OnionBuilder::new(session_key).associated_data(payment_hash);
    let (final_amount_msat, final_cltv_expiry) = if route_to_self {
        // Prefer the alias the counterparty's `channel_ready` gave us: it names
        // the same channel, and a channel type negotiating `option_scid_alias`
        // refuses to forward over anything else. Input 8 is what names the
        // channel when no alias was offered.
        let short_channel_id = channel_states
            .get(&channel_id)
            .and_then(|state| state.counterparty_scid_alias)
            .unwrap_or(resolve_short_channel_id(variables, inputs[8]));
        let forward_amount_msat = resolve_amount(variables, inputs[9]);
        let forward_cltv_expiry = resolve_block_height(variables, inputs[10]);
        let forward =
            HopPayload::forward(short_channel_id, forward_amount_msat, forward_cltv_expiry);
        builder = builder.hop(context.target_pubkey, &forward);
        (forward_amount_msat, forward_cltv_expiry)
    } else {
        (amount_msat, cltv_expiry)
    };
    let receive = HopPayload::receive(
        final_amount_msat,
        final_cltv_expiry,
        payment_secret,
        final_amount_msat,
    );
    let onion_routing_packet = builder
        .hop(node_id, &receive)
        .build()
        .ok()
        .and_then(|onion| onion.packet.encode().try_into().ok())
        .expect("valid 1366-byte onion routing packet");

    // Queue the HTLC on the channel state if the state is already tracked.
    // Otherwise, we will still send the HTLC without updating any state.
    if let Some(state) = channel_states.get_mut(&channel_id) {
        let offerer = state.holder.side;
        state.queue_htlc_update(PendingHtlcUpdate::Add(Htlc {
            id,
            offerer,
            amount_msat,
            cltv_expiry,
            payment_hash,
        }));
    }

    UpdateAddHtlc {
        channel_id,
        id,
        amount_msat,
        payment_hash,
        cltv_expiry,
        onion_routing_packet,
        tlvs: UpdateAddHtlcTlvs::default(),
    }
}

/// Builds an `UpdateFulfillHtlc` from 3 input variables (wire order),
/// redeeming an HTLC the counterparty offered us.
///
/// If the channel identified by `channel_id` is tracked, the fulfill is queued
/// for the counterparty's commitment, otherwise the message is built without
/// updating any state.
fn build_update_fulfill_htlc(
    variables: &[Option<Variable>],
    inputs: &[usize],
    channel_states: &mut HashMap<ChannelId, ChannelState>,
) -> UpdateFulfillHtlc {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let id = resolve_htlc_id(variables, inputs[1]);
    let payment_preimage = resolve_payment_preimage(variables, inputs[2]);

    // We can only fulfill an HTLC the counterparty offered, so it is theirs.
    if let Some(state) = channel_states.get_mut(&channel_id) {
        let offerer = state.holder.side.other();
        state.queue_htlc_update(PendingHtlcUpdate::Fulfill { id, offerer });
    }

    UpdateFulfillHtlc {
        channel_id,
        id,
        payment_preimage,
        tlvs: UpdateFulfillHtlcTlvs::default(),
    }
}

/// Builds an `UpdateFailHtlc` from 3 input variables (wire order), failing
/// back an HTLC the counterparty offered us.
///
/// If the channel identified by `channel_id` is tracked, the failure is queued
/// for the counterparty's commitment, otherwise the message is built without
/// updating any state.
fn build_update_fail_htlc(
    variables: &[Option<Variable>],
    inputs: &[usize],
    channel_states: &mut HashMap<ChannelId, ChannelState>,
) -> UpdateFailHtlc {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let id = resolve_htlc_id(variables, inputs[1]);
    let reason = resolve_bytes(variables, inputs[2]).to_vec();

    // We can only fail an HTLC the counterparty offered, so it is theirs.
    if let Some(state) = channel_states.get_mut(&channel_id) {
        let offerer = state.holder.side.other();
        state.queue_htlc_update(PendingHtlcUpdate::Fail { id, offerer });
    }

    UpdateFailHtlc {
        channel_id,
        id,
        reason,
        tlvs: UpdateFailHtlcTlvs::default(),
    }
}

/// Builds an `UpdateFailMalformedHtlc` from 4 input variables (wire order),
/// failing back an HTLC the counterparty offered us as if its onion could not
/// be parsed.
///
/// `sha256_of_onion` is the first 32 bytes of input 2, zero-padded, so the
/// mutator can reach any hash. If the channel identified by `channel_id` is
/// tracked, the failure is queued for the counterparty's commitment, otherwise
/// the message is built without updating any state.
fn build_update_fail_malformed_htlc(
    variables: &[Option<Variable>],
    inputs: &[usize],
    channel_states: &mut HashMap<ChannelId, ChannelState>,
) -> UpdateFailMalformedHtlc {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let id = resolve_htlc_id(variables, inputs[1]);
    let mut sha256_of_onion = [0u8; 32];
    let hash = resolve_bytes(variables, inputs[2]);
    let len = hash.len().min(sha256_of_onion.len());
    sha256_of_onion[..len].copy_from_slice(&hash[..len]);
    let failure_code = resolve_u16(variables, inputs[3]);

    // We can only fail an HTLC the counterparty offered, so it is theirs.
    if let Some(state) = channel_states.get_mut(&channel_id) {
        let offerer = state.holder.side.other();
        state.queue_htlc_update(PendingHtlcUpdate::Fail { id, offerer });
    }

    UpdateFailMalformedHtlc {
        channel_id,
        id,
        sha256_of_onion: Sha256::from_byte_array(sha256_of_onion),
        failure_code,
    }
}

/// Builds an `UpdateFee` from 2 input variables (wire order).
///
/// If the channel identified by `channel_id` is tracked and we opened it, the
/// new feerate is queued for the counterparty's commitment. Only the opener
/// may change the feerate, so one sent by the acceptor is built without
/// updating any state, as is one for an untracked channel.
fn build_update_fee(
    variables: &[Option<Variable>],
    inputs: &[usize],
    channel_states: &mut HashMap<ChannelId, ChannelState>,
) -> UpdateFee {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let feerate_per_kw = resolve_feerate(variables, inputs[1]);

    if let Some(state) = channel_states.get_mut(&channel_id)
        && state.holder.side == Side::Opener
    {
        state.queue_htlc_update(PendingHtlcUpdate::Fee { feerate_per_kw });
    }

    UpdateFee {
        channel_id,
        feerate_per_kw,
    }
}

/// Builds a `commitment_signed` from 1 input variable, signing the
/// counterparty's next commitment.
///
/// The HTLC updates queued for that commitment are applied to it, it is
/// advanced onto the counterparty's next per-commitment point and commitment
/// number, and it is signed along with each of its non-dust HTLC outputs.
///
/// The commitment cannot be built until the counterparty's next per-commitment
/// point is known, so we first wait for it with
/// [`drain_until_counterparty_per_commitment_point`].
///
/// If the channel identified by `channel_id` is not tracked there is no
/// commitment to sign, so the message is built with an all-zero signature and
/// no HTLC signatures, as [`build_funding_created`] does for an incomplete
/// negotiation.
///
/// # Errors
///
/// Returns [`ExecuteError::Commitment`] if a queued update cannot be applied,
/// or any error from waiting for the counterparty's per-commitment point.
fn build_commitment_signed(
    variables: &[Option<Variable>],
    inputs: &[usize],
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    closed_channels: &HashSet<ChannelId>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
) -> Result<CommitmentSigned, ExecuteError> {
    let channel_id = resolve_channel_id(variables, inputs[0]);

    drain_until_counterparty_per_commitment_point(
        conn,
        channel_states,
        revealed_pubkeys,
        closed_channels,
        implicit,
        channel_id,
        RECV_IDLE_TIMEOUT,
    )?;

    let Some(state) = channel_states.get_mut(&channel_id) else {
        return Ok(CommitmentSigned {
            channel_id,
            signature: Signature::from_compact(&[0u8; 64])
                .expect("zero bytes parse as a signature"),
            htlc_signatures: Vec::new(),
            tlvs: CommitmentSignedTlvs::default(),
        });
    };

    sign_next_counterparty_commitment(state, channel_id)
}

/// Signs the counterparty's next commitment on `channel_id`: applies the HTLC
/// updates queued for it, advances it onto the counterparty's next
/// per-commitment point and commitment number, and signs it along with each of
/// its non-dust HTLC outputs.
///
/// # Errors
///
/// Returns [`ExecuteError::Commitment`] if a queued update cannot be applied.
///
/// # Panics
///
/// Panics if the counterparty's next per-commitment point is unknown; callers
/// wait for it first.
fn sign_next_counterparty_commitment(
    state: &mut ChannelState,
    channel_id: ChannelId,
) -> Result<CommitmentSigned, ExecuteError> {
    let counterparty_side = state.holder.side.other();
    let next_per_commitment_point = state
        .next_counterparty_per_commitment_point_mut()
        .take()
        .expect("waited until the counterparty's next per-commitment point was known");

    state.apply_pending_htlc_updates(counterparty_side)?;
    state
        .commitments
        .update_per_commitment_point(counterparty_side, next_per_commitment_point);
    state
        .commitments
        .advance_commitment_number(counterparty_side);

    let (signature, htlc_signatures) = state
        .config
        .sign_counterparty_commitment(&state.commitments, &state.holder);

    Ok(CommitmentSigned {
        channel_id,
        signature,
        htlc_signatures,
        tlvs: CommitmentSignedTlvs::default(),
    })
}

/// Builds a `revoke_and_ack` from 3 input variables (wire order).
///
/// Revoking the holder's previous commitment only makes sense once the
/// counterparty has signed the one replacing it, so when they owe us a
/// `commitment_signed` we first wait for it with
/// [`drain_until_counterparty_commitment_signed`].
///
/// The message may be sent as often as a program likes, but only the first one
/// for a given commitment is recorded: when the channel is tracked and we
/// actually owe a revocation, `next_per_commitment_point` becomes the holder's
/// next per-commitment point and the HTLC updates awaiting this revocation move
/// onto the counterparty's commitment, to be applied the next time we sign it.
/// Otherwise the message is built without updating any state.
///
/// # Errors
///
/// Returns any error from waiting for the counterparty's `commitment_signed`.
fn build_revoke_and_ack(
    variables: &[Option<Variable>],
    inputs: &[usize],
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    closed_channels: &HashSet<ChannelId>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
) -> Result<RevokeAndAck, ExecuteError> {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let per_commitment_secret = resolve_private_key(variables, inputs[1]);
    let next_per_commitment_point = resolve_pubkey(variables, inputs[2]);

    drain_until_counterparty_commitment_signed(
        conn,
        channel_states,
        revealed_pubkeys,
        closed_channels,
        implicit,
        channel_id,
        RECV_IDLE_TIMEOUT,
    )?;

    if let Some(state) = channel_states.get_mut(&channel_id) {
        record_send_revoke_and_ack(state, next_per_commitment_point);
    }

    Ok(RevokeAndAck {
        channel_id,
        per_commitment_secret,
        next_per_commitment_point,
    })
}

/// Records a `revoke_and_ack` we send.
///
/// We owe one once the counterparty has signed a commitment past the initial
/// one and the holder's next per-commitment point is unknown. Then
/// `next_per_commitment_point` becomes that point and the HTLC updates
/// awaiting this revocation move onto the counterparty's commitment, to be
/// applied the next time we sign it.
///
/// One we do not owe, because our `channel_ready` has not revealed a point
/// yet or because we already revoked, is kept aside instead. The counterparty
/// either rejects it, or takes it as revoking the next commitment it signs
/// for us, which [`record_recv_commitment_signed`] then applies. Only the
/// first is kept, as the counterparty takes at most one per commitment.
fn record_send_revoke_and_ack(state: &mut ChannelState, next_per_commitment_point: PublicKey) {
    let owed = state.next_holder_per_commitment_point().is_none()
        && state.holder_commitment_state().commitment_number > 0;
    if owed {
        *state.next_holder_per_commitment_point_mut() = Some(next_per_commitment_point);
        let holder_side = state.holder.side;
        state.revoke_htlc_updates(holder_side);
    } else if state.unowed_revocation_point.is_none() {
        state.unowed_revocation_point = Some(next_per_commitment_point);
    }
}

/// What [`settle_channel`] does next on a channel, judged by
/// [`next_settle_step`] from its state.
enum SettleStep {
    /// We owe a `revoke_and_ack` for the commitment the counterparty signed.
    SendRevokeAndAck,
    /// Updates are queued for the counterparty's commitment and we can sign it.
    SendCommitmentSigned,
    /// The counterparty owes the per-commitment point of its next commitment.
    AwaitPerCommitmentPoint,
    /// The counterparty owes a `commitment_signed`.
    AwaitCommitmentSigned,
    /// Nothing is in flight but an HTLC we offered, which the counterparty
    /// owes a resolution for, followed by the `commitment_signed` carrying it.
    AwaitResolution,
    /// Nothing is owed by either side, or an HTLC the counterparty offered is
    /// irrevocably committed and waits for us to resolve it.
    Done,
}

/// Returns what [`settle_channel`] does next on a channel in `state`.
fn next_settle_step(state: &ChannelState) -> SettleStep {
    // Our point is unknown either because we owe a revocation for the
    // commitment the counterparty just signed, or because our `channel_ready`
    // has not revealed one yet and there is no dance to settle.
    if state.next_holder_per_commitment_point().is_none() {
        return if state.holder_commitment_state().commitment_number == 0 {
            SettleStep::Done
        } else {
            SettleStep::SendRevokeAndAck
        };
    }

    // Their point is unknown either because they owe a revocation for the
    // commitment we just signed, or because their `channel_ready` has not
    // arrived, which is only worth waiting for when there is something to sign.
    let has_updates_to_sign = !state.counterparty_htlc_updates().pending.is_empty();
    if state.next_counterparty_per_commitment_point().is_none() {
        return if state.counterparty_commitment_state().commitment_number > 0 || has_updates_to_sign
        {
            SettleStep::AwaitPerCommitmentPoint
        } else {
            SettleStep::Done
        };
    }
    if has_updates_to_sign {
        return SettleStep::SendCommitmentSigned;
    }
    if is_commitment_signed_owed(state) {
        return SettleStep::AwaitCommitmentSigned;
    }

    // Nothing is in flight, so both commitments carry the same HTLCs and each
    // is irrevocably committed. One the counterparty offered is ours to
    // resolve, which BOLT 2 now allows; one we offered is theirs.
    let has_htlc_offered_by = |side: Side| {
        state
            .holder_commitment_state()
            .htlcs
            .iter()
            .any(|htlc| htlc.offerer == side)
    };
    if has_htlc_offered_by(state.holder.side.other()) {
        SettleStep::Done
    } else if has_htlc_offered_by(state.holder.side) {
        SettleStep::AwaitResolution
    } else {
        SettleStep::Done
    }
}

/// Drives the commitment dance on the channel identified by input 0 until it
/// is our turn to act, as [`next_settle_step`] judges it.
///
/// The target's messages arrive in whatever order it sends them, and may
/// batch several updates into one `commitment_signed`, so each step is chosen
/// from the channel state rather than from a fixed sequence. Our revocations
/// reveal the per-commitment secrets input 1 derives with BOLT 3's
/// `generate_from_seed`, and advertise the points of the secrets after them,
/// so every revocation matches the point revealed for it.
///
/// Returns immediately for an untracked channel, which has no dance to settle.
///
/// # Errors
///
/// Returns [`ExecuteError::Commitment`] if a queued update cannot be applied,
/// or any error from sending or from waiting for the target, including a
/// timeout if it stops answering.
fn settle_channel(
    variables: &[Option<Variable>],
    inputs: &[usize],
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    closed_channels: &HashSet<ChannelId>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
) -> Result<(), ExecuteError> {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let seed = resolve_private_key(variables, inputs[1]);
    let secp = Secp256k1::signing_only();

    loop {
        let Some(state) = channel_states.get_mut(&channel_id) else {
            return Ok(());
        };
        match next_settle_step(state) {
            SettleStep::SendRevokeAndAck => {
                // Revoke the commitment the one just signed replaced, and
                // advertise the point of the one after it.
                let commitment_number = state.holder_commitment_state().commitment_number;
                let next_secret = per_commitment_secret(&seed, commitment_number + 1);
                let next_per_commitment_point = PublicKey::from_secret_key(
                    &secp,
                    &SecretKey::from_slice(&next_secret).expect("valid per-commitment secret"),
                );
                record_send_revoke_and_ack(state, next_per_commitment_point);
                let ra = RevokeAndAck {
                    channel_id,
                    per_commitment_secret: per_commitment_secret(&seed, commitment_number - 1),
                    next_per_commitment_point,
                };
                conn.send_message(&Message::RevokeAndAck(ra).encode())?;
            }
            SettleStep::SendCommitmentSigned => {
                let cs = sign_next_counterparty_commitment(state, channel_id)?;
                conn.send_message(&Message::CommitmentSigned(cs).encode())?;
            }
            SettleStep::AwaitPerCommitmentPoint => {
                drain_until_counterparty_per_commitment_point(
                    conn,
                    channel_states,
                    revealed_pubkeys,
                    closed_channels,
                    implicit,
                    channel_id,
                    SETTLE_RESOLUTION_TIMEOUT,
                )?;
            }
            SettleStep::AwaitCommitmentSigned => {
                drain_until_counterparty_commitment_signed(
                    conn,
                    channel_states,
                    revealed_pubkeys,
                    closed_channels,
                    implicit,
                    channel_id,
                    SETTLE_RESOLUTION_TIMEOUT,
                )?;
            }
            SettleStep::AwaitResolution => {
                recv_implicit_bolt::<CommitmentSigned>(
                    conn,
                    channel_states,
                    revealed_pubkeys,
                    closed_channels,
                    implicit,
                    SETTLE_RESOLUTION_TIMEOUT,
                )?;
            }
            SettleStep::Done => return Ok(()),
        }
    }
}

/// Drops the connection, dials the target again, and performs the BOLT 1
/// `init` exchange the new connection requires before any other message.
///
/// BOLT 1 requires `init` as the first message of *any* connection, and that
/// each side wait for the other's before sending anything else, so the
/// exchange is repeated in full. The target's is read first, as it sends one
/// unprompted, and ours echoes the features the pre-snapshot setup negotiated
/// so the reconnected session matches the original one.
///
/// `channel_states` is threaded through rather than discarded: anything
/// implicitly handled that arrives alongside the `init` is recorded on the
/// real channel, and would otherwise be reported as an unknown one.
///
/// # Errors
///
/// Returns an error if the reconnect, the `init` exchange, or decoding the
/// target's `init` fails, or [`ExecuteError::UnexpectedMessage`] if the target
/// opens with something other than an `init`.
fn reconnect(
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    closed_channels: &HashSet<ChannelId>,
    negotiations: &mut HashMap<TemporaryChannelId, ChannelNegotiation>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
    context: &ProgramContext,
) -> Result<(), ExecuteError> {
    conn.reconnect()?;

    // BOLT 2: after a reconnect, the target discards any `open_channel` it
    // has not yet received a `funding_created` for, so the
    // `temporary_channel_id` may be reused for a new negotiation.
    negotiations.retain(|_, negotiation| {
        negotiation
            .live
            .as_ref()
            .is_some_and(|pending| pending.funding_built)
    });
    for negotiation in negotiations.values_mut() {
        negotiation.awaiting_orphan_reply.clear();
    }

    // Likewise it may forget a channel it has not sent `funding_signed` for.
    // Its state is kept, as a `funding_signed` we never read may have been
    // sent, but a new `funding_created` may now replace it.
    for state in channel_states.values_mut() {
        if !state.funding_signed_received {
            state.reconnected_before_funding_signed = true;
        }
        if state.unowed_revocation_point.is_some() {
            state.reconnected_after_unowed_revocation = true;
        }
    }

    // The target forgets our queries along with the connection, so answers
    // still owed on the old one will never arrive on the new one. Waiting on
    // them would stall the next query until its read timed out. What it has
    // already told us stays known.
    implicit.gossip.channel_range_query_end = None;
    implicit.gossip.short_channel_ids_query_pending = false;

    let init: Init = recv_explicit_bolt(
        conn,
        channel_states,
        revealed_pubkeys,
        closed_channels,
        implicit,
        RECV_IDLE_TIMEOUT,
    )?;
    log::debug!(
        "reconnect: target init with {} feature bytes",
        init.features.len()
    );

    let ours = Init {
        globalfeatures: Vec::new(),
        features: context.negotiated_features.clone().into_bytes(),
        tlvs: InitTlvs::default(),
    };
    conn.send_message(&Message::Init(ours).encode())?;

    Ok(())
}

/// Builds a `ChannelReestablish` from 4 input variables (wire order).
///
/// The commitment numbers and `my_current_per_commitment_point` are inputs, so
/// a program can still claim any position in the commitment dance, including
/// ones the state never reached.
///
/// `your_last_per_commitment_secret` is not an input: it is filled with the last
/// per-commitment secret the counterparty revealed for `channel_id` (all zeroes
/// before any, as BOLT 2 requires), which is the only value its data-loss
/// protection accepts and is known only at runtime. An invalid secret is reached
/// through the operation's malformation instead.
fn build_channel_reestablish(
    variables: &[Option<Variable>],
    inputs: &[usize],
    channel_states: &HashMap<ChannelId, ChannelState>,
) -> ChannelReestablish {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let your_last_per_commitment_secret = channel_states
        .get(&channel_id)
        .and_then(|state| state.counterparty_last_revealed_secret)
        .unwrap_or([0u8; 32]);

    ChannelReestablish {
        channel_id,
        next_commitment_number: resolve_commitment_number(variables, inputs[1]),
        next_revocation_number: resolve_commitment_number(variables, inputs[2]),
        your_last_per_commitment_secret,
        my_current_per_commitment_point: resolve_pubkey(variables, inputs[3]),
        tlvs: ChannelReestablishTlvs::default(),
    }
}

/// Builds a `closing_complete` from 5 input variables (wire order), signing
/// the closing transaction the scripts, fee and locktime describe.
///
/// If the channel identified by `channel_id` is not tracked there is no
/// funding output to spend, so the message is built with no signature at all,
/// as [`build_funding_created`] does for an incomplete negotiation.
#[allow(clippy::similar_names)] // closer and closee are the BOLT 2 field names
fn build_closing_complete(
    variables: &[Option<Variable>],
    inputs: &[usize],
    channel_states: &HashMap<ChannelId, ChannelState>,
) -> ClosingComplete {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let closer_scriptpubkey = resolve_bytes(variables, inputs[1]).to_vec();
    let closee_scriptpubkey = resolve_bytes(variables, inputs[2]).to_vec();
    let fee_satoshis = resolve_amount(variables, inputs[3]);
    let locktime = resolve_block_height(variables, inputs[4]);

    let tlvs = channel_states
        .get(&channel_id)
        .map_or_else(ClosingTlvs::default, |state| {
            let signatures = state.config.sign_closing_transaction(
                &state.commitments,
                &state.holder,
                &closer_scriptpubkey,
                &closee_scriptpubkey,
                fee_satoshis,
                locktime,
            );
            ClosingTlvs {
                closer_output_only: signatures.closer_output_only,
                closee_output_only: signatures.closee_output_only,
                closer_and_closee_outputs: signatures.closer_and_closee_outputs,
            }
        });

    ClosingComplete {
        channel_id,
        closer_scriptpubkey,
        closee_scriptpubkey,
        fee_satoshis,
        locktime,
        tlvs,
    }
}

/// Builds a `closing_signed` from 6 input variables, signing the legacy
/// closing transaction the scripts and fee describe and offering inputs 4 and
/// 5 as the fee range we accept.
///
/// If the channel identified by `channel_id` is not tracked there is no
/// funding output to spend, so the message is built with an all-zero
/// signature, as [`build_funding_created`] does for an incomplete negotiation.
fn build_closing_signed(
    variables: &[Option<Variable>],
    inputs: &[usize],
    channel_states: &HashMap<ChannelId, ChannelState>,
) -> ClosingSigned {
    let fee_range = (
        resolve_amount(variables, inputs[4]),
        resolve_amount(variables, inputs[5]),
    );

    sign_closing_signed(
        channel_states,
        resolve_channel_id(variables, inputs[0]),
        resolve_bytes(variables, inputs[1]),
        resolve_bytes(variables, inputs[2]),
        resolve_amount(variables, inputs[3]),
        Some(fee_range),
    )
}

/// Builds a `closing_signed` on `channel_id` proposing `fee_satoshis`, signed
/// over the legacy closing transaction paying `local_scriptpubkey` and
/// `remote_scriptpubkey`, or with an all-zero signature if the channel is not
/// tracked.
fn sign_closing_signed(
    channel_states: &HashMap<ChannelId, ChannelState>,
    channel_id: ChannelId,
    local_scriptpubkey: &[u8],
    remote_scriptpubkey: &[u8],
    fee_satoshis: u64,
    fee_range: Option<(u64, u64)>,
) -> ClosingSigned {
    let signature = channel_states.get(&channel_id).map_or_else(
        || Signature::from_compact(&[0u8; 64]).expect("zero bytes parse as a signature"),
        |state| {
            state.config.sign_mutual_close_transaction(
                &state.commitments,
                &state.holder,
                local_scriptpubkey,
                remote_scriptpubkey,
                fee_satoshis,
            )
        },
    );

    ClosingSigned {
        channel_id,
        fee_satoshis,
        signature,
        tlvs: ClosingSignedTlvs { fee_range },
    }
}

/// Receives the counterparty's `closing_signed` for the channel identified by
/// input 0, and completes the legacy close negotiation.
///
/// BOLT 2 has a receiver of a `fee_range` settle on a fee inside it. When that
/// fee differs from input 3, the one we proposed, we answer with a
/// `closing_signed` agreeing to it, signed over inputs 1 and 2 as ours was.
/// Either way the fee is agreed and the channel is gone, so it stops being
/// tracked.
///
/// # Errors
///
/// Returns [`ExecuteError::UnexpectedMessage`] if the counterparty answers with
/// anything other than a `closing_signed`, or any error from receiving or
/// sending.
fn recv_closing_signed(
    variables: &[Option<Variable>],
    inputs: &[usize],
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    closed_channels: &mut HashSet<ChannelId>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
) -> Result<(), ExecuteError> {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let proposed_fee_satoshis = resolve_amount(variables, inputs[3]);

    let cs: ClosingSigned = recv_explicit_bolt(
        conn,
        channel_states,
        revealed_pubkeys,
        closed_channels,
        implicit,
        RECV_IDLE_TIMEOUT,
    )?;
    log::debug!(
        "received closing_signed on {}: fee={}",
        cs.channel_id,
        cs.fee_satoshis
    );

    if cs.fee_satoshis != proposed_fee_satoshis {
        let agreed = sign_closing_signed(
            channel_states,
            channel_id,
            resolve_bytes(variables, inputs[1]),
            resolve_bytes(variables, inputs[2]),
            cs.fee_satoshis,
            None,
        );
        conn.send_message(&Message::ClosingSigned(agreed).encode())?;
    }

    // The close is agreed on both sides, so the channel is gone: stop tracking
    // it, as a later operation naming it must treat it as the unknown channel
    // it now is. It is remembered as closed so a `channel_ready` still in flight
    // from before the close is not mistaken for one on an unknown channel.
    channel_states.remove(&channel_id);
    closed_channels.insert(channel_id);
    Ok(())
}

/// Builds a `GossipTimestampFilter` from 3 input variables (wire order).
fn build_gossip_timestamp_filter(
    variables: &[Option<Variable>],
    inputs: &[usize],
) -> GossipTimestampFilter {
    GossipTimestampFilter::new(
        resolve_chain_hash(variables, inputs[0]),
        resolve_timestamp(variables, inputs[1]),
        resolve_timestamp(variables, inputs[2]),
    )
}

/// Encodes `flags` as the minimally encoded bigsize BOLT 7 carries gossip
/// query flags in.
fn encode_query_flags(flags: u8) -> Vec<u8> {
    let mut out = Vec::new();
    BigSize(u64::from(flags)).write(&mut out);
    out
}

/// Builds a `QueryChannelRange` from 5 input variables (wire order). When
/// `include_query_option` is set it carries the `query_option` TLV, encoded
/// from input 3, or input 4 verbatim when `raw` is set.
fn build_query_channel_range(
    variables: &[Option<Variable>],
    inputs: &[usize],
    include_query_option: bool,
    raw: bool,
) -> QueryChannelRange {
    let query_option = include_query_option.then(|| {
        if raw {
            resolve_bytes(variables, inputs[4]).to_vec()
        } else {
            encode_query_flags(resolve_u8(variables, inputs[3]))
        }
    });
    QueryChannelRange {
        chain_hash: resolve_chain_hash(variables, inputs[0]),
        first_blocknum: resolve_block_height(variables, inputs[1]),
        number_of_blocks: resolve_block_height(variables, inputs[2]),
        tlvs: QueryChannelRangeTlvs { query_option },
    }
}

/// Builds a `ReplyChannelRange` carrying one `short_channel_id` from 5 input
/// variables (wire order).
fn build_reply_channel_range(
    variables: &[Option<Variable>],
    inputs: &[usize],
) -> ReplyChannelRange {
    ReplyChannelRange {
        chain_hash: resolve_chain_hash(variables, inputs[0]),
        first_blocknum: resolve_block_height(variables, inputs[1]),
        number_of_blocks: resolve_block_height(variables, inputs[2]),
        sync_complete: resolve_u8(variables, inputs[3]),
        short_channel_ids: EncodedShortIds::uncompressed(vec![resolve_short_channel_id(
            variables, inputs[4],
        )]),
        tlvs: ReplyChannelRangeTlvs::default(),
    }
}

/// Builds a `QueryShortChannelIds` from 5 input variables (wire order).
///
/// Normally it queries the one channel of input 1, with input 2 as its flag
/// when `include_query_flags` is set. With `raw` the id list is input 3 and
/// the flags input 4, both sent verbatim so either can be malformed.
fn build_query_short_channel_ids(
    variables: &[Option<Variable>],
    inputs: &[usize],
    include_query_flags: bool,
    raw: bool,
) -> QueryShortChannelIds {
    let short_channel_ids = if raw {
        EncodedShortIds::raw(resolve_bytes(variables, inputs[3]).to_vec())
    } else {
        EncodedShortIds::uncompressed(vec![resolve_short_channel_id(variables, inputs[1])])
    };
    let query_flags = include_query_flags.then(|| {
        if raw {
            resolve_bytes(variables, inputs[4]).to_vec()
        } else {
            // BOLT 7 carries one flag per queried id, behind the same encoding
            // type byte as `encoded_short_ids`; 0 is uncompressed.
            let mut flags = vec![0];
            flags.extend(encode_query_flags(resolve_u8(variables, inputs[2])));
            flags
        }
    });
    QueryShortChannelIds {
        chain_hash: resolve_chain_hash(variables, inputs[0]),
        short_channel_ids,
        tlvs: QueryShortChannelIdsTlvs { query_flags },
    }
}

/// Builds a `ReplyShortChannelIdsEnd` from 2 input variables (wire order).
fn build_reply_short_channel_ids_end(
    variables: &[Option<Variable>],
    inputs: &[usize],
) -> ReplyShortChannelIdsEnd {
    ReplyShortChannelIdsEnd {
        chain_hash: resolve_chain_hash(variables, inputs[0]),
        full_information: resolve_u8(variables, inputs[1]),
    }
}

/// Builds a `Shutdown` message from 2 input variables (wire order).
fn build_shutdown(variables: &[Option<Variable>], inputs: &[usize]) -> Shutdown {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let scriptpubkey = resolve_bytes(variables, inputs[1]).to_vec();
    Shutdown::for_channel(channel_id, scriptpubkey)
}

/// Builds an `Error` message from 2 input variables (wire order).
fn build_error(variables: &[Option<Variable>], inputs: &[usize]) -> smite::bolt::Error {
    smite::bolt::Error {
        channel_id: resolve_channel_id(variables, inputs[0]),
        data: resolve_bytes(variables, inputs[1]).to_vec(),
    }
}

/// Builds a `Warning` message from 2 input variables (wire order).
fn build_warning(variables: &[Option<Variable>], inputs: &[usize]) -> Warning {
    Warning {
        channel_id: resolve_channel_id(variables, inputs[0]),
        data: resolve_bytes(variables, inputs[1]).to_vec(),
    }
}

/// Returns the short channel ID of the funding output `outpoint`, or `None` if
/// its transaction is unknown to the node or not yet confirmed.
fn lookup_short_channel_id(
    bitcoin_cli: &mut impl BitcoinRpc,
    outpoint: OutPoint,
) -> Option<ShortChannelId> {
    let pos = bitcoin_cli.get_transaction_block_position(outpoint.txid)?;
    let vout = u16::try_from(outpoint.vout).expect("funding output index fits in u16");
    Some(ShortChannelId::new(pos.block_height, pos.tx_index, vout))
}

/// Builds a signed `ChannelAnnouncement` from 7 input variables.
fn build_channel_announcement(
    variables: &[Option<Variable>],
    inputs: &[usize],
) -> ChannelAnnouncement {
    let features = resolve_features(variables, inputs[0]).to_vec();
    let chain_hash = resolve_chain_hash(variables, inputs[1]);
    let short_channel_id = resolve_short_channel_id(variables, inputs[2]);
    let node_sk_1_bytes = resolve_private_key(variables, inputs[3]);
    let node_sk_2_bytes = resolve_private_key(variables, inputs[4]);
    let bitcoin_sk_1_bytes = resolve_private_key(variables, inputs[5]);
    let bitcoin_sk_2_bytes = resolve_private_key(variables, inputs[6]);

    let node_sk_1 = SecretKey::from_slice(&node_sk_1_bytes).expect("valid private key");
    let node_sk_2 = SecretKey::from_slice(&node_sk_2_bytes).expect("valid private key");
    let bitcoin_sk_1 = SecretKey::from_slice(&bitcoin_sk_1_bytes).expect("valid private key");
    let bitcoin_sk_2 = SecretKey::from_slice(&bitcoin_sk_2_bytes).expect("valid private key");

    let secp = Secp256k1::new();
    let node_id_1 = PublicKey::from_secret_key(&secp, &node_sk_1);
    let node_id_2 = PublicKey::from_secret_key(&secp, &node_sk_2);
    let bitcoin_key_1 = PublicKey::from_secret_key(&secp, &bitcoin_sk_1);
    let bitcoin_key_2 = PublicKey::from_secret_key(&secp, &bitcoin_sk_2);

    let placeholder = Signature::from_compact(&[0u8; 64]).expect("zero bytes parse as a signature");
    let mut ca = ChannelAnnouncement {
        node_signature_1: placeholder,
        node_signature_2: placeholder,
        bitcoin_signature_1: placeholder,
        bitcoin_signature_2: placeholder,
        features,
        chain_hash,
        short_channel_id,
        node_id_1,
        node_id_2,
        bitcoin_key_1,
        bitcoin_key_2,
        extra: Vec::new(),
    };
    ca.sign(&node_sk_1, &node_sk_2, &bitcoin_sk_1, &bitcoin_sk_2);
    ca
}

/// Builds an `AnnouncementSignatures` message from 8 input variables.
///
/// Signs the `channel_announcement` body with our node and bitcoin secret keys
/// (inputs 4 and 6). The body is assembled with pubkeys sorted lexicographically
/// per BOLT 7 using the target's public keys (inputs 5 and 7) directly.
fn build_announcement_signatures(
    variables: &[Option<Variable>],
    inputs: &[usize],
) -> AnnouncementSignatures {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let features = resolve_features(variables, inputs[1]).to_vec();
    let chain_hash = resolve_chain_hash(variables, inputs[2]);
    let short_channel_id = resolve_short_channel_id(variables, inputs[3]);
    let node_sk_1_bytes = resolve_private_key(variables, inputs[4]);
    let node_id_2 = resolve_pubkey(variables, inputs[5]);
    let bitcoin_sk_1_bytes = resolve_private_key(variables, inputs[6]);
    let bitcoin_key_2 = resolve_pubkey(variables, inputs[7]);

    let node_sk_1 = SecretKey::from_slice(&node_sk_1_bytes).expect("valid private key");
    let bitcoin_sk_1 = SecretKey::from_slice(&bitcoin_sk_1_bytes).expect("valid private key");

    let secp = Secp256k1::new();
    let node_id_1 = PublicKey::from_secret_key(&secp, &node_sk_1);
    let bitcoin_key_1 = PublicKey::from_secret_key(&secp, &bitcoin_sk_1);

    // BOLT 7 requires node_id_1 < node_id_2 lexicographically (serialized
    // compressed form).  Sort the pubkeys so the body we sign is valid.
    let (n1, n2, bk1, bk2) = if node_id_1.serialize() <= node_id_2.serialize() {
        (node_id_1, node_id_2, bitcoin_key_1, bitcoin_key_2)
    } else {
        (node_id_2, node_id_1, bitcoin_key_2, bitcoin_key_1)
    };

    let placeholder = Signature::from_compact(&[0u8; 64]).expect("zero bytes parse as a signature");
    let ca = ChannelAnnouncement {
        node_signature_1: placeholder,
        node_signature_2: placeholder,
        bitcoin_signature_1: placeholder,
        bitcoin_signature_2: placeholder,
        features,
        chain_hash,
        short_channel_id,
        node_id_1: n1,
        node_id_2: n2,
        bitcoin_key_1: bk1,
        bitcoin_key_2: bk2,
        extra: Vec::new(),
    };

    // Sign the correctly-ordered body digest with our keys only.
    let digest = ca.signing_digest();
    let node_signature = secp.sign_ecdsa(&digest, &node_sk_1);
    let bitcoin_signature = secp.sign_ecdsa(&digest, &bitcoin_sk_1);

    AnnouncementSignatures {
        channel_id,
        short_channel_id,
        node_signature,
        bitcoin_signature,
    }
}

/// Builds a signed `NodeAnnouncement` from 4 input variables.
fn build_node_announcement(
    variables: &[Option<Variable>],
    inputs: &[usize],
    rgb_color: [u8; 3],
    alias: [u8; 32],
) -> NodeAnnouncement {
    let sk_bytes = resolve_private_key(variables, inputs[0]);
    let features = resolve_features(variables, inputs[1]).to_vec();
    let timestamp = resolve_timestamp(variables, inputs[2]);
    let addresses = resolve_bytes(variables, inputs[3]).to_vec();

    let sk = SecretKey::from_slice(&sk_bytes).expect("valid private key");
    let secp = Secp256k1::new();
    let node_id = PublicKey::from_secret_key(&secp, &sk);

    let mut na = NodeAnnouncement {
        signature: Signature::from_compact(&[0u8; 64]).expect("zero bytes parse as a signature"),
        features,
        timestamp,
        node_id,
        rgb_color,
        alias,
        addresses,
        extra: Vec::new(),
    };
    na.sign(&sk);
    na
}

/// Builds a signed `ChannelUpdate` from 11 input variables.
fn build_channel_update(variables: &[Option<Variable>], inputs: &[usize]) -> ChannelUpdate {
    let sk_bytes = resolve_private_key(variables, inputs[0]);
    let chain_hash = resolve_chain_hash(variables, inputs[1]);
    let short_channel_id = resolve_short_channel_id(variables, inputs[2]);
    let timestamp = resolve_timestamp(variables, inputs[3]);
    let message_flags = resolve_u8(variables, inputs[4]);
    let channel_flags = resolve_u8(variables, inputs[5]);
    let cltv_expiry_delta = resolve_u16(variables, inputs[6]);
    let htlc_minimum_msat = resolve_amount(variables, inputs[7]);
    let fee_base_msat = resolve_forwarding_fee(variables, inputs[8]);
    let fee_proportional_millionths = resolve_forwarding_fee(variables, inputs[9]);
    let htlc_maximum_msat = resolve_amount(variables, inputs[10]);

    let sk = SecretKey::from_slice(&sk_bytes).expect("valid private key");

    let mut cu = ChannelUpdate {
        signature: bitcoin::secp256k1::ecdsa::Signature::from_compact(&[0u8; 64])
            .expect("zero bytes parse as a signature"),
        chain_hash,
        short_channel_id,
        timestamp,
        message_flags,
        channel_flags,
        cltv_expiry_delta,
        htlc_minimum_msat,
        fee_base_msat,
        fee_proportional_millionths,
        htlc_maximum_msat,
        extra: Vec::new(),
    };
    cu.sign(&sk);
    cu
}

/// Returns `true` if a message of type `msg_type` is handled implicitly by the
/// executor, i.e. recorded into `channel_states` by [`recv_non_ping`] and
/// skipped by explicit receives.
///
/// This currently includes:
/// - `channel_ready`
/// - `update_add_htlc`
/// - `update_fulfill_htlc`, `update_fail_htlc`, `update_fail_malformed_htlc`
/// - `commitment_signed`
/// - `revoke_and_ack`
/// - `channel_announcement`, `node_announcement`, `channel_update`
/// - `reply_channel_range`, `reply_short_channel_ids_end`
fn is_implicitly_handled(msg_type: MessageType) -> bool {
    matches!(
        msg_type,
        MessageType::CHANNEL_READY
            | MessageType::UPDATE_ADD_HTLC
            | MessageType::UPDATE_FULFILL_HTLC
            | MessageType::UPDATE_FAIL_HTLC
            | MessageType::COMMITMENT_SIGNED
            | MessageType::REVOKE_AND_ACK
            | MessageType::UPDATE_FAIL_MALFORMED_HTLC
            | MessageType::CHANNEL_ANNOUNCEMENT
            | MessageType::NODE_ANNOUNCEMENT
            | MessageType::CHANNEL_UPDATE
            | MessageType::REPLY_CHANNEL_RANGE
            | MessageType::REPLY_SHORT_CHANNEL_IDS_END
    )
}

/// Returns the channel id of a commitment-dance or HTLC-update `msg` whose
/// channel we have already closed and no longer track.
///
/// Such a message is one the target sent before our teardown that we only now
/// drain; its state is gone, so the caller ignores it rather than mistaking it
/// for a message on a channel we never opened. This mirrors the stale-message
/// grace [`record_recv_channel_ready`] gives a late `channel_ready`.
fn stale_closed_channel_update(
    msg: &Message,
    channel_states: &HashMap<ChannelId, ChannelState>,
    closed_channels: &HashSet<ChannelId>,
) -> Option<ChannelId> {
    let channel_id = match msg {
        Message::UpdateAddHtlc(m) => m.channel_id,
        Message::UpdateFulfillHtlc(m) => m.channel_id,
        Message::UpdateFailHtlc(m) => m.channel_id,
        Message::UpdateFailMalformedHtlc(m) => m.channel_id,
        Message::CommitmentSigned(m) => m.channel_id,
        Message::RevokeAndAck(m) => m.channel_id,
        _ => return None,
    };
    (!channel_states.contains_key(&channel_id) && closed_channels.contains(&channel_id))
        .then_some(channel_id)
}

/// State [`recv_non_ping`] records implicitly handled messages into, or reads
/// to judge them, beyond the channel states and revealed pubkeys every receive
/// carries. Threaded to it by every path that receives, since such a message
/// may arrive on any of them.
struct ImplicitRecvState<'a, B> {
    /// Gossip learnt from the target and gossip queries awaiting its answers.
    gossip: &'a mut GossipState,
    /// Interface to bitcoind, for the funding transaction's confirmations and
    /// real `short_channel_id`.
    bitcoin_cli: &'a mut B,
    /// Features negotiated between the target node and Smite.
    negotiated_features: &'a Features,
    /// Every `short_channel_id` revealed on the wire, both advertised aliases
    /// and derived real ones, mapped to the channel that owns it.
    revealed_scids: &'a mut HashMap<ShortChannelId, ChannelId>,
}

/// Receives the next message of interest, auto-responding to pings and silently
/// skipping unknown odd-type messages.
///
/// Implicitly handled messages (see [`is_implicitly_handled`]) are recorded
/// into `channel_states` before being returned.
///
/// The read is bounded by `timeout`.
///
/// # Errors
///
/// Returns [`ExecuteError::PeerError`] on a received `error`, or any error from
/// receiving, decoding, or recording the message.
#[allow(clippy::similar_names)] // ping and pong are canonical names
#[allow(clippy::too_many_lines)] // one arm per message type reads clearest inline
fn recv_non_ping(
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    closed_channels: &HashSet<ChannelId>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
    timeout: Duration,
) -> Result<Message, ExecuteError> {
    let previous = conn.read_timeout()?;
    conn.set_read_timeout(Some(timeout))?;

    let result: Result<Message, ExecuteError> = (|| loop {
        let msg_bytes = conn.recv_message()?;
        let msg = Message::decode(&msg_bytes)?;
        // Drain (ignore) a commitment-dance/HTLC-update message for a channel we
        // already closed; see [`stale_closed_channel_update`].
        if let Some(id) = stale_closed_channel_update(&msg, channel_states, closed_channels) {
            log::debug!("ignoring stale {} on closed channel {id}", msg.msg_type());
            continue;
        }
        match msg {
            Message::Ping(ping) => {
                let pong = Message::Pong(Pong::respond_to(&ping)).encode();
                conn.send_message(&pong)?;
            }
            Message::ChannelReady(ref cr) => {
                log::debug!("received channel_ready on {}", cr.channel_id);
                let channel = channel_states.get(&cr.channel_id);
                // A `channel_ready` for a channel we closed crossed our teardown
                // on the wire; ignore it. One for a channel we never funded is
                // reported by `ChannelReadyOracle`.
                if channel.is_none() && closed_channels.contains(&cr.channel_id) {
                    return Ok(msg);
                }
                // TODO: Both lookups below call `getrawtransaction`. Returning
                // confirmations alongside the block position would save one RPC.
                let funding_outpoint = channel
                    .filter(|c| c.is_funding_outpoint_valid)
                    .map(|c| c.config.funding_outpoint);
                let funding_confirmations = funding_outpoint.map_or(0, |o| {
                    implicit.bitcoin_cli.get_transaction_confirmations(o.txid)
                });
                let funding_scid =
                    funding_outpoint.and_then(|o| lookup_short_channel_id(implicit.bitcoin_cli, o));
                ChannelReadyOracle.evaluate(&ChannelReadyContext {
                    channel_ready: cr,
                    channel,
                    negotiated_features: implicit.negotiated_features,
                    revealed_pubkeys,
                    funding_confirmations,
                    revealed_scids: implicit.revealed_scids,
                    funding_scid,
                })?;
                record_recv_channel_ready(
                    channel_states,
                    revealed_pubkeys,
                    implicit.revealed_scids,
                    funding_scid,
                    cr,
                );
                return Ok(msg);
            }
            Message::UpdateAddHtlc(ref ua) => {
                log::debug!("received update_add_htlc on {}", ua.channel_id);
                record_recv_update_add_htlc(channel_states, ua)?;
                return Ok(msg);
            }
            Message::UpdateFulfillHtlc(ref uf) => {
                log::debug!("received update_fulfill_htlc on {}", uf.channel_id);
                record_recv_htlc_settlement(channel_states, uf.channel_id, uf.id, true)?;
                return Ok(msg);
            }
            Message::UpdateFailHtlc(ref uf) => {
                log::debug!("received update_fail_htlc on {}", uf.channel_id);
                record_recv_htlc_settlement(channel_states, uf.channel_id, uf.id, false)?;
                return Ok(msg);
            }
            Message::CommitmentSigned(ref cs) => {
                log::debug!("received commitment_signed on {}", cs.channel_id);
                record_recv_commitment_signed(channel_states, cs)?;
                return Ok(msg);
            }
            Message::RevokeAndAck(ref ra) => {
                log::debug!("received revoke_and_ack on {}", ra.channel_id);
                record_recv_revoke_and_ack(channel_states, revealed_pubkeys, ra)?;
                return Ok(msg);
            }
            Message::UpdateFailMalformedHtlc(ref ufm) => {
                log::debug!("received update_fail_malformed_htlc on {}", ufm.channel_id);
                record_recv_htlc_settlement(channel_states, ufm.channel_id, ufm.id, false)?;
                return Ok(msg);
            }
            // The counterparty closes in the same direction we do, so it
            // sends its own `closing_complete` alongside answering ours.
            // Nothing answers it yet, so skip past it rather than failing the
            // `closing_sig` we are waiting for as an unexpected message.
            //
            // TODO: Answer it with a `closing_sig` once one can be built.
            Message::ClosingComplete(ref cc) => {
                log::debug!(
                    "skipping closing_complete on {}: fee={} locktime={}",
                    cc.channel_id,
                    cc.fee_satoshis,
                    cc.locktime,
                );
            }
            // TODO: No scenario consumes the target's view of the dance yet.
            // Revisit once an oracle can judge it against our channel state.
            Message::ChannelReestablish(ref re) => {
                log::debug!(
                    "skipping channel_reestablish on {}: next_commitment={} next_revocation={}",
                    re.channel_id,
                    re.next_commitment_number,
                    re.next_revocation_number,
                );
            }
            Message::Unknown { .. } => {
                log::debug!("skipping message {msg}");
            }
            // Gossip, recorded or answered, and handed back when recording it
            // makes it implicitly handled.
            Message::ChannelAnnouncement(_)
            | Message::NodeAnnouncement(_)
            | Message::ChannelUpdate(_)
            | Message::ReplyChannelRange(_)
            | Message::ReplyShortChannelIdsEnd(_)
            | Message::QueryChannelRange(_)
            | Message::QueryShortChannelIds(_)
            | Message::AnnouncementSignatures(_)
            | Message::GossipTimestampFilter(_) => {
                handle_recv_gossip(conn, implicit.gossip, &msg)?;
                if is_implicitly_handled(msg.msg_type()) {
                    return Ok(msg);
                }
            }
            // Surface the received error message.
            Message::Error(e) => return Err(ExecuteError::PeerError(e)),
            // Log the human-readable data before handing the message to the
            // caller, which typically only inspects the message type.
            Message::Warning(ref w) => {
                log::debug!(
                    "received warning on {}: {}",
                    w.channel_id,
                    String::from_utf8_lossy(&w.data)
                );
                return Ok(msg);
            }
            Message::TxAbort(ref a) => {
                log::debug!(
                    "received tx_abort on {}: {}",
                    a.channel_id,
                    String::from_utf8_lossy(&a.data)
                );
                return Ok(msg);
            }
            other => return Ok(other),
        }
    })();

    // Ignore a restore failure so the receive's own result is surfaced.
    let _ = conn.set_read_timeout(previous);
    result
}

/// Receives and decodes the next implicitly handled message of type `M`.
///
/// Implicitly handled messages are recorded into `channel_states`, and the
/// receive continues past implicit messages that are not an `M`.
///
/// # Errors
///
/// Returns [`ExecuteError::UnexpectedMessage`] on a message that is not
/// implicitly handled, or any error from [`recv_non_ping`].
///
/// # Panics
///
/// Panics if `M` is not implicitly handled, which would make every receive
/// fail. Such a call is a bug; use [`recv_explicit_bolt`] instead.
fn recv_implicit_bolt<M: FromMessage>(
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    closed_channels: &HashSet<ChannelId>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
    timeout: Duration,
) -> Result<M, ExecuteError> {
    assert!(
        is_implicitly_handled(M::TYPE),
        "recv_implicit_bolt called with explicitly handled type {}",
        M::TYPE
    );
    loop {
        let msg = recv_non_ping(
            conn,
            channel_states,
            revealed_pubkeys,
            closed_channels,
            implicit,
            timeout,
        )?;
        if !is_implicitly_handled(msg.msg_type()) {
            return Err(ExecuteError::UnexpectedMessage {
                expected: M::TYPE,
                got: msg.msg_type(),
            });
        }
        if let Some(m) = M::from_message(msg) {
            return Ok(m);
        }
    }
}

/// Receives and decodes the next explicitly handled message, requiring it to be
/// an `M`.
///
/// Implicitly handled messages are recorded into `channel_states` and skipped.
///
/// # Errors
///
/// Returns [`ExecuteError::UnexpectedMessage`] if the first explicitly handled
/// message is not an `M`, or any error from [`recv_non_ping`].
///
/// # Panics
///
/// Panics if `M` is implicitly handled, which would skip every `M` until the
/// read times out. Such a call is a bug; use [`recv_implicit_bolt`] instead.
fn recv_explicit_bolt<M: FromMessage>(
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    closed_channels: &HashSet<ChannelId>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
    timeout: Duration,
) -> Result<M, ExecuteError> {
    assert!(
        !is_implicitly_handled(M::TYPE),
        "recv_explicit_bolt called with implicitly handled type {}",
        M::TYPE
    );
    let msg = loop {
        let msg = recv_non_ping(
            conn,
            channel_states,
            revealed_pubkeys,
            closed_channels,
            implicit,
            timeout,
        )?;
        if !is_implicitly_handled(msg.msg_type()) {
            break msg;
        }
    };
    let got = msg.msg_type();
    M::from_message(msg).ok_or(ExecuteError::UnexpectedMessage {
        expected: M::TYPE,
        got,
    })
}

/// Receives until the counterparty's next per-commitment point on `channel_id`
/// is known, i.e. until the channel has a commitment we can sign.
///
/// Which message reveals it follows from the counterparty's commitment number:
/// they reveal their first point in `channel_ready`, and every later one in the
/// `revoke_and_ack` answering the `commitment_signed` that advanced them. Both
/// are recorded by [`recv_non_ping`] as they arrive.
///
/// Returns immediately once the point is known, and for an untracked
/// `channel_id`, whose point can never arrive.
///
/// # Errors
///
/// Returns [`ExecuteError::UnexpectedMessage`] if the counterparty answers with
/// a message that is not implicitly handled, or any error from receiving,
/// including a timeout if it does not answer at all.
fn drain_until_counterparty_per_commitment_point(
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    closed_channels: &HashSet<ChannelId>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
    channel_id: ChannelId,
    timeout: Duration,
) -> Result<(), ExecuteError> {
    // Loop while the counterparty still owes us a point, yielding whether the
    // one owed is their first. The borrow ends with the condition, leaving the
    // body free to record into `channel_states`.
    while let Some(awaiting_first_point) = channel_states.get(&channel_id).and_then(|state| {
        state
            .next_counterparty_per_commitment_point()
            .is_none()
            .then(|| state.counterparty_commitment_state().commitment_number == 0)
    }) {
        if awaiting_first_point {
            recv_implicit_bolt::<ChannelReady>(
                conn,
                channel_states,
                revealed_pubkeys,
                closed_channels,
                implicit,
                RECV_CHANNEL_READY_TIMEOUT,
            )?;
        } else {
            recv_implicit_bolt::<RevokeAndAck>(
                conn,
                channel_states,
                revealed_pubkeys,
                closed_channels,
                implicit,
                timeout,
            )?;
        }
    }

    Ok(())
}

/// Returns `true` if the counterparty owes us a `commitment_signed`.
///
/// They can only sign a commitment we have revealed a point for, so an
/// unconsumed holder per-commitment point is a precondition: while it is `None`
/// they are the ones waiting, on the `revoke_and_ack` we owe them, and nothing
/// is owed to us.
///
/// Given that, one is owed whenever an HTLC update is in flight towards the
/// holder's commitment, which happens whichever side opened the dance:
///
/// - we opened it: the updates we signed onto the counterparty's commitment sit
///   in its `awaiting_revoke` until their `revoke_and_ack` moves them to the
///   holder's `pending`, with their `commitment_signed` to follow;
/// - they opened it: their `update_fulfill_htlc` or `update_fail_htlc` lands
///   directly in the holder's `pending`, again with a `commitment_signed` to
///   follow.
///
/// Their `commitment_signed` empties the holder's `pending` by applying it, so
/// both queues are clear once nothing is owed.
fn is_commitment_signed_owed(state: &ChannelState) -> bool {
    state.next_holder_per_commitment_point().is_some()
        && (!state.holder_htlc_updates().pending.is_empty()
            || !state.counterparty_htlc_updates().awaiting_revoke.is_empty())
}

/// Receives until the counterparty no longer owes us a `commitment_signed`, as
/// judged by [`is_commitment_signed_owed`].
///
/// Returns immediately when nothing is owed, and for an untracked `channel_id`,
/// whose `commitment_signed` can never arrive.
///
/// # Errors
///
/// Returns [`ExecuteError::UnexpectedMessage`] if the counterparty answers with
/// a message that is not implicitly handled, or any error from receiving,
/// including a timeout if it does not answer at all.
fn drain_until_counterparty_commitment_signed(
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    closed_channels: &HashSet<ChannelId>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
    channel_id: ChannelId,
    timeout: Duration,
) -> Result<(), ExecuteError> {
    while channel_states
        .get(&channel_id)
        .is_some_and(is_commitment_signed_owed)
    {
        recv_implicit_bolt::<CommitmentSigned>(
            conn,
            channel_states,
            revealed_pubkeys,
            closed_channels,
            implicit,
            timeout,
        )?;
    }

    Ok(())
}

/// Receives until our outstanding `query_channel_range` has had its final
/// reply, as BOLT 7 requires before another is sent.
///
/// Returns immediately when no query is outstanding.
///
/// # Errors
///
/// Returns [`ExecuteError::UnexpectedMessage`] if the target answers with a
/// message that is not implicitly handled, or any error from receiving,
/// including a timeout if it does not answer at all.
fn drain_until_channel_range_answered(
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    closed_channels: &HashSet<ChannelId>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
) -> Result<(), ExecuteError> {
    while implicit.gossip.channel_range_query_end.is_some() {
        recv_implicit_bolt::<ReplyChannelRange>(
            conn,
            channel_states,
            revealed_pubkeys,
            closed_channels,
            implicit,
            RECV_IDLE_TIMEOUT,
        )?;
    }

    Ok(())
}

/// Receives until our outstanding `query_short_channel_ids` has had its
/// `reply_short_channel_ids_end`, as BOLT 7 requires before another is sent.
/// The announcements answering it are recorded on the way past.
///
/// Returns immediately when no query is outstanding.
///
/// # Errors
///
/// Returns [`ExecuteError::UnexpectedMessage`] if the target answers with a
/// message that is not implicitly handled, or any error from receiving,
/// including a timeout if it does not answer at all.
fn drain_until_short_channel_ids_answered(
    conn: &mut impl Connection,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    closed_channels: &HashSet<ChannelId>,
    implicit: &mut ImplicitRecvState<'_, impl BitcoinRpc>,
) -> Result<(), ExecuteError> {
    while implicit.gossip.short_channel_ids_query_pending {
        recv_implicit_bolt::<ReplyShortChannelIdsEnd>(
            conn,
            channel_states,
            revealed_pubkeys,
            closed_channels,
            implicit,
            RECV_IDLE_TIMEOUT,
        )?;
    }

    Ok(())
}

/// Returns `true` if the target owes us a `channel_ready` message.
///
/// A `channel_ready` is expected when a tracked channel has not yet received
/// one, the advertised funding outpoint pays the negotiated funding output, the
/// funding transaction was mined only after we sent `funding_created`, we have
/// not sent a signature the peer is required to reject, and it has at least
/// `minimum_depth` confirmations (as specified in the received
/// `accept_channel`).
fn is_channel_ready_expected(
    channel_states: &HashMap<ChannelId, ChannelState>,
    bitcoin_cli: &mut impl BitcoinRpc,
) -> bool {
    channel_states.values().any(|state| {
        state.received_channel_ready_point.is_none()
            && state.is_funding_outpoint_valid
            && !state.was_funding_mined_prematurely
            && !state.sent_invalid_signature
            && bitcoin_cli.get_transaction_confirmations(state.config.funding_outpoint.txid)
                >= state.config.minimum_depth
    })
}

/// Records a sent `open_channel`, keyed by `temporary_channel_id`, so the
/// funding flow can build commitments from the values actually put on the wire.
///
/// If a negotiation for the same `temporary_channel_id` is still in progress,
/// it is left untouched, preserving the first `open_channel`. Once a
/// `funding_created` has been built, it is overwritten, allowing the
/// `temporary_channel_id` to be reused for a new negotiation.
///
/// Either way, all six pubkeys are recorded in `revealed_pubkeys` as ours,
/// keeping only the first origin of each. `instruction` is the index of the
/// `SendOpenChannel` instruction.
fn record_send_open_channel(
    negotiations: &mut HashMap<TemporaryChannelId, ChannelNegotiation>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    open_channel: &OpenChannel,
    instruction: usize,
) {
    // Record the sent pubkeys as ours, whether or not the negotiation below is
    // updated. We may send a pubkey many times but only its first origin is
    // recorded.
    for pubkey in open_channel.pubkeys() {
        revealed_pubkeys
            .entry(pubkey)
            .or_insert(KeyOrigin::Ours { instruction });
    }

    let negotiation = negotiations
        .entry(open_channel.temporary_channel_id)
        .or_default();
    if negotiation
        .live
        .as_ref()
        .is_some_and(|pending| !pending.funding_built)
    {
        return;
    }

    negotiation.live = Some(PendingChannel {
        open_channel: open_channel.clone(),
        accept_channel: None,
        funding_built: false,
    });
}

/// Validates a received `accept_channel` against the negotiation it answers.
///
/// Replies to failed negotiations are checked against those negotiations,
/// oldest first, because a target may have sent its reply before receiving our
/// `error`. A valid orphan reply is consumed without restoring the failed
/// negotiation.
fn record_recv_accept_channel(
    negotiations: &mut HashMap<TemporaryChannelId, ChannelNegotiation>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    accept_channel: &AcceptChannel,
    negotiated_features: &Features,
) -> Result<(), Violation> {
    fn evaluate(
        accept_channel: &AcceptChannel,
        negotiation: Option<&PendingChannel>,
        negotiated_features: &Features,
        revealed_pubkeys: &HashMap<PublicKey, KeyOrigin>,
    ) -> Result<(), Violation> {
        AcceptChannelOracle.evaluate(&AcceptChannelContext {
            accept_channel,
            negotiation,
            negotiated_features,
            revealed_pubkeys,
        })
    }
    let Some(negotiation) = negotiations.get_mut(&accept_channel.temporary_channel_id) else {
        return evaluate(accept_channel, None, negotiated_features, revealed_pubkeys);
    };

    let mut oldest_violation = None;
    while let Some(orphan) = negotiation.awaiting_orphan_reply.pop_front() {
        match evaluate(
            accept_channel,
            Some(&orphan),
            negotiated_features,
            revealed_pubkeys,
        ) {
            Ok(()) => return Ok(()),
            Err(violation) => _ = oldest_violation.get_or_insert(violation),
        }
    }

    let Some(live) = negotiation.live.as_mut() else {
        return Err(oldest_violation.unwrap_or_else(|| {
            evaluate(accept_channel, None, negotiated_features, revealed_pubkeys)
                .expect_err("no live negotiation must fail as unknown")
        }));
    };
    evaluate(
        accept_channel,
        Some(live),
        negotiated_features,
        revealed_pubkeys,
    )
    .map_err(|violation| oldest_violation.unwrap_or(violation))?;
    live.accept_channel = Some(accept_channel.clone());

    let channel = accept_channel.temporary_channel_id;
    // Static pubkeys may recur across channels, so keep the first origin.
    for (field, pubkey) in accept_channel.static_pubkeys() {
        revealed_pubkeys
            .entry(pubkey)
            .or_insert(KeyOrigin::TargetStatic { channel, field });
    }
    // A per-commitment point is unique, so record its only origin.
    revealed_pubkeys.insert(
        accept_channel.first_per_commitment_point,
        KeyOrigin::TargetPcp {
            channel,
            commitment_number: 0,
        },
    );

    Ok(())
}

/// Settles which of two channels opened on the same funding outpoint a
/// received `funding_signed` answers.
///
/// The target accepting one of them and rejecting the other is not a
/// violation, so the colliding channel takes over the `channel_id` when the
/// signature verifies against its initial commitment but not the tracked one's.
/// Either way it is dropped: once one channel is funded, the other `funding_signed`
/// would be a duplicate.
fn settle_colliding_channel(
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    funding_signed: &FundingSigned,
) {
    let Some(state) = channel_states.get_mut(&funding_signed.channel_id) else {
        return;
    };
    let Some(colliding) = state.colliding_channel.take() else {
        return;
    };
    let signs = |state: &ChannelState| {
        state.config.verify_counterparty_signature(
            &state.commitments,
            &state.holder,
            &funding_signed.signature,
            &[],
        )
    };
    if !signs(state) && signs(&colliding) {
        *state = *colliding;
    }
}

/// Records that a `funding_signed` has been accepted for its channel.
///
/// # Panics
///
/// Panics if no matching channel exists. This should be unreachable, as
/// `FundingSignedOracle` reports such messages as a [`Violation`].
fn record_recv_funding_signed(
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    funding_signed: &FundingSigned,
) {
    let state = channel_states
        .get_mut(&funding_signed.channel_id)
        .expect("FundingSignedOracle guaranteed this channel_id exists");
    state.funding_signed_received = true;
    // The `funding_signed` signature is the counterparty's signature on the
    // holder's initial commitment, retained so that commitment can be broadcast.
    state.set_holder_commitment_sig(HolderCommitmentSig {
        commitment_sig: funding_signed.signature,
        htlc_sigs: Vec::new(),
    });
}

/// Fails a sent-to channel while retaining any replies that may already be in flight.
fn record_send_error(
    negotiations: &mut HashMap<TemporaryChannelId, ChannelNegotiation>,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    closed_channels: &mut HashSet<ChannelId>,
    channel_id: ChannelId,
) {
    if channel_id == ChannelId::ALL {
        negotiations.values_mut().for_each(ChannelNegotiation::fail);
        channel_states.retain(|id, state| {
            let keep = !state.funding_signed_received;
            if !keep {
                closed_channels.insert(*id);
            }
            keep
        });
    } else {
        if let Some(negotiation) = negotiations.get_mut(&channel_id) {
            negotiation.fail();
        }
        if let Some(state) = channel_states.get(&channel_id)
            && state.funding_signed_received
        {
            channel_states.remove(&channel_id);
            closed_channels.insert(channel_id);
        }
    }
}

/// A planned commitment force close: the commitment to broadcast now and the
/// second-stage sweeps to release once it confirms.
struct CommitmentBroadcastPlan {
    /// The fully-witnessed holder commitment transaction, broadcast immediately.
    commitment_tx: bitcoin::Transaction,
    /// HTLC-success sweeps to queue until the commitment confirms.
    pending_sweeps: Vec<PendingHtlcSweep>,
    /// Counterparty HTLC-timeout claims on target-owed outputs, queued until
    /// their timelock matures.
    adversary_sweeps: Vec<AdversarySweep>,
}

/// Plans a holder-commitment force close on `channel_id`: selects the commitment
/// named by `source`, assembles it with any requested HTLC-success sweeps, and
/// computes the outputs the target is entitled to claim. Returns `None` when the
/// channel is unknown or the selected commitment is unavailable.
fn plan_commitment_broadcast(
    channel_states: &HashMap<ChannelId, ChannelState>,
    known_preimages: &HashMap<[u8; 32], [u8; 32]>,
    channel_id: ChannelId,
    source: CommitmentSource,
    sweep_htlcs: bool,
) -> Option<CommitmentBroadcastPlan> {
    let state = channel_states.get(&channel_id)?;
    let revoked = matches!(source, CommitmentSource::Revoked(_));
    let (commitment_state, sig) = match source {
        CommitmentSource::Current => state.current_holder_commitment()?,
        CommitmentSource::Revoked(index) => {
            let count = state.revoked_holder_commitment_count();
            if count == 0 {
                return None;
            }
            state.revoked_holder_commitment(index as usize % count)?
        }
    };

    let broadcast = state
        .config
        .build_broadcast_commitment(commitment_state, &state.holder, sig);
    let txid = broadcast.tx.compute_txid();
    log::debug!(
        "BroadcastCommitment {txid} outputs: to_local={:?}, to_remote={:?}, htlcs(vout, offered_by_holder)={:?}",
        broadcast.to_local_vout,
        broadcast.to_remote_vout,
        broadcast
            .htlcs
            .iter()
            .map(|htlc| (htlc.vout, htlc.offered_by_holder))
            .collect::<Vec<_>>(),
    );

    let mut pending_sweeps = Vec::new();
    let mut adversary_sweeps = Vec::new();

    // A revoked commitment is broadcast only to exercise the target's penalty
    // path; we queue and judge nothing on it. Whether the target sweeps a
    // revoked output in time is an economic choice it is entitled to make — a
    // small output can cost more in fees to claim than it is worth — so one left
    // unswept is not a loss we can conclude from chain state alone.
    if !revoked {
        // On a current commitment, sweep received HTLCs whose preimage we hold.
        // The sweep is queued, not broadcast now: a second-stage HTLC tx has a
        // relative timelock and only becomes valid once the commitment confirms,
        // so the next `MineBlocks` releases it. When it goes out it reveals the
        // preimage, which is what lets the target claim the paired forward HTLC.
        if sweep_htlcs {
            for htlc in &broadcast.htlcs {
                if htlc.offered_by_holder {
                    continue;
                }
                let Some(preimage) = known_preimages.get(&htlc.htlc.payment_hash) else {
                    continue;
                };
                if let Some(tx) = state.config.build_htlc_success_tx(
                    commitment_state,
                    &state.holder,
                    sig,
                    htlc.vout,
                    preimage,
                ) {
                    // The paired forward HTLC is one we offered: the target
                    // claims it with the revealed preimage, and we reclaim it on
                    // timeout. Rather than demand the target sweep it within an
                    // arbitrary window (it may economically defer), we queue our
                    // own HTLC-timeout claim on it; if that claim later confirms,
                    // the target lost the output to us. The claim's `cltv_expiry`
                    // nLocktime keeps it non-final until the timeout, so it only
                    // goes out once the program has mined that far.
                    let forward = broadcast.htlcs.iter().find(|forward| {
                        forward.offered_by_holder
                            && forward.htlc.payment_hash == htlc.htlc.payment_hash
                    });
                    if let Some(forward) = forward
                        && let Some(timeout_tx) = state.config.build_htlc_timeout_tx(
                            commitment_state,
                            &state.holder,
                            sig,
                            forward.vout,
                        )
                    {
                        adversary_sweeps.push(AdversarySweep {
                            tx: timeout_tx,
                            commitment_txid: txid,
                            target_vout: forward.vout,
                            cltv_expiry: forward.htlc.cltv_expiry,
                            broadcast: false,
                        });
                    }
                    pending_sweeps.push(PendingHtlcSweep {
                        tx,
                        commitment_txid: txid,
                        forward_vout: forward.map(|forward| forward.vout),
                    });
                }
            }
        }

        // Nothing on a current commitment is a must-sweep output for the
        // target: `to_local` is ours, `to_remote` is trivially the target's, a
        // received HTLC we do not sweep is the target's to reclaim at its own
        // timeout (we hold no preimage, so we can never take it), and the paired
        // forward HTLC is judged by the HTLC-timeout claim queued above (a loss
        // only if that claim confirms).
    }

    Some(CommitmentBroadcastPlan {
        commitment_tx: broadcast.tx,
        pending_sweeps,
        adversary_sweeps,
    })
}

/// Records a received `channel_ready`'s `second_per_commitment_point` as the
/// counterparty's next per-commitment point on the channel it identifies, and
/// its alias `short_channel_id` if it carries one.
///
/// Only the first `channel_ready` supplies the point; see the comment on the
/// guard below for why a retransmission after a reconnect must not.
///
/// The advertised alias and the channel's real `short_channel_id` are recorded
/// in `revealed_scids` as owned by this channel, so `ChannelReadyOracle` can
/// reject a later reuse by another channel.
///
/// # Panics
///
/// Panics if no matching channel state exists. This should be unreachable, as
/// `ChannelReadyOracle` reports such messages as a [`Violation`], and
/// [`recv_non_ping`] ignores those for a channel we have already closed.
fn record_recv_channel_ready(
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    revealed_scids: &mut HashMap<ShortChannelId, ChannelId>,
    funding_scid: Option<ShortChannelId>,
    channel_ready: &ChannelReady,
) {
    let state = channel_states
        .get_mut(&channel_ready.channel_id)
        .expect("ChannelReadyOracle guaranteed this channel_id exists");

    // Record the advertised alias and the channel's real `short_channel_id` as
    // owned by this channel, so `ChannelReadyOracle` can reject a later reuse
    // by another channel.
    if let Some(alias) = channel_ready.tlvs.short_channel_id {
        revealed_scids.insert(alias, channel_ready.channel_id);
    }
    if let Some(real_scid) = funding_scid {
        revealed_scids.insert(real_scid, channel_ready.channel_id);
    }

    // Only the first `channel_ready` sets this. `ChannelReadyOracle` checks
    // resends against its point.
    if state.received_channel_ready_point.is_none() {
        state.received_channel_ready_point = Some(channel_ready.second_per_commitment_point);
    }

    // Record the point only from the first `channel_ready`, which BOLT 2
    // requires the counterparty to retransmit after a reconnect. Past
    // commitment number 0 its `second_per_commitment_point` is stale and every
    // later point comes from a `revoke_and_ack`, so recording a retransmission
    // would overwrite a current point with an old one and make us sign the
    // counterparty's next commitment against a key it has moved on from.
    if state.counterparty_commitment_state().commitment_number == 0 {
        let next_point = state.next_counterparty_per_commitment_point_mut();
        if next_point.is_none() {
            *next_point = Some(channel_ready.second_per_commitment_point);
        }
    }

    assert!(
        !revealed_pubkeys.contains_key(&channel_ready.second_per_commitment_point)
            || revealed_pubkeys.get(&channel_ready.second_per_commitment_point)
                == Some(&KeyOrigin::TargetPcp {
                    channel: channel_ready.channel_id,
                    commitment_number: 1,
                })
    );
    // Record the `second_per_commitment_point` as a per-commitment point the
    // target revealed, for commitment number 1. It is unique, so record its
    // only origin.
    revealed_pubkeys.insert(
        channel_ready.second_per_commitment_point,
        KeyOrigin::TargetPcp {
            channel: channel_ready.channel_id,
            commitment_number: 1,
        },
    );

    // Record the alias only when one is offered, so a resend that omits the
    // TLV does not clear an alias an earlier `channel_ready` gave us.
    if let Some(alias) = channel_ready.tlvs.short_channel_id {
        state.counterparty_scid_alias = Some(alias);
    }
}

/// Records gossip the target sends into `gossip`, and answers the gossip
/// queries it makes of us, as BOLT 7 obliges.
///
/// Called by [`recv_non_ping`] for gossip messages only. Which of them are
/// then handed back to the caller is decided by [`is_implicitly_handled`].
///
/// # Errors
///
/// Returns any error from sending the answer to a query.
///
/// # Panics
///
/// Panics if `msg` is not a gossip message, which would be a bug in
/// [`recv_non_ping`]'s dispatch.
fn handle_recv_gossip(
    conn: &mut impl Connection,
    gossip: &mut GossipState,
    msg: &Message,
) -> Result<(), ExecuteError> {
    match msg {
        // Gossip the target relays, recorded as what it has told us.
        Message::ChannelAnnouncement(ca) => {
            log::debug!("received channel_announcement for {}", ca.short_channel_id);
            gossip.known_short_channel_ids.insert(ca.short_channel_id);
            gossip.known_node_ids.insert(ca.node_id_1);
            gossip.known_node_ids.insert(ca.node_id_2);
        }
        Message::NodeAnnouncement(na) => {
            log::debug!("received node_announcement for {}", na.node_id);
            gossip.known_node_ids.insert(na.node_id);
        }
        Message::ChannelUpdate(cu) => {
            log::debug!("received channel_update for {}", cu.short_channel_id);
            gossip.known_short_channel_ids.insert(cu.short_channel_id);
        }
        // Answers to our gossip queries.
        Message::ReplyChannelRange(r) => {
            log::debug!(
                "received reply_channel_range {}+{} with {} ids",
                r.first_blocknum,
                r.number_of_blocks,
                r.short_channel_ids.short_channel_ids.len(),
            );
            record_recv_reply_channel_range(gossip, r);
        }
        Message::ReplyShortChannelIdsEnd(r) => {
            log::debug!(
                "received reply_short_channel_ids_end, full_information={}",
                r.full_information
            );
            gossip.short_channel_ids_query_pending = false;
        }
        // BOLT 7 obliges us to answer the target's gossip queries, as for a
        // ping. Keeping no gossip store, we know of no channel to report.
        Message::QueryChannelRange(q) => {
            log::debug!(
                "answering query_channel_range {}+{}",
                q.first_blocknum,
                q.number_of_blocks
            );
            let reply = Message::ReplyChannelRange(ReplyChannelRange::respond_to(q));
            conn.send_message(&reply.encode())?;
        }
        Message::QueryShortChannelIds(q) => {
            log::debug!(
                "answering query_short_channel_ids for {} ids",
                q.short_channel_ids.short_channel_ids.len()
            );
            let reply = Message::ReplyShortChannelIdsEnd(ReplyShortChannelIdsEnd::respond_to(q));
            conn.send_message(&reply.encode())?;
        }
        // The target's filter shapes the gossip we relay to it, and we
        // relay none. `announcement_signatures` belongs to the announcement
        // of a channel, which no scenario completes.
        Message::AnnouncementSignatures(_) | Message::GossipTimestampFilter(_) => {
            log::debug!("skipping gossip message {msg}");
        }
        other => unreachable!("handle_recv_gossip called with {other}"),
    }

    Ok(())
}

/// Records a received `reply_channel_range`: the `short_channel_id`s it
/// carries, and whether it is the final reply to our outstanding
/// `query_channel_range`.
///
/// BOLT 7 has the querier tell replies are done by checking whether a reply
/// reaches the end of the queried range, rather than trusting
/// `sync_complete`. An unsolicited reply only adds what it carries. A
/// zlib-encoded id list is carried undecoded, so contributes no ids.
fn record_recv_reply_channel_range(gossip: &mut GossipState, reply: &ReplyChannelRange) {
    gossip
        .known_short_channel_ids
        .extend(reply.short_channel_ids.short_channel_ids.iter().copied());
    if gossip
        .channel_range_query_end
        .is_some_and(|end| reply.end_blocknum() >= end)
    {
        gossip.channel_range_query_end = None;
    }
}

/// Queues a received `update_add_htlc` as a pending HTLC offered by the
/// counterparty on the channel it identifies, so the holder's next commitment
/// carries its output and the HTLC can be resolved.
///
/// # Errors
///
/// Returns [`Violation::UnknownChannel`] if no channel state exists for the
/// message's `channel_id`.
fn record_recv_update_add_htlc(
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    update_add_htlc: &UpdateAddHtlc,
) -> Result<(), Violation> {
    let state = channel_states
        .get_mut(&update_add_htlc.channel_id)
        .ok_or(Violation::UnknownChannel(update_add_htlc.channel_id))?;

    // The counterparty sent it, so the HTLC is theirs to offer.
    let offerer = state.holder.side.other();
    state.queue_htlc_update(PendingHtlcUpdate::Add(Htlc {
        id: update_add_htlc.id,
        offerer,
        amount_msat: update_add_htlc.amount_msat,
        cltv_expiry: update_add_htlc.cltv_expiry,
        payment_hash: update_add_htlc.payment_hash,
    }));

    Ok(())
}

/// Queues a received `update_fulfill_htlc`, or an `update_fail_htlc` or
/// `update_fail_malformed_htlc`, as a pending update of HTLC `id` on `channel_id`.
///
/// # Errors
///
/// Returns [`Violation::UnknownChannel`] if no channel state exists for
/// `channel_id`.
fn record_recv_htlc_settlement(
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    channel_id: ChannelId,
    id: u64,
    fulfill: bool,
) -> Result<(), Violation> {
    let state = channel_states
        .get_mut(&channel_id)
        .ok_or(Violation::UnknownChannel(channel_id))?;

    // We are always the offerer: the counterparty can only fulfill or fail
    // HTLCs we added.
    let offerer = state.holder.side;
    let update = if fulfill {
        PendingHtlcUpdate::Fulfill { id, offerer }
    } else {
        PendingHtlcUpdate::Fail { id, offerer }
    };
    state.queue_htlc_update(update);

    Ok(())
}

/// Records a received `commitment_signed` by applying the HTLC updates queued
/// for the holder's commitment, advancing that commitment onto the holder's
/// next per-commitment point, and verifying the counterparty's signatures on
/// it.
///
/// Only the holder's side is advanced: the counterparty signed the holder's
/// commitment, and their own advances when we sign it.
///
/// # Errors
///
/// Returns [`Violation::UnknownChannel`] if no channel state exists for the
/// message's `channel_id`, [`ExecuteError::Commitment`] if a queued update
/// cannot be applied, or [`Violation::InvalidCommitmentSigned`] if the holder
/// has no next per-commitment point for the counterparty to have signed, or if
/// the signatures are invalid for the holder's next commitment transaction.
fn record_recv_commitment_signed(
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    commitment_signed: &CommitmentSigned,
) -> Result<(), ExecuteError> {
    let state = channel_states
        .get_mut(&commitment_signed.channel_id)
        .ok_or(Violation::UnknownChannel(commitment_signed.channel_id))?;

    let signs_commitment = |state: &ChannelState| {
        state.config.verify_counterparty_signature(
            &state.commitments,
            &state.holder,
            &commitment_signed.signature,
            &commitment_signed.htlc_signatures,
        )
    };

    // A `channel_reestablish` we sent may claim we never received the
    // counterparty's last `commitment_signed`, which BOLT 2 then has it
    // retransmit. The retransmission signs the holder's current commitment
    // rather than the next one, so it leaves the state unchanged.
    if signs_commitment(state) {
        return Ok(());
    }

    // BOLT 2 lets the counterparty retransmit only its *last* `commitment_signed`
    // on reconnect — the one for the holder's most recent commitment. If our own
    // state has since advanced past it (e.g. the program drove further updates
    // after sending `channel_reestablish`), that commitment is now the most
    // recently revoked holder commitment, not the current one, so the
    // retransmission verifies against it rather than `state.commitments`.
    // Recognise it and leave the state unchanged. A resend of any older
    // commitment, or an unsolicited new one, verifies against neither this nor
    // the current commitment and is judged below — including a retransmission
    // signed with the wrong per-commitment point, which verifies against no
    // holder commitment and so still surfaces as a violation.
    if let Some((last_state, _)) = state.last_revoked_holder_commitment()
        && state.config.verify_counterparty_signature_for_state(
            last_state,
            &state.holder,
            &commitment_signed.signature,
            &commitment_signed.htlc_signatures,
        )
    {
        return Ok(());
    }

    // The holder's next per-commitment point is revealed by our `channel_ready`
    // and then by each of our `revoke_and_ack`s, and consumed by the
    // `commitment_signed` that signs the commitment it belongs to. It is
    // therefore always known whenever the counterparty is entitled to send a
    // `commitment_signed`, and its absence means they sent one we cannot owe a
    // revocation for.
    let Some(next_per_commitment_point) = state.next_holder_per_commitment_point_mut().take()
    else {
        let reason = if state.holder_commitment_state().commitment_number == 0 {
            "commitment_signed before the holder revealed a per-commitment point to sign"
        } else {
            "commitment_signed before the holder's revoke_and_ack for the previous one"
        };
        return Err(Violation::InvalidCommitmentSigned(
            commitment_signed.channel_id,
            reason.to_string(),
        )
        .into());
    };

    let holder_side = state.holder.side;
    // The holder commitment the counterparty has signed so far is about to be
    // superseded; retain it with its signatures so it can be broadcast as a
    // revoked commitment.
    state.snapshot_revoked_holder_commitment();
    state.apply_pending_htlc_updates(holder_side)?;
    state
        .commitments
        .update_per_commitment_point(holder_side, next_per_commitment_point);
    state.commitments.advance_commitment_number(holder_side);

    // A `revoke_and_ack` the counterparty sent before a reconnect may have been
    // dropped with the old connection unread, while the `channel_reestablish`
    // we sent claimed it arrived. The counterparty then signs a commitment
    // carrying the updates that `revoke_and_ack` moved onto ours, so apply
    // them as it would have.
    let counterparty_side = holder_side.other();
    let signs_after_lost_revocation = |state: &mut ChannelState| -> Result<bool, ExecuteError> {
        if state.counterparty_htlc_updates().awaiting_revoke.is_empty() {
            return Ok(false);
        }
        state.revoke_htlc_updates(counterparty_side);
        state.apply_pending_htlc_updates(holder_side)?;
        Ok(signs_commitment(state))
    };

    // Commitment #1 may have been signed with any point a repeated
    // `channel_ready` advertised. The one it verifies against is the one the
    // counterparty kept, so it becomes the commitment's point from here on.
    let alternatives = std::mem::take(&mut state.alternative_holder_points);
    let mut verified = signs_commitment(state)
        || signs_after_lost_revocation(state)?
        || alternatives.into_iter().any(|point| {
            state
                .commitments
                .update_per_commitment_point(holder_side, point);
            signs_commitment(state)
        });

    // A `revoke_and_ack` we sent before owing one may have been taken as
    // revoking a `commitment_signed` that a reconnect then dropped unread. The
    // counterparty then signs the commitment after it, on that revocation's
    // point, and awaits our revocation of the one we never saw.
    if !verified
        && state.reconnected_after_unowed_revocation
        && let Some(point) = state.unowed_revocation_point
    {
        state
            .commitments
            .update_per_commitment_point(holder_side, point);
        state.commitments.advance_commitment_number(holder_side);
        verified = signs_commitment(state);
        if verified {
            state.unowed_revocation_point = None;
            state.reconnected_after_unowed_revocation = false;
        }
    }
    if !verified {
        return Err(Violation::InvalidCommitmentSigned(
            commitment_signed.channel_id,
            "signature is not valid for the holder's commitment transaction".to_string(),
        )
        .into());
    }

    // Retain the counterparty's signatures for the now-current holder
    // commitment so it can be broadcast on-chain.
    state.set_holder_commitment_sig(HolderCommitmentSig {
        commitment_sig: commitment_signed.signature,
        htlc_sigs: commitment_signed.htlc_signatures.clone(),
    });

    // A `revoke_and_ack` we sent before owing one reaches the counterparty
    // after this commitment, which it takes as revoking.
    if let Some(point) = state.unowed_revocation_point.take() {
        *state.next_holder_per_commitment_point_mut() = Some(point);
        state.revoke_htlc_updates(holder_side);
        state.reconnected_after_unowed_revocation = false;
    }

    Ok(())
}

/// Records a received `revoke_and_ack`'s `next_per_commitment_point` as the
/// counterparty's next per-commitment point on the channel it identifies, and
/// moves the HTLC updates it revokes onto the holder's commitment, where they
/// are applied by the `commitment_signed` that follows.
///
/// # Errors
///
/// Returns [`Violation::UnknownChannel`] if no channel state exists for the
/// message's `channel_id`.
fn record_recv_revoke_and_ack(
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    revoke_and_ack: &RevokeAndAck,
) -> Result<(), Violation> {
    let state = channel_states
        .get_mut(&revoke_and_ack.channel_id)
        .ok_or(Violation::UnknownChannel(revoke_and_ack.channel_id))?;

    // A `channel_reestablish` we sent may claim we never received the
    // counterparty's last `revoke_and_ack`, which BOLT 2 then has it
    // retransmit, repeating the secret it last revealed. Our state may have
    // advanced since (e.g. we already signed its next commitment), and the
    // retransmission revokes nothing new, so it leaves the state unchanged.
    if state.counterparty_last_revealed_secret == Some(revoke_and_ack.per_commitment_secret) {
        return Ok(());
    }

    *state.next_counterparty_per_commitment_point_mut() =
        Some(revoke_and_ack.next_per_commitment_point);
    // Remember the revealed secret so a later `channel_reestablish` can echo it
    // as `your_last_per_commitment_secret`; its correct value is only known now,
    // at runtime.
    state.counterparty_last_revealed_secret = Some(revoke_and_ack.per_commitment_secret);
    let counterparty_side = state.holder.side.other();
    state.revoke_htlc_updates(counterparty_side);

    assert!(
        !revealed_pubkeys.contains_key(&revoke_and_ack.next_per_commitment_point)
            || revealed_pubkeys.get(&revoke_and_ack.next_per_commitment_point)
                == Some(&KeyOrigin::TargetPcp {
                    channel: revoke_and_ack.channel_id,
                    commitment_number: state.counterparty_commitment_state().commitment_number,
                })
    );
    revealed_pubkeys.insert(
        revoke_and_ack.next_per_commitment_point,
        KeyOrigin::TargetPcp {
            channel: revoke_and_ack.channel_id,
            commitment_number: state.counterparty_commitment_state().commitment_number,
        },
    );

    Ok(())
}

/// Extracts a field from a parsed `accept_channel` message.
fn extract_field(ac: &AcceptChannel, field: AcceptChannelField) -> Variable {
    match field {
        AcceptChannelField::TemporaryChannelId => Variable::ChannelId(ac.temporary_channel_id),
        AcceptChannelField::DustLimitSatoshis => Variable::Amount(ac.dust_limit_satoshis),
        AcceptChannelField::MaxHtlcValueInFlightMsat => {
            Variable::Amount(ac.max_htlc_value_in_flight_msat)
        }
        AcceptChannelField::ChannelReserveSatoshis => Variable::Amount(ac.channel_reserve_satoshis),
        AcceptChannelField::HtlcMinimumMsat => Variable::Amount(ac.htlc_minimum_msat),
        AcceptChannelField::MinimumDepth => Variable::BlockHeight(ac.minimum_depth),
        AcceptChannelField::ToSelfDelay => Variable::U16(ac.to_self_delay),
        AcceptChannelField::MaxAcceptedHtlcs => Variable::U16(ac.max_accepted_htlcs),
        AcceptChannelField::FundingPubkey => Variable::Point(ac.funding_pubkey),
        AcceptChannelField::RevocationBasepoint => Variable::Point(ac.revocation_basepoint),
        AcceptChannelField::PaymentBasepoint => Variable::Point(ac.payment_basepoint),
        AcceptChannelField::DelayedPaymentBasepoint => {
            Variable::Point(ac.delayed_payment_basepoint)
        }
        AcceptChannelField::HtlcBasepoint => Variable::Point(ac.htlc_basepoint),
        AcceptChannelField::FirstPerCommitmentPoint => {
            Variable::Point(ac.first_per_commitment_point)
        }
        AcceptChannelField::UpfrontShutdownScript => {
            Variable::Bytes(ac.tlvs.upfront_shutdown_script.clone().unwrap_or_default())
        }
        AcceptChannelField::ChannelType => {
            Variable::Features(ac.tlvs.channel_type.clone().unwrap_or_default())
        }
    }
}

/// Returns `None` for empty slices, `Some(vec)` otherwise.
fn nonempty_or_none(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() {
        None
    } else {
        Some(bytes.to_vec())
    }
}

#[cfg(test)]
mod tests;

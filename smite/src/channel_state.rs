//! BOLT 2 state of a channel past negotiation.
//!
//! Tracks each channel once its funding is negotiated: its configuration,
//! commitments, and what each side has sent so far, against which the
//! target's later messages are checked.

use crate::bolt::ShortChannelId;
use crate::channel_tx::{
    ChannelCommitments, ChannelConfig, ChannelHtlcUpdates, CommitmentError, CommitmentState,
    HolderCommitmentSig, HolderIdentity, HtlcUpdateQueue, PendingHtlcUpdate, Side,
    SignedHolderCommitment,
};
use bitcoin::secp256k1::PublicKey;

/// State of a single channel, including its static configuration, holder
/// identity, and the state of each side's commitment.
#[allow(clippy::struct_excessive_bools)] // Independent flags, not a state machine
pub struct ChannelState {
    /// Channel configuration established at channel creation and unchanged
    /// for the lifetime of the channel.
    pub config: ChannelConfig,
    /// Holder-specific identity data (channel side and funding secret) used to
    /// sign commitment transactions and verify the counterparty's signatures.
    pub holder: HolderIdentity,
    /// State of each side's commitment, updated as commitments are exchanged and
    /// revoked.
    pub commitments: ChannelCommitments,
    /// HTLC updates not yet applied to both sides' commitments, moved along
    /// as commitments are signed and revoked.
    pub htlc_updates: ChannelHtlcUpdates,
    /// Opener's next per-commitment point used to build its next commitment,
    /// revealed by `channel_ready` and then each `revoke_and_ack`. `None` until
    /// known.
    pub opener_next_per_commitment_point: Option<PublicKey>,
    /// Acceptor's next per-commitment point used to build its next commitment,
    /// revealed by `channel_ready` and then each `revoke_and_ack`. `None` until
    /// known.
    pub acceptor_next_per_commitment_point: Option<PublicKey>,
    /// The `second_per_commitment_point` from the first received `channel_ready`,
    /// recorded so a resend can be checked to carry the same point. `None`
    /// until a `channel_ready` is received.
    pub received_channel_ready_point: Option<PublicKey>,
    /// Whether the on-chain output at the advertised funding outpoint matches
    /// the negotiated funding script and amount.
    pub is_funding_outpoint_valid: bool,
    /// Whether the funding transaction was already mined when we sent
    /// `funding_created`. Some targets only watch for the funding confirmation
    /// after the block height at which they receive `funding_created`, so they
    /// may never observe it and never send `channel_ready`.
    pub was_funding_mined_prematurely: bool,
    /// Whether we have ever sent a signature the peer was required to reject,
    /// such as a `funding_created`, `commitment_signed`, or HTLC signature etc.
    /// it cannot verify. Set on the first occurrence and never cleared, since
    /// BOLT 2 requires the peer to fail the channel or disconnect in response,
    /// any subsequent positive response is therefore a violation.
    pub sent_invalid_signature: bool,
    /// Whether a `funding_signed` has already been accepted for this channel.
    /// Any later one means the target re-signed a channel it already funded.
    pub funding_signed_received: bool,
    /// The channel a later `funding_created` for the same funding outpoint, and
    /// so the same `channel_id`, opened on another negotiation before any
    /// `funding_signed` arrived. The target may answer either one, so which of
    /// the two this `channel_id` refers to is only settled by the
    /// `funding_signed` signature.
    pub colliding_channel: Option<Box<ChannelState>>,
    /// Whether we reconnected after sending `funding_created` and before any
    /// `funding_signed` arrived. BOLT 2 lets the acceptor forget a channel it
    /// has not sent `funding_signed` for, so a later `funding_created` for the
    /// same funding outpoint may open a new channel under this `channel_id`.
    pub reconnected_before_funding_signed: bool,
    /// Alias `short_channel_id` the counterparty's `channel_ready` asked us to
    /// use for this channel, if it sent one. Channel types negotiating
    /// `option_scid_alias` refuse to route over anything else.
    pub counterparty_scid_alias: Option<ShortChannelId>,
    /// Points for the holder's commitment #1 that a repeated `channel_ready`
    /// advertised after the one recorded as the holder's next point.
    ///
    /// BOLT 2 lets only the alias differ between `channel_ready`s, and says
    /// nothing of which point a receiver keeps when they conflict: eclair keeps
    /// the last it receives before the funding confirms, LDK rejects the
    /// conflict. The counterparty may therefore sign commitment #1 with any of
    /// them.
    pub alternative_holder_points: Vec<PublicKey>,
    /// `next_per_commitment_point` of a `revoke_and_ack` we sent while owing
    /// none, awaiting the counterparty's next `commitment_signed`.
    ///
    /// A counterparty processes our messages in order, but may send its own
    /// `commitment_signed` before it reaches that `revoke_and_ack`, e.g. when
    /// it buffered our messages until its channel became active. It then
    /// takes the `revoke_and_ack` as revoking the commitment it just signed.
    pub unowed_revocation_point: Option<PublicKey>,
    /// Whether we reconnected while `unowed_revocation_point` was set. The
    /// `commitment_signed` the counterparty took it as revoking may then have
    /// been dropped with the old connection unread, so its next one signs the
    /// commitment after that.
    pub reconnected_after_unowed_revocation: bool,
    /// The last `per_commitment_secret` the counterparty revealed to us in a
    /// `revoke_and_ack`, or `None` if it has revealed none. A
    /// `channel_reestablish` we send echoes it as `your_last_per_commitment_secret`
    /// (all zeroes when `None`), which BOLT 2 data-loss protection requires:
    /// the correct value is only known at runtime, so no IR parameter can
    /// supply it.
    pub counterparty_last_revealed_secret: Option<[u8; 32]>,
    /// Counterparty signatures for the current holder commitment, retained so
    /// it can be broadcast on-chain. `None` until the first `commitment_signed`.
    pub holder_commitment_sig: Option<HolderCommitmentSig>,
    /// Holder commitments superseded by later ones, retained with the
    /// counterparty's signatures so a revoked commitment can be broadcast,
    /// oldest first.
    pub revoked_holder_commitments: Vec<SignedHolderCommitment>,
}

impl ChannelState {
    /// Constructs a channel state with both next per-commitment points unknown.
    #[must_use]
    pub fn new(
        config: ChannelConfig,
        holder: HolderIdentity,
        commitments: ChannelCommitments,
        is_funding_outpoint_valid: bool,
        was_funding_mined_prematurely: bool,
        sent_invalid_signature: bool,
    ) -> Self {
        Self {
            config,
            holder,
            commitments,
            htlc_updates: ChannelHtlcUpdates::default(),
            opener_next_per_commitment_point: None,
            acceptor_next_per_commitment_point: None,
            received_channel_ready_point: None,
            is_funding_outpoint_valid,
            was_funding_mined_prematurely,
            sent_invalid_signature,
            funding_signed_received: false,
            colliding_channel: None,
            reconnected_before_funding_signed: false,
            counterparty_scid_alias: None,
            alternative_holder_points: Vec::new(),
            unowed_revocation_point: None,
            reconnected_after_unowed_revocation: false,
            counterparty_last_revealed_secret: None,
            holder_commitment_sig: None,
            revoked_holder_commitments: Vec::new(),
        }
    }

    /// Records the counterparty's signatures for the current holder commitment,
    /// overwriting any previously stored for it.
    pub fn set_holder_commitment_sig(&mut self, sig: HolderCommitmentSig) {
        self.holder_commitment_sig = Some(sig);
    }

    /// Snapshots the current holder commitment and its signatures as revoked
    /// before the holder advances to the next one. Does nothing if the current
    /// commitment was never signed by the counterparty.
    pub fn snapshot_revoked_holder_commitment(&mut self) {
        if let Some(sig) = self.holder_commitment_sig.clone() {
            let state = self.holder_commitment_state().clone();
            self.revoked_holder_commitments
                .push(SignedHolderCommitment { state, sig });
        }
    }

    /// Returns the current holder commitment and its counterparty signatures,
    /// or `None` if the counterparty has not signed it yet.
    #[must_use]
    pub fn current_holder_commitment(&self) -> Option<(&CommitmentState, &HolderCommitmentSig)> {
        Some((
            self.holder_commitment_state(),
            self.holder_commitment_sig.as_ref()?,
        ))
    }

    /// Returns the revoked holder commitment at `index` (oldest first) and its
    /// counterparty signatures, or `None` if fewer are retained.
    #[must_use]
    pub fn revoked_holder_commitment(
        &self,
        index: usize,
    ) -> Option<(&CommitmentState, &HolderCommitmentSig)> {
        let snapshot = self.revoked_holder_commitments.get(index)?;
        Some((&snapshot.state, &snapshot.sig))
    }

    /// Returns the number of retained revoked holder commitments.
    #[must_use]
    pub fn revoked_holder_commitment_count(&self) -> usize {
        self.revoked_holder_commitments.len()
    }

    /// Returns the most recently revoked holder commitment and its counterparty
    /// signatures — the last completed commitment dance — or `None` if none are
    /// retained.
    #[must_use]
    pub fn last_revoked_holder_commitment(
        &self,
    ) -> Option<(&CommitmentState, &HolderCommitmentSig)> {
        self.revoked_holder_commitments
            .last()
            .map(|snapshot| (&snapshot.state, &snapshot.sig))
    }

    /// Returns the state of the holder's commitment.
    #[must_use]
    pub fn holder_commitment_state(&self) -> &CommitmentState {
        self.commitments.state(self.holder.side)
    }

    /// Returns the state of the counterparty's commitment.
    #[must_use]
    pub fn counterparty_commitment_state(&self) -> &CommitmentState {
        self.commitments.state(self.holder.counterparty_side())
    }

    /// Returns the holder's next per-commitment point.
    #[must_use]
    pub fn next_holder_per_commitment_point(&self) -> &Option<PublicKey> {
        match self.holder.side {
            Side::Opener => &self.opener_next_per_commitment_point,
            Side::Acceptor => &self.acceptor_next_per_commitment_point,
        }
    }

    /// Returns a mutable reference to the holder's next per-commitment point.
    pub fn next_holder_per_commitment_point_mut(&mut self) -> &mut Option<PublicKey> {
        match self.holder.side {
            Side::Opener => &mut self.opener_next_per_commitment_point,
            Side::Acceptor => &mut self.acceptor_next_per_commitment_point,
        }
    }

    /// Returns the counterparty's next per-commitment point.
    #[must_use]
    pub fn next_counterparty_per_commitment_point(&self) -> &Option<PublicKey> {
        match self.holder.counterparty_side() {
            Side::Opener => &self.opener_next_per_commitment_point,
            Side::Acceptor => &self.acceptor_next_per_commitment_point,
        }
    }

    /// Returns a mutable reference to the counterparty's next per-commitment
    /// point.
    pub fn next_counterparty_per_commitment_point_mut(&mut self) -> &mut Option<PublicKey> {
        match self.holder.counterparty_side() {
            Side::Opener => &mut self.opener_next_per_commitment_point,
            Side::Acceptor => &mut self.acceptor_next_per_commitment_point,
        }
    }

    /// Returns the HTLC update queue of the holder's commitment.
    #[must_use]
    pub fn holder_htlc_updates(&self) -> &HtlcUpdateQueue {
        self.htlc_updates.queue(self.holder.side)
    }

    /// Returns the HTLC update queue of the counterparty's commitment.
    #[must_use]
    pub fn counterparty_htlc_updates(&self) -> &HtlcUpdateQueue {
        self.htlc_updates.queue(self.holder.counterparty_side())
    }

    /// Queues `update` on the commitment of the side receiving it, to be
    /// applied when that commitment is next signed.
    pub fn queue_htlc_update(&mut self, update: PendingHtlcUpdate) {
        self.htlc_updates
            .queue_mut(update.sender().other())
            .pending
            .push(update);
    }

    /// Applies the pending HTLC updates to `side`'s commitment, on
    /// `commitment_signed` for it. Updates proposed by the other side then
    /// wait for `side`'s `revoke_and_ack`, while `side`'s own updates are now
    /// on both commitments.
    ///
    /// # Errors
    ///
    /// Returns a [`CommitmentError`] if an update cannot be applied to the
    /// commitment.
    pub fn apply_pending_htlc_updates(&mut self, side: Side) -> Result<(), CommitmentError> {
        for update in std::mem::take(&mut self.htlc_updates.queue_mut(side).pending) {
            match update {
                PendingHtlcUpdate::Add(htlc) => self.commitments.add_htlc(side, htlc)?,
                PendingHtlcUpdate::Fulfill { id, offerer } => {
                    self.commitments.fulfill_htlc(side, id, offerer)?;
                }
                PendingHtlcUpdate::Fail { id, offerer } => {
                    self.commitments.fail_htlc(side, id, offerer)?;
                }
                PendingHtlcUpdate::Fee { feerate_per_kw } => {
                    self.commitments.update_fee(side, feerate_per_kw);
                }
            }
            if update.sender() != side {
                self.htlc_updates
                    .queue_mut(side)
                    .awaiting_revoke
                    .push(update);
            }
        }
        Ok(())
    }

    /// Moves the HTLC updates awaiting `side`'s `revoke_and_ack` to the
    /// pending queue of the other side's commitment.
    pub fn revoke_htlc_updates(&mut self, side: Side) {
        let updates = std::mem::take(&mut self.htlc_updates.queue_mut(side).awaiting_revoke);
        self.htlc_updates
            .queue_mut(side.other())
            .pending
            .extend(updates);
    }
}

//! BOLT 3 channel transaction construction.
//!
//! This module builds Lightning channel on-chain transactions: the funding
//! transaction and the commitment transaction.

mod commitment;
mod funding;

pub use commitment::{
    BroadcastCommitment, ChannelCommitments, ChannelConfig, ChannelHtlcUpdates, ChannelPartyConfig,
    ChannelState, ClosingSignatures, CommitmentCost, CommitmentError, CommitmentHtlcOutput,
    CommitmentState, HolderCommitmentSig, HolderIdentity, Htlc, HtlcUpdateQueue, PendingHtlcUpdate,
    Side, SignedHolderCommitment, per_commitment_secret,
};
pub use funding::{FundingTransaction, InsufficientFunds, build_funding_transaction};

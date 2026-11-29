//! Types for the signer pipeline.
//!
//! Defines validated argument types, pending sign action state, and result types
//! used by the WalletSigner trait. These types bridge the bsv-sdk wallet interface
//! types and the storage action types.

use serde::{Deserialize, Serialize};

use bsv::wallet::interfaces::{
    CreateActionInput, CreateActionOptions, CreateActionOutput, InternalizeOutput,
    ReviewActionResult, SendWithResult, SignActionOptions, SignActionSpend,
};
use bsv::wallet::types::{
    BooleanDefaultFalse, BooleanDefaultTrue, DescriptionString5to50Bytes, LabelStringUnder300Bytes,
    OutpointString, TXIDHexString,
};

use crate::storage::action_types::StorageCreateActionResult;

/// Default fee rate in satoshis per kilobyte.
pub const DEFAULT_FEE_RATE_SAT_PER_KB: u64 = 100;

/// Maximum total transactions in a broadcast batch (TS `MAXIMUM_SEND_WITH_TRANSACTIONS = 1000`,
/// `@bsv/sdk` `validationHelpers.js:12`). When a new transaction joins the batch, `sendWith`
/// may hold at most `MAXIMUM_SEND_WITH_TRANSACTIONS - 1` entries (`validationHelpers.js:574-576`).
pub(crate) const MAXIMUM_SEND_WITH_TRANSACTIONS: usize = 1000;

/// Derived `createAction` control flags matching TypeScript `validateCreateActionArgs`
/// (`@bsv/sdk` `validationHelpers.js:571-580`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CreateActionFlags {
    /// True if `options.sendWith` is non-empty.
    pub is_send_with: bool,
    /// True if a new transaction must be created (inputs, outputs, or remix-change).
    pub is_new_tx: bool,
    /// True if `createAction` should stop at a `SignableTransaction`.
    pub is_sign_action: bool,
}

/// Compute `is_send_with`, `is_new_tx`, and `is_sign_action` from `createAction`
/// inputs, outputs, and options.
///
/// Mirrors TypeScript `validateCreateActionArgs` (`validationHelpers.js:571-580`):
/// - `isSendWith = options.sendWith.length > 0`
/// - `isRemixChange = !isSendWith && inputs.length === 0 && outputs.length === 0`
/// - `isNewTx = isRemixChange || inputs.length > 0 || outputs.length > 0`
/// - `isSignAction = isNewTx && (!options.signAndProcess || inputs.some(i => i.unlockingScript === undefined))`
pub(crate) fn compute_create_action_flags(
    inputs: &[CreateActionInput],
    outputs: &[CreateActionOutput],
    options: Option<&CreateActionOptions>,
) -> CreateActionFlags {
    let is_send_with = options
        .and_then(|opts| opts.send_with.as_deref())
        .is_some_and(|v| !v.is_empty());
    let is_remix_change = !is_send_with && inputs.is_empty() && outputs.is_empty();
    let is_new_tx = is_remix_change || !inputs.is_empty() || !outputs.is_empty();
    let sign_and_process = options.map(|opts| *opts.sign_and_process).unwrap_or(true);
    let has_unsigned_input = inputs.iter().any(|i| i.unlocking_script.is_none());
    let is_sign_action = is_new_tx && (!sign_and_process || has_unsigned_input);
    CreateActionFlags {
        is_send_with,
        is_new_tx,
        is_sign_action,
    }
}

/// Return `SignActionOptions` with every field unset (`None`); `Default::default()` fills explicit `Some(true)`/`Some(false)` values that override inherited `createAction` options.
pub(crate) fn unset_sign_action_options() -> SignActionOptions {
    SignActionOptions {
        accept_delayed_broadcast: BooleanDefaultTrue::none(),
        return_txid_only: BooleanDefaultFalse::none(),
        no_send: BooleanDefaultFalse::none(),
        send_with: None,
    }
}

// ---------------------------------------------------------------------------
// Validated argument types (received from Wallet layer after validation)
// ---------------------------------------------------------------------------

/// Validated create action arguments.
///
/// The Wallet layer validates and normalizes CreateActionArgs before passing
/// to the signer. This struct carries the validated data.
#[derive(Debug, Clone)]
pub struct ValidCreateActionArgs {
    /// Validated action description (5-50 bytes).
    pub description: DescriptionString5to50Bytes,
    /// Validated input specifications.
    pub inputs: Vec<ValidCreateActionInput>,
    /// Output specifications from the SDK.
    pub outputs: Vec<CreateActionOutput>,
    /// Transaction lock time.
    pub lock_time: u32,
    /// Transaction version.
    pub version: u32,
    /// Validated labels for this action.
    pub labels: Vec<LabelStringUnder300Bytes>,
    /// Create action options (noSend, signAndProcess, etc.).
    pub options: CreateActionOptions,
    /// BEEF data for input validity proofs.
    pub input_beef: Option<Vec<u8>>,
    /// True if this is a new transaction (not a sign-only operation).
    pub is_new_tx: bool,
    /// True if this should produce a SignableTransaction instead of signing immediately.
    pub is_sign_action: bool,
    /// True if the transaction should not be broadcast.
    pub is_no_send: bool,
    /// True if broadcasting should be deferred.
    pub is_delayed: bool,
    /// True if this is a send-with batch operation.
    pub is_send_with: bool,
}

/// A validated create action input with resolved outpoint and script info.
#[derive(Debug, Clone)]
pub struct ValidCreateActionInput {
    /// Parsed outpoint (txid + vout).
    pub outpoint: OutpointInfo,
    /// Human-readable description of this input.
    pub input_description: String,
    /// Pre-provided unlocking script bytes, if any.
    pub unlocking_script: Option<Vec<u8>>,
    /// Expected unlocking script length for size estimation.
    pub unlocking_script_length: usize,
    /// nSequence value for this input.
    pub sequence_number: u32,
}

/// Parsed outpoint reference.
#[derive(Debug, Clone)]
pub struct OutpointInfo {
    /// Transaction ID hex string.
    pub txid: TXIDHexString,
    /// Output index.
    pub vout: u32,
}

/// Validated sign action arguments.
#[derive(Debug, Clone)]
pub struct ValidSignActionArgs {
    /// Transaction reference string from createAction.
    pub reference: String,
    /// Per-input spend data (vin -> unlocking script info).
    pub spends: std::collections::HashMap<u32, SignActionSpend>,
    /// Sign action options.
    pub options: SignActionOptions,
    /// Whether this is a new transaction.
    pub is_new_tx: bool,
    /// Whether the transaction should not be broadcast. None = not specified by caller.
    pub is_no_send: Option<bool>,
    /// Whether broadcasting should be deferred. None = not specified by caller.
    pub is_delayed: Option<bool>,
    /// Whether this is a send-with batch operation. None = not specified by caller.
    pub is_send_with: Option<bool>,
}

/// Validated internalize action arguments.
#[derive(Debug, Clone)]
pub struct ValidInternalizeActionArgs {
    /// The AtomicBEEF transaction bytes.
    pub tx: Vec<u8>,
    /// Human-readable description of the internalization.
    pub description: String,
    /// Labels to apply to the internalized action.
    pub labels: Vec<LabelStringUnder300Bytes>,
    /// Which outputs to internalize and how.
    pub outputs: Vec<InternalizeOutput>,
}

/// Validated abort action arguments.
#[derive(Debug, Clone)]
pub struct ValidAbortActionArgs {
    /// The reference string identifying the transaction to abort.
    pub reference: String,
}

// ---------------------------------------------------------------------------
// Pending sign action state (in-memory during delayed signing)
// ---------------------------------------------------------------------------

/// In-memory state for a transaction awaiting delayed signing.
///
/// Created during createAction with isSignAction=true, consumed during signAction.
#[derive(Debug, Clone)]
pub struct PendingSignAction {
    /// The transaction reference string from storage.
    pub reference: String,
    /// The storage create action result containing inputs, outputs, and BEEF data.
    pub dcr: StorageCreateActionResult,
    /// The original validated create action args.
    pub args: ValidCreateActionArgs,
    /// The serialized transaction bytes (unsigned).
    pub tx: Vec<u8>,
    /// The total input amount in satoshis.
    pub amount: u64,
    /// Per-input derivation info for signing.
    pub pdi: Vec<PendingStorageInput>,
}

/// Per-input derivation info for delayed signing.
///
/// Contains the information needed to derive the signing key for each input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingStorageInput {
    /// The input index (vin) in the transaction.
    pub vin: u32,
    /// The derivation prefix for key derivation.
    pub derivation_prefix: String,
    /// The derivation suffix for key derivation.
    pub derivation_suffix: String,
    /// The counterparty public key (hex) for key derivation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unlocker_pub_key: Option<String>,
    /// The source output value in satoshis.
    pub source_satoshis: u64,
    /// The source output locking script (hex).
    pub locking_script: String,
}

// ---------------------------------------------------------------------------
// Signer result types
// ---------------------------------------------------------------------------

/// Result from signer createAction.
#[derive(Debug, Clone)]
pub struct SignerCreateActionResult {
    /// The transaction ID (if signed immediately).
    pub txid: Option<TXIDHexString>,
    /// The AtomicBEEF transaction bytes (if signed immediately).
    pub tx: Option<Vec<u8>>,
    /// Outpoints of change outputs for noSend transactions.
    pub no_send_change: Vec<OutpointString>,
    /// Results of sending batched transactions.
    pub send_with_results: Vec<SendWithResult>,
    /// If isSignAction, the signable transaction for deferred signing.
    pub signable_transaction: Option<SignableTransactionRef>,
    /// Results from non-delayed broadcast review.
    pub not_delayed_results: Option<Vec<ReviewActionResult>>,
}

/// Reference to a signable transaction for delayed signing.
#[derive(Debug, Clone)]
pub struct SignableTransactionRef {
    /// The reference string for later signAction calls.
    pub reference: String,
    /// The AtomicBEEF containing the unsigned transaction and source txs.
    pub tx: Vec<u8>,
}

/// Result from signer signAction.
#[derive(Debug, Clone)]
pub struct SignerSignActionResult {
    /// The transaction ID.
    pub txid: Option<TXIDHexString>,
    /// The AtomicBEEF transaction bytes.
    pub tx: Option<Vec<u8>>,
    /// Results of sending batched transactions.
    pub send_with_results: Vec<SendWithResult>,
    /// Results from non-delayed broadcast review.
    pub not_delayed_results: Option<Vec<ReviewActionResult>>,
}

/// Result from signer internalizeAction.
#[derive(Debug, Clone)]
pub struct SignerInternalizeActionResult {
    /// Whether the internalization was accepted.
    pub accepted: bool,
    /// Whether this was a merge with an existing transaction.
    pub is_merge: bool,
    /// The transaction ID.
    pub txid: String,
    /// Net change in satoshis (positive = received, negative = spent).
    pub satoshis: i64,
    /// Send-with results if broadcast was attempted.
    pub send_with_results: Option<Vec<SendWithResult>>,
    /// Results from non-delayed broadcast review.
    pub not_delayed_results: Option<Vec<ReviewActionResult>>,
}

//! Signer-level abortAction.
//!
//! Cancels an in-progress transaction by delegating to `storage.abort_action`,
//! which validates abortability (including nosend transactions), releases
//! locked inputs, retires outputs, and invalidates associated `ProvenTxReq` rows.

use base64::Engine as _;
use bsv::wallet::interfaces::{AbortActionArgs, AbortActionResult};

use crate::error::WalletResult;
use crate::signer::types::ValidAbortActionArgs;
use crate::storage::manager::WalletStorageManager;
use crate::wallet::types::AuthId;

/// Execute the signer-level abortAction flow by delegating to storage.
///
/// `args.reference` is the canonical base64 reference string (as returned by
/// `createAction` and stored in `pending_sign_actions`). `storage.abort_action`
/// expects `AbortActionArgs.reference: Vec<u8>` (the decoded bytes, which
/// storage base64-encodes to look up the transaction, or raw 64-byte ASCII txid
/// bytes). Decoding here avoids double base64 encoding.
pub async fn signer_abort_action(
    storage: &WalletStorageManager,
    auth: &str,
    args: &ValidAbortActionArgs,
) -> WalletResult<AbortActionResult> {
    let auth_id = AuthId {
        identity_key: auth.to_string(),
        user_id: None,
        is_active: None,
    };

    let reference_bytes = base64::engine::general_purpose::STANDARD
        .decode(&args.reference)
        .unwrap_or_else(|_| args.reference.as_bytes().to_vec());

    let sdk_args = AbortActionArgs {
        reference: reference_bytes,
    };

    storage.abort_action(&auth_id, &sdk_args).await
}

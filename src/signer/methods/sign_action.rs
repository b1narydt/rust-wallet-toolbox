//! Signer-level signAction for completing delayed signing.
//!
//! Ported from wallet-toolbox/src/signer/methods/signAction.ts.
//! Recovers a PendingSignAction, applies user-provided spends,
//! signs BRC-29 inputs, and processes the transaction.

use std::io::Cursor;

use bsv::transaction::transaction::Transaction;

use crate::error::{WalletError, WalletResult};
use crate::services::traits::WalletServices;
use crate::signer::backend::SigningBackend;
use crate::signer::complete_signed::complete_signed_transaction;
use crate::signer::provider_signing::complete_signed_transaction_with_provider;
use crate::signer::types::{PendingSignAction, SignerSignActionResult, ValidSignActionArgs};
use crate::storage::action_types::StorageProcessActionArgs;
use crate::storage::manager::WalletStorageManager;
use crate::wallet::types::AuthId;

/// Execute the signer-level signAction flow.
///
/// 1. Recover the PendingSignAction from in-memory state
/// 2. Reconstruct the unsigned Transaction from stored bytes
/// 3. Apply user-provided spends and sign BRC-29 inputs via `backend`
/// 4. Process the signed transaction in storage
/// 5. Optionally broadcast
///
/// `backend` must match the one that created the pending action: the change
/// outputs it locked are only spendable by the same custody backend.
///
/// `ctx` is who THIS signAction call acts on behalf of — deliberately not
/// stored with the pending action, because the signing ceremony belongs to
/// the caller completing it, not the one that deferred it.
pub async fn signer_sign_action(
    storage: &WalletStorageManager,
    services: &(dyn WalletServices + Send + Sync),
    backend: &SigningBackend<'_>,
    auth: &str,
    args: &ValidSignActionArgs,
    pending: &PendingSignAction,
    ctx: &crate::signer::signing_context::SigningContext,
) -> WalletResult<SignerSignActionResult> {
    // --- Step 1: Reconstruct the unsigned transaction ---
    let mut cursor = Cursor::new(&pending.tx);
    let mut tx = Transaction::from_binary(&mut cursor)
        .map_err(|e| WalletError::Internal(format!("Failed to reconstruct unsigned tx: {e}")))?;

    // Merge prior createAction options: use signAction's value if explicitly set,
    // otherwise inherit from createAction.  This matches TS mergePriorOptions
    // semantics where `undefined` means "inherit" and explicit `false` wins.
    let is_no_send = args.is_no_send.unwrap_or(pending.args.is_no_send);
    let is_delayed = args.is_delayed.unwrap_or(pending.args.is_delayed);
    let is_send_with = args.is_send_with.unwrap_or(pending.args.is_send_with);

    // F-07: Mutual exclusion of noSend and sendWith.
    if is_no_send && is_send_with {
        return Err(WalletError::InvalidParameter {
            parameter: "options".to_string(),
            must_be: "cannot specify both noSend=true and sendWith".to_string(),
        });
    }

    // F-12: Validate caller spends before signing (vin bounds + cannot overwrite
    // storage-managed BRC-29 pending inputs).
    crate::signer::complete_signed::validate_sign_action_spends(
        &pending.args.inputs,
        &args.spends,
        tx.inputs.len(),
    )?;

    // --- Step 2: Sign the transaction ---
    let signed_tx_bytes = match backend {
        SigningBackend::Local {
            key_deriver,
            identity_pub_key,
        } => {
            complete_signed_transaction(
                &mut tx,
                &pending.pdi,
                &args.spends,
                *key_deriver,
                identity_pub_key,
            )
            .await?
        }
        SigningBackend::Delegated(provider) => {
            provider
                .prepare_spend_contexts(&tx, &pending.pdi, ctx)
                .await?;
            complete_signed_transaction_with_provider(
                &mut tx,
                &pending.pdi,
                &args.spends,
                *provider,
                ctx,
            )
            .await?
        }
    };

    let txid = tx
        .id()
        .map_err(|e| WalletError::Internal(format!("Failed to compute txid: {e}")))?;

    // --- Step 3: Build BEEF, verify unlock scripts, then serialize ---
    let beef = super::create_action::build_beef(&tx, &pending.dcr.input_beef)?;
    crate::signer::verify_unlock_scripts::verify_unlock_scripts(&txid, &beef)?;
    let effective_known_txids = pending.args.options.known_txids.clone().unwrap_or_default();
    let beef_bytes =
        crate::wallet::beef_helpers::serialize_result_beef(&beef, &txid, &effective_known_txids)
            .map_err(|e| WalletError::Internal(e.to_string()))?;

    // --- Step 4: Process action in storage ---
    let process_args = StorageProcessActionArgs {
        is_new_tx: args.is_new_tx,
        is_send_with,
        is_no_send,
        is_delayed,
        reference: Some(pending.reference.clone()),
        txid: Some(txid.clone()),
        raw_tx: Some(signed_tx_bytes),
        // TS mergePriorOptions: signAction's own sendWith list wins; the
        // createAction list is only the fallback when the caller supplied
        // none. Previously the caller's list was discarded outright.
        send_with: if is_send_with {
            if args.options.send_with.as_deref().unwrap_or(&[]).is_empty() {
                pending.args.options.send_with.clone().unwrap_or_default()
            } else {
                args.options.send_with.clone().unwrap_or_default()
            }
        } else {
            vec![]
        },
    };
    let auth_id = AuthId {
        identity_key: auth.to_string(),
        user_id: None,
        is_active: None,
    };
    // The spend lock serializes process_action's status check-then-act
    // against a concurrent duplicate submission of the same reference.
    // Signing above and broadcast below run outside it — both can take
    // seconds and would stall every other spend-path caller.
    let process_result = {
        let _spend_guard = storage.acquire_spend_lock().await?;
        storage.process_action(&auth_id, &process_args).await?
    };

    // --- Step 5: Broadcast and update status ---
    // Shares create_action's broadcast_and_review_action path (F-02, F-07) so
    // recovered permanent failures apply Success, sendWith batches broadcast
    // together, and undelayed failures populate ReviewActions.
    let (send_with_results, not_delayed_results) = if !is_no_send && !is_delayed {
        let (swr, ndr) = super::create_action::broadcast_and_review_action(
            storage,
            services,
            Some(&txid),
            Some(&beef),
            is_send_with,
            process_result.send_with_results,
        )
        .await?;
        (swr, Some(ndr))
    } else {
        let swr = super::create_action::reconcile_proven_send_with_results(
            storage,
            process_result.send_with_results.unwrap_or_default(),
        )
        .await?;
        (swr, process_result.not_delayed_results)
    };

    // F-02: Propagate WERR_REVIEW_ACTIONS on any undelayed failure.
    if let Some(ref ndr) = not_delayed_results {
        crate::wallet::error_helpers::check_undelayed_review_results(
            Some(ndr.as_slice()),
            Some(send_with_results.as_slice()),
            Some(txid.clone()),
            Some(beef_bytes.clone()),
            None,
        )?;
    }

    // returnTXIDOnly: explicit signAction value wins over prior createAction's
    // (TS mergePriorOptions: `args.options.returnTXIDOnly ?? prior.options.returnTXIDOnly`).
    let return_txid_only = args
        .options
        .return_txid_only
        .0
        .or(pending.args.options.return_txid_only.0)
        .unwrap_or(false);

    let result = SignerSignActionResult {
        txid: Some(txid),
        tx: if return_txid_only {
            None
        } else {
            Some(beef_bytes)
        },
        send_with_results,
        not_delayed_results,
        effective_known_txids,
    };

    Ok(result)
}

#[cfg(test)]
// These tests document `Option::unwrap_or` semantics with const values on
// both sides (to mirror the `mergePriorOptions` TS semantics). Clippy's
// `unnecessary_unwrap` lint fires because the inputs are literal `Some`/`None`,
// but the readability of the test is the point.
#[allow(clippy::unnecessary_unwrap, clippy::unnecessary_literal_unwrap)]
mod tests {
    #[test]
    fn test_merge_prior_options_explicit_false_overrides_prior_true() {
        // signAction explicitly sets noSend=false, prior was true.
        // Explicit false must win over prior true (TS mergePriorOptions semantics).
        let sign_no_send: Option<bool> = Some(false);
        let prior_no_send: bool = true;
        let merged = sign_no_send.unwrap_or(prior_no_send);
        assert!(!merged);
    }

    #[test]
    fn test_merge_prior_options_none_inherits_prior() {
        // signAction doesn't specify noSend (None), prior was true.
        // None means "inherit from createAction".
        let sign_no_send: Option<bool> = None;
        let prior_no_send: bool = true;
        let merged = sign_no_send.unwrap_or(prior_no_send);
        assert!(merged);
    }

    #[test]
    fn test_merge_prior_options_explicit_true_overrides_prior_false() {
        // signAction explicitly sets noSend=true, prior was false.
        let sign_no_send: Option<bool> = Some(true);
        let prior_no_send: bool = false;
        let merged = sign_no_send.unwrap_or(prior_no_send);
        assert!(merged);
    }

    #[test]
    fn test_merge_prior_options_none_inherits_false() {
        // signAction doesn't specify, prior was false.
        let sign_no_send: Option<bool> = None;
        let prior_no_send: bool = false;
        let merged = sign_no_send.unwrap_or(prior_no_send);
        assert!(!merged);
    }

    #[test]
    fn test_return_txid_only_sign_action() {
        use bsv::wallet::types::BooleanDefaultFalse;

        // signAction's own returnTXIDOnly=true overrides prior false
        let sign_return = BooleanDefaultFalse(Some(true));
        let prior_return = BooleanDefaultFalse(Some(false));
        let return_txid_only = sign_return.0.or(prior_return.0).unwrap_or(false);
        assert!(return_txid_only);

        // signAction's explicit returnTXIDOnly=false overrides prior true
        let sign_return = BooleanDefaultFalse(Some(false));
        let prior_return = BooleanDefaultFalse(Some(true));
        let return_txid_only = sign_return.0.or(prior_return.0).unwrap_or(false);
        assert!(!return_txid_only);

        // Falls back to prior createAction's setting when signAction omits it
        let sign_return = BooleanDefaultFalse(None);
        let prior_return = BooleanDefaultFalse(Some(true));
        let return_txid_only = sign_return.0.or(prior_return.0).unwrap_or(false);
        assert!(return_txid_only);

        // Neither set → false
        let sign_return = BooleanDefaultFalse(None);
        let prior_return = BooleanDefaultFalse(None);
        let return_txid_only = sign_return.0.or(prior_return.0).unwrap_or(false);
        assert!(!return_txid_only);
    }

    #[test]
    fn test_send_with_uses_prior_args() {
        let prior_send_with = vec!["tx1".to_string(), "tx2".to_string()];

        // is_send_with merged true → pass prior txids
        let is_send_with = true;
        let result: Vec<String> = if is_send_with {
            prior_send_with.clone()
        } else {
            vec![]
        };
        assert_eq!(result.len(), 2);

        // is_send_with merged false → empty
        let is_send_with = false;
        let result: Vec<String> = if is_send_with {
            prior_send_with
        } else {
            vec![]
        };
        assert!(result.is_empty());
    }
}

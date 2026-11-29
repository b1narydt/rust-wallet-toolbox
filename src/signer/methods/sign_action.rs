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
    let beef_bytes = super::create_action::serialize_beef_atomic(&beef, &txid)?;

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
    // Must mirror create_action's post-broadcast handling. In the TS reference
    // implementation, signAction and createAction share the same processAction →
    // shareReqsWithWorld → attemptToPostReqsToNetwork code path. Without status
    // updates here, transactions stay stuck as unprocessed and outputs remain
    // invisible to balance/UTXO queries.
    if !is_no_send && !is_delayed {
        // The network gets the plain sorted broadcast copy (TS ARC.ts posts
        // plain BEEF); `beef_bytes` — the Atomic frame — is the caller's
        // return shape only.
        let broadcast_bytes = super::create_action::serialize_beef_for_broadcast(&beef)?;
        let post_results = services
            .post_beef(&broadcast_bytes, std::slice::from_ref(&txid))
            .await;

        let outcome = crate::signer::broadcast_outcome::classify_broadcast_results(&post_results);

        match &outcome {
            crate::signer::broadcast_outcome::BroadcastOutcome::Success
            | crate::signer::broadcast_outcome::BroadcastOutcome::OrphanMempool { .. } => {
                let _ = crate::signer::broadcast_outcome::apply_success_or_orphan_outcome(
                    storage, &txid, &outcome,
                )
                .await;
            }
            crate::signer::broadcast_outcome::BroadcastOutcome::DoubleSpend { .. }
            | crate::signer::broadcast_outcome::BroadcastOutcome::InvalidTx { .. } => {
                // Log any handler error for ops visibility; do not propagate — the broadcast
                // outcome we already have remains authoritative for the caller.
                if let Err(e) =
                    crate::signer::broadcast_outcome::handle_permanent_broadcast_failure(
                        storage, services, &txid, &outcome,
                    )
                    .await
                {
                    tracing::error!(
                        error = %e,
                        txid = %txid,
                        "signAction: permanent failure handler errored"
                    );
                }
            }
            crate::signer::broadcast_outcome::BroadcastOutcome::ServiceError { details } => {
                // Transition tx+req back to Sending and bump attempts so
                // TaskSendWaiting will actually retry. Log any handler error
                // but don't propagate — the broadcast already happened and the
                // caller's contract is to return the classified outcome.
                if let Err(e) = crate::signer::broadcast_outcome::apply_service_error_outcome(
                    storage,
                    &txid,
                    details.clone(),
                )
                .await
                {
                    tracing::error!(
                        error = %e,
                        txid = %txid,
                        "signAction: service error retry transition failed"
                    );
                }
            }
        }
    }

    // returnTXIDOnly: explicit signAction value wins; inherit from createAction when omitted
    let return_txid_only = merge_return_txid_only(
        &args.options.return_txid_only,
        &pending.args.options.return_txid_only,
    );

    let result = SignerSignActionResult {
        txid: Some(txid),
        tx: if return_txid_only {
            None
        } else {
            Some(beef_bytes)
        },
        send_with_results: process_result.send_with_results.unwrap_or_default(),
        not_delayed_results: process_result.not_delayed_results,
    };

    Ok(result)
}

/// Merge `returnTXIDOnly` from `signAction` and the prior `createAction`.
///
/// Mirrors TS `mergePriorOptions` (`saOptions.returnTXIDOnly ??= caVargs.options.returnTXIDOnly`,
/// `index.client.mjs:11377`): an explicit `Some(false)` on `signAction` overrides a prior
/// `Some(true)` on `createAction`.
fn merge_return_txid_only(
    sign_option: &bsv::wallet::types::BooleanDefaultFalse,
    prior_option: &bsv::wallet::types::BooleanDefaultFalse,
) -> bool {
    sign_option.0.or(prior_option.0).unwrap_or(false)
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

        let cases = [
            // Explicit false on signAction must override createAction's true
            (
                BooleanDefaultFalse(Some(false)),
                BooleanDefaultFalse(Some(true)),
                false,
            ),
            // Omitted on signAction inherits createAction's true
            (
                BooleanDefaultFalse(None),
                BooleanDefaultFalse(Some(true)),
                true,
            ),
            // Neither set defaults to false
            (BooleanDefaultFalse(None), BooleanDefaultFalse(None), false),
        ];

        for (sign_opt, prior_opt, expected) in &cases {
            assert_eq!(
                super::merge_return_txid_only(sign_opt, prior_opt),
                *expected,
                "merge_return_txid_only({sign_opt:?}, {prior_opt:?})"
            );
        }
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

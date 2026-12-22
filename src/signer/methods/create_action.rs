//! Signer-level createAction orchestration.
//!
//! Ported from wallet-toolbox/src/signer/methods/createAction.ts.
//! Coordinates storage.create_action, build_signable_transaction,
//! complete_signed_transaction, storage.process_action, and BEEF construction.

use std::collections::{HashMap, HashSet};

use bsv::transaction::beef::{Beef, BEEF_V2};
use bsv::wallet::interfaces::{
    ActionResultStatus, ReviewActionResult, ReviewActionResultStatus, SendWithResult,
};

use crate::error::{WalletError, WalletResult};
use crate::services::traits::WalletServices;
use crate::services::types::PostBeefResult;
use crate::signer::backend::SigningBackend;
use crate::signer::broadcast_outcome::BroadcastOutcome;
use crate::signer::build_signable::build_signable_transaction;
use crate::signer::complete_signed::complete_signed_transaction;
use crate::signer::provider_signing::{
    build_signable_transaction_with_provider, complete_signed_transaction_with_provider,
};
use crate::signer::signing_context::SigningContext;
use crate::signer::types::{
    PendingSignAction, SignableTransactionRef, SignerCreateActionResult, ValidCreateActionArgs,
};
use crate::storage::action_types::{
    StorageCreateActionArgs, StorageCreateActionInput, StorageCreateActionOptions,
    StorageCreateActionOutput, StorageOutPoint, StorageProcessActionArgs,
};
use crate::storage::find_args::{
    FindProvenTxReqsArgs, FindProvenTxsArgs, ProvenTxPartial, ProvenTxReqPartial,
};
use crate::storage::manager::WalletStorageManager;
use crate::wallet::types::AuthId;

/// Simple bytes-to-hex encoding.
fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse an OutpointString ("txid.vout") into a StorageOutPoint, validating
/// both the 64-character hex txid and the u32 vout index.
fn parse_outpoint_string(s: &str) -> WalletResult<StorageOutPoint> {
    let Some((txid, vout_str)) = s.rsplit_once('.') else {
        return Err(WalletError::InvalidParameter {
            parameter: "noSendChange".to_string(),
            must_be: "a valid outpoint string of the form '<64-hex-txid>.<vout>'".to_string(),
        });
    };
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WalletError::InvalidParameter {
            parameter: "noSendChange".to_string(),
            must_be: "a 64-character hexadecimal txid in outpoint '<txid>.<vout>'".to_string(),
        });
    }
    let vout = vout_str
        .parse::<u32>()
        .map_err(|_| WalletError::InvalidParameter {
            parameter: "noSendChange".to_string(),
            must_be: "a valid non-negative 32-bit integer vout in outpoint '<txid>.<vout>'"
                .to_string(),
        })?;
    Ok(StorageOutPoint {
        txid: txid.to_string(),
        vout,
    })
}

/// Convert ValidCreateActionArgs to StorageCreateActionArgs.
///
/// Strips unlocking scripts (storage only needs the length).
/// Maps SDK CreateActionOptions to StorageCreateActionOptions and threads
/// wallet-level flags from `ctx`.
pub(crate) fn to_storage_args(
    args: &ValidCreateActionArgs,
    ctx: &SigningContext,
) -> WalletResult<StorageCreateActionArgs> {
    use bsv::wallet::types::{BooleanDefaultFalse, BooleanDefaultTrue};

    let opts = &args.options;
    let no_send_change = opts
        .no_send_change
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|s| parse_outpoint_string(s))
        .collect::<WalletResult<Vec<_>>>()?;
    let storage_options = StorageCreateActionOptions {
        sign_and_process: BooleanDefaultTrue(opts.sign_and_process.0),
        accept_delayed_broadcast: BooleanDefaultTrue(opts.accept_delayed_broadcast.0),
        trust_self: opts.trust_self.as_ref().map(|ts| ts.as_str().to_string()),
        known_txids: opts.known_txids.clone().unwrap_or_default(),
        return_txid_only: BooleanDefaultFalse(opts.return_txid_only.0),
        no_send: BooleanDefaultFalse(opts.no_send.0),
        no_send_change,
        send_with: opts.send_with.clone().unwrap_or_default(),
        randomize_outputs: BooleanDefaultTrue(opts.randomize_outputs.0),
    };

    Ok(StorageCreateActionArgs {
        description: args.description.clone(),
        inputs: args
            .inputs
            .iter()
            .map(|i| StorageCreateActionInput {
                outpoint: StorageOutPoint {
                    txid: i.outpoint.txid.clone(),
                    vout: i.outpoint.vout,
                },
                input_description: i.input_description.clone(),
                unlocking_script_length: i
                    .unlocking_script
                    .as_ref()
                    .map(|s| s.len())
                    .unwrap_or(i.unlocking_script_length),
                sequence_number: i.sequence_number,
            })
            .collect(),
        outputs: args
            .outputs
            .iter()
            .map(|o| {
                let script_hex = o
                    .locking_script
                    .as_ref()
                    .map(|s| bytes_to_hex(s))
                    .unwrap_or_default();
                StorageCreateActionOutput {
                    locking_script: script_hex,
                    satoshis: o.satoshis,
                    output_description: o.output_description.clone(),
                    basket: o.basket.clone(),
                    custom_instructions: o.custom_instructions.clone(),
                    tags: o.tags.clone().unwrap_or_default(),
                }
            })
            .collect(),
        lock_time: args.lock_time,
        version: args.version,
        labels: args.labels.iter().map(|l| l.to_string()).collect(),
        options: storage_options,
        input_beef: args.input_beef.clone(),
        is_new_tx: args.is_new_tx,
        is_sign_action: args.is_sign_action,
        is_no_send: args.is_no_send,
        is_delayed: args.is_delayed,
        is_send_with: args.is_send_with,
        is_remix_change: false,
        is_test_werr_review_actions: None,
        include_all_source_transactions: ctx.include_all_source_transactions,
        random_vals: ctx.random_vals.clone(),
    })
}

/// Reconcile `#46`: if storage marked a `sendWith` txid as `Failed` solely
/// because its `ProvenTxReq` was already archived/absent while a `ProvenTx`
/// record exists in storage, classify it as `Unproven` (already sent/mined)
/// matching TS `shareReqsWithWorld`.
pub(crate) async fn reconcile_proven_send_with_results(
    storage: &WalletStorageManager,
    mut results: Vec<SendWithResult>,
) -> WalletResult<Vec<SendWithResult>> {
    for swr in &mut results {
        if matches!(swr.status, ActionResultStatus::Failed) {
            let proven = storage
                .find_proven_txs(&FindProvenTxsArgs {
                    partial: ProvenTxPartial {
                        txid: Some(swr.txid.clone()),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .await?;
            if !proven.is_empty() {
                swr.status = ActionResultStatus::Unproven;
            }
        }
    }
    Ok(results)
}

/// Classify `PostBeefResult` entries scoped to a single `txid` within a batch.
fn classify_broadcast_results_for_txid(results: &[PostBeefResult], txid: &str) -> BroadcastOutcome {
    let scoped: Vec<PostBeefResult> = results
        .iter()
        .map(|pr| {
            let matching: Vec<_> = pr
                .txid_results
                .iter()
                .filter(|tr| tr.txid == txid)
                .cloned()
                .collect();
            if matching.is_empty() && !pr.txid_results.is_empty() {
                // Provider reported results for other txids in the batch but not this one;
                // do not inherit another txid's provider-level status blindly.
                PostBeefResult {
                    name: pr.name.clone(),
                    status: "error".to_string(),
                    error: pr.error.clone(),
                    txid_results: vec![],
                }
            } else {
                PostBeefResult {
                    name: pr.name.clone(),
                    status: pr.status.clone(),
                    error: pr.error.clone(),
                    txid_results: matching,
                }
            }
        })
        .collect();

    crate::signer::broadcast_outcome::classify_broadcast_results(&scoped)
}

/// Broadcast the immediate (`!is_no_send && !is_delayed`) batch of transactions
/// (the primary tx if present plus any ready `sendWith` txids), update DB state
/// for every txid (including applying `Success` when chain reconciliation
/// overrides a false-negative failure — F-02), and return updated
/// `(send_with_results, not_delayed_results)`.
pub(crate) async fn broadcast_and_review_action(
    storage: &WalletStorageManager,
    services: &(dyn WalletServices + Send + Sync),
    primary_txid: Option<&str>,
    primary_beef: Option<&Beef>,
    is_send_with: bool,
    initial_send_with_results: Option<Vec<SendWithResult>>,
) -> WalletResult<(Vec<SendWithResult>, Vec<ReviewActionResult>)> {
    let mut send_with_results =
        reconcile_proven_send_with_results(storage, initial_send_with_results.unwrap_or_default())
            .await?;

    // Collect every txid that needs immediate broadcast (ready sendWith txids + primary txid).
    let mut batch_txids: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for swr in &send_with_results {
        if matches!(swr.status, ActionResultStatus::Sending) && seen.insert(swr.txid.clone()) {
            batch_txids.push(swr.txid.clone());
        }
    }
    if let Some(txid) = primary_txid {
        if seen.insert(txid.to_string()) {
            batch_txids.push(txid.to_string());
        }
    }

    if batch_txids.is_empty() {
        return Ok((send_with_results, vec![]));
    }

    // Build combined BEEF containing the primary tx and any queued sendWith txs.
    let mut combined_beef = primary_beef.cloned().unwrap_or_else(|| Beef::new(BEEF_V2));

    for txid in &batch_txids {
        if combined_beef.find_txid(txid).is_some() {
            continue;
        }
        let reqs = storage
            .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    txid: Some(txid.clone()),
                    ..Default::default()
                },
                ..Default::default()
            })
            .await?;
        if let Some(req) = reqs.into_iter().next() {
            if let Some(ref ib) = req.input_beef {
                if !ib.is_empty() {
                    let _ = combined_beef.merge_beef_from_binary(ib);
                }
            }
            if !req.raw_tx.is_empty() {
                let _ = combined_beef.merge_raw_tx(&req.raw_tx, None);
            }
        }
    }

    let broadcast_bytes = serialize_beef_for_broadcast(&combined_beef)?;
    let post_results = services.post_beef(&broadcast_bytes, &batch_txids).await;

    let mut review_results: Vec<ReviewActionResult> = Vec::with_capacity(batch_txids.len());

    for txid in &batch_txids {
        let outcome = if batch_txids.len() == 1 {
            crate::signer::broadcast_outcome::classify_broadcast_results(&post_results)
        } else {
            classify_broadcast_results_for_txid(&post_results, txid)
        };

        let (review_result, sw_status) = match &outcome {
            BroadcastOutcome::Success => {
                if let Err(e) = crate::signer::broadcast_outcome::apply_success_or_orphan_outcome(
                    storage, txid, &outcome,
                )
                .await
                {
                    tracing::error!(
                        error = %e,
                        txid = %txid,
                        "broadcast: failed to update status after successful broadcast"
                    );
                }
                (
                    ReviewActionResult {
                        txid: txid.clone(),
                        status: ReviewActionResultStatus::Success,
                        competing_txs: None,
                        competing_beef: None,
                    },
                    ActionResultStatus::Unproven,
                )
            }
            BroadcastOutcome::OrphanMempool { .. } => {
                if let Err(e) = crate::signer::broadcast_outcome::apply_success_or_orphan_outcome(
                    storage, txid, &outcome,
                )
                .await
                {
                    tracing::error!(
                        error = %e,
                        txid = %txid,
                        "broadcast: failed to update status after orphan mempool outcome"
                    );
                }
                (
                    ReviewActionResult {
                        txid: txid.clone(),
                        status: ReviewActionResultStatus::ServiceError,
                        competing_txs: None,
                        competing_beef: None,
                    },
                    ActionResultStatus::Sending,
                )
            }
            BroadcastOutcome::DoubleSpend { .. } | BroadcastOutcome::InvalidTx { .. } => {
                let (orig_is_double_spend, orig_competing_clone) = match &outcome {
                    BroadcastOutcome::DoubleSpend { competing_txs, .. } => {
                        (true, competing_txs.clone())
                    }
                    _ => (false, vec![]),
                };
                match crate::signer::broadcast_outcome::handle_permanent_broadcast_failure(
                    storage, services, txid, &outcome,
                )
                .await
                {
                    // F-02: Chain reconciliation proved the tx IS mined/known on-chain —
                    // advance DB state from Unprocessed/Sending -> Unproven/Unmined!
                    Ok(BroadcastOutcome::Success) => {
                        if let Err(e) =
                            crate::signer::broadcast_outcome::apply_success_or_orphan_outcome(
                                storage,
                                txid,
                                &BroadcastOutcome::Success,
                            )
                            .await
                        {
                            tracing::error!(
                                error = %e,
                                txid = %txid,
                                "broadcast: failed to apply reconciled Success status"
                            );
                        }
                        (
                            ReviewActionResult {
                                txid: txid.clone(),
                                status: ReviewActionResultStatus::Success,
                                competing_txs: None,
                                competing_beef: None,
                            },
                            ActionResultStatus::Unproven,
                        )
                    }
                    Ok(BroadcastOutcome::ServiceError { .. }) => (
                        ReviewActionResult {
                            txid: txid.clone(),
                            status: ReviewActionResultStatus::ServiceError,
                            competing_txs: None,
                            competing_beef: None,
                        },
                        ActionResultStatus::Sending,
                    ),
                    Ok(BroadcastOutcome::DoubleSpend { competing_txs, .. }) => (
                        ReviewActionResult {
                            txid: txid.clone(),
                            status: ReviewActionResultStatus::DoubleSpend,
                            competing_txs: (!competing_txs.is_empty()).then_some(competing_txs),
                            competing_beef: None,
                        },
                        ActionResultStatus::Failed,
                    ),
                    Ok(BroadcastOutcome::InvalidTx { .. }) => (
                        ReviewActionResult {
                            txid: txid.clone(),
                            status: ReviewActionResultStatus::InvalidTx,
                            competing_txs: None,
                            competing_beef: None,
                        },
                        ActionResultStatus::Failed,
                    ),
                    Ok(BroadcastOutcome::OrphanMempool { .. }) => (
                        ReviewActionResult {
                            txid: txid.clone(),
                            status: ReviewActionResultStatus::ServiceError,
                            competing_txs: None,
                            competing_beef: None,
                        },
                        ActionResultStatus::Sending,
                    ),
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            txid = %txid,
                            "broadcast: permanent failure handler errored"
                        );
                        let status = if orig_is_double_spend {
                            ReviewActionResultStatus::DoubleSpend
                        } else {
                            ReviewActionResultStatus::InvalidTx
                        };
                        (
                            ReviewActionResult {
                                txid: txid.clone(),
                                status,
                                competing_txs: (!orig_competing_clone.is_empty())
                                    .then_some(orig_competing_clone),
                                competing_beef: None,
                            },
                            ActionResultStatus::Failed,
                        )
                    }
                }
            }
            BroadcastOutcome::ServiceError { details } => {
                if let Err(e) = crate::signer::broadcast_outcome::apply_service_error_outcome(
                    storage,
                    txid,
                    details.clone(),
                )
                .await
                {
                    tracing::error!(
                        error = %e,
                        txid = %txid,
                        "broadcast: service error retry transition failed"
                    );
                }
                (
                    ReviewActionResult {
                        txid: txid.clone(),
                        status: ReviewActionResultStatus::ServiceError,
                        competing_txs: None,
                        competing_beef: None,
                    },
                    ActionResultStatus::Sending,
                )
            }
        };

        review_results.push(review_result);

        if is_send_with {
            if let Some(entry) = send_with_results.iter_mut().find(|s| &s.txid == txid) {
                entry.status = sw_status;
            } else {
                send_with_results.push(SendWithResult {
                    txid: txid.clone(),
                    status: sw_status,
                });
            }
        }
    }

    Ok((send_with_results, review_results))
}

/// Execute the signer-level createAction flow.
///
/// 1. Validate option invariants (`noSend && sendWith` rejected) and handle
///    `!is_new_tx` (`sendWith`-only) calls directly via `storage.process_action`
/// 2. Call `storage.create_action` to allocate UTXOs and create records
/// 3. Build the unsigned transaction, deriving change locking scripts via `backend`
/// 4. Branch based on whether this is a deferred sign action:
///    - If `is_sign_action`: persist unsigned `raw_tx`/`input_beef`, store `PendingSignAction`,
///      return `SignableTransaction`.
///    - Otherwise: sign the inputs via `backend`, process, optionally broadcast,
///      and surface `WalletError::ReviewActions` if undelayed broadcast requires review.
pub async fn signer_create_action(
    storage: &WalletStorageManager,
    services: &(dyn WalletServices + Send + Sync),
    backend: &SigningBackend<'_>,
    auth: &str,
    args: &ValidCreateActionArgs,
    ctx: &SigningContext,
) -> WalletResult<(SignerCreateActionResult, Option<PendingSignAction>)> {
    if args.is_no_send && args.is_send_with {
        return Err(WalletError::InvalidParameter {
            parameter: "options".to_string(),
            must_be: "not both noSend and sendWith".to_string(),
        });
    }

    let auth_id = AuthId {
        identity_key: auth.to_string(),
        user_id: None,
        is_active: None,
    };

    // --- F-07: sendWith-only (`!is_new_tx`) branch ---
    // Releases existing noSend transactions without allocating or creating a new tx.
    if !args.is_new_tx {
        let process_args = StorageProcessActionArgs {
            is_new_tx: false,
            is_send_with: args.is_send_with,
            is_no_send: args.is_no_send,
            is_delayed: args.is_delayed,
            reference: None,
            txid: None,
            raw_tx: None,
            send_with: if args.is_send_with {
                args.options.send_with.clone().unwrap_or_default()
            } else {
                vec![]
            },
        };
        let process_result = {
            let _spend_guard = storage.acquire_spend_lock().await?;
            storage.process_action(&auth_id, &process_args).await?
        };

        let (send_with_results, not_delayed_results) = if !args.is_delayed && args.is_send_with {
            let (sw, review) = broadcast_and_review_action(
                storage,
                services,
                None,
                None,
                true,
                process_result.send_with_results,
            )
            .await?;
            (sw, Some(review))
        } else {
            let sw = reconcile_proven_send_with_results(
                storage,
                process_result.send_with_results.unwrap_or_default(),
            )
            .await?;
            (sw, process_result.not_delayed_results)
        };

        if !args.is_no_send && !args.is_delayed {
            crate::wallet::error_helpers::check_undelayed_review_results(
                not_delayed_results.as_deref(),
                Some(&send_with_results),
                None,
                None,
                None,
            )?;
        }

        let result = SignerCreateActionResult {
            txid: None,
            tx: None,
            no_send_change: vec![],
            send_with_results,
            signable_transaction: None,
            not_delayed_results,
        };
        return Ok((result, None));
    }

    // --- Step 1: Storage create action ---
    let storage_args = to_storage_args(args, ctx)?;
    // The spend lock serializes UTXO allocation across concurrent callers.
    // It covers exactly the allocating call (and the read-back of what was
    // allocated) — NOT signing or broadcast, which can take seconds over the
    // network and would stall every other spend-path caller.
    let dcr = {
        let _spend_guard = storage.acquire_spend_lock().await?;
        let mut dcr = storage.create_action(&auth_id, &storage_args).await?;
        merge_input_beef_signer(storage, auth, &mut dcr).await?;
        dcr
    };
    let reference = dcr.reference.clone();

    // --- Step 2: Build unsigned transaction ---
    // Change locking scripts are the first custody decision: locally derived
    // from the root key, or derived by the provider.
    let (mut tx, amount, pdi) = match backend {
        SigningBackend::Local {
            key_deriver,
            identity_pub_key,
        } => build_signable_transaction(&dcr, args, *key_deriver, identity_pub_key)?,
        SigningBackend::Delegated(provider) => {
            build_signable_transaction_with_provider(&dcr, args, *provider, ctx).await?
        }
    };

    // --- Step 3a: Delayed signing (is_sign_action) ---
    if args.is_sign_action {
        // Serialize unsigned tx for later recovery
        let mut tx_bytes = Vec::new();
        tx.to_binary(&mut tx_bytes)
            .map_err(|e| WalletError::Internal(format!("Failed to serialize unsigned tx: {e}")))?;

        let pending = PendingSignAction {
            reference: reference.clone(),
            dcr: dcr.clone(),
            args: args.clone(),
            tx: tx_bytes.clone(),
            amount,
            pdi: pdi.clone(),
        };

        // Build signable transaction BEEF for the caller
        let signable_beef = build_beef_bytes(&tx, &dcr.input_beef)?;

        // Persist unsigned txid, raw_tx, and input_beef so both `listActions`
        // and out-of-session `recover_pending_sign_action` work across restarts (F-09).
        let unsigned_txid = tx
            .id()
            .map_err(|e| WalletError::Internal(format!("Failed to compute txid: {e}")))?;
        {
            use crate::storage::find_args::{FindTransactionsArgs, TransactionPartial};
            let user_id = storage
                .find_user_by_identity_key(auth)
                .await?
                .map(|u| u.user_id);
            let rows = storage
                .find_transactions(&FindTransactionsArgs {
                    partial: TransactionPartial {
                        user_id,
                        reference: Some(reference.clone()),
                        ..Default::default()
                    },
                    no_raw_tx: true,
                    ..Default::default()
                })
                .await?;
            if let Some(row) = rows.first() {
                storage
                    .update_transaction(
                        row.transaction_id,
                        &TransactionPartial {
                            txid: Some(unsigned_txid.clone()),
                            raw_tx: Some(tx_bytes),
                            input_beef: dcr.input_beef.clone(),
                            ..Default::default()
                        },
                    )
                    .await?;
            }
        }

        let no_send_change = if args.is_no_send {
            dcr.no_send_change_output_vouts
                .as_ref()
                .map(|vouts| {
                    vouts
                        .iter()
                        .map(|v| format!("{unsigned_txid}.{v}"))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            vec![]
        };

        let result = SignerCreateActionResult {
            txid: None,
            tx: None,
            no_send_change,
            send_with_results: vec![],
            signable_transaction: Some(SignableTransactionRef {
                reference: reference.clone(),
                tx: signable_beef,
            }),
            not_delayed_results: None,
        };

        return Ok((result, Some(pending)));
    }

    // --- Step 3b: Immediate signing ---
    let signed_tx_bytes = match backend {
        SigningBackend::Local {
            key_deriver,
            identity_pub_key,
        } => {
            complete_signed_transaction(
                &mut tx,
                &pdi,
                &HashMap::new(),
                *key_deriver,
                identity_pub_key,
            )
            .await?
        }
        SigningBackend::Delegated(provider) => {
            // Let the provider capture per-input spend context before it is
            // asked for signatures (no-op by default).
            provider.prepare_spend_contexts(&tx, &pdi, ctx).await?;
            complete_signed_transaction_with_provider(
                &mut tx,
                &pdi,
                &HashMap::new(),
                *provider,
                ctx,
            )
            .await?
        }
    };

    let txid = tx
        .id()
        .map_err(|e| WalletError::Internal(format!("Failed to compute txid: {e}")))?;

    // Build BEEF, verify unlock scripts, then serialize client result honoring known_txids (F-10)
    let beef = build_beef(&tx, &dcr.input_beef)?;
    crate::signer::verify_unlock_scripts::verify_unlock_scripts(&txid, &beef)?;
    let known_txids = args.options.known_txids.as_deref().unwrap_or(&[]);
    let beef_bytes = crate::wallet::beef_helpers::serialize_result_beef(&beef, &txid, known_txids)
        .map_err(|e| WalletError::Internal(e.to_string()))?;

    let no_send_change = if args.is_no_send {
        dcr.no_send_change_output_vouts
            .as_ref()
            .map(|vouts| vouts.iter().map(|v| format!("{txid}.{v}")).collect())
            .unwrap_or_default()
    } else {
        vec![]
    };

    // --- Step 4: Process action in storage ---
    let process_args = StorageProcessActionArgs {
        is_new_tx: args.is_new_tx,
        is_send_with: args.is_send_with,
        is_no_send: args.is_no_send,
        is_delayed: args.is_delayed,
        reference: Some(reference),
        txid: Some(txid.clone()),
        raw_tx: Some(signed_tx_bytes),
        send_with: if args.is_send_with {
            args.options.send_with.clone().unwrap_or_default()
        } else {
            vec![]
        },
    };
    let process_result = {
        let _spend_guard = storage.acquire_spend_lock().await?;
        storage.process_action(&auth_id, &process_args).await?
    };

    let returned_tx = if args.options.return_txid_only.0.unwrap_or(false) {
        None
    } else {
        Some(beef_bytes)
    };

    // --- Step 5: Broadcast, update status, and check undelayed review results (F-02 / F-07) ---
    let (send_with_results, not_delayed_results) = if !args.is_no_send && !args.is_delayed {
        let (sw, review) = broadcast_and_review_action(
            storage,
            services,
            Some(&txid),
            Some(&beef),
            args.is_send_with,
            process_result.send_with_results,
        )
        .await?;
        (sw, Some(review))
    } else {
        let sw = reconcile_proven_send_with_results(
            storage,
            process_result.send_with_results.unwrap_or_default(),
        )
        .await?;
        (sw, process_result.not_delayed_results)
    };

    if !args.is_no_send && !args.is_delayed {
        crate::wallet::error_helpers::check_undelayed_review_results(
            not_delayed_results.as_deref(),
            Some(&send_with_results),
            Some(txid.clone()),
            returned_tx.clone(),
            Some(no_send_change.clone()),
        )?;
    }

    let result = SignerCreateActionResult {
        txid: Some(txid),
        tx: returned_tx,
        no_send_change,
        send_with_results,
        signable_transaction: None,
        not_delayed_results,
    };

    Ok((result, None))
}

/// Build a Beef object containing the transaction and its input proofs.
///
/// Constructs a Beef by:
/// 1. Merging input_beef if available (contains source txs with proofs)
/// 2. Recursively merging every input's `source_transaction` graph not
///    already represented (the TS `mergeTransaction` recursion — flat
///    `merge_raw_tx` alone ignored `tx.inputs[*].source_transaction` and
///    produced BEEFs that violated the BRC-95 closure, rust-mpc#352)
/// 3. Merging the signed/unsigned transaction itself via merge_raw_tx
///
/// Fails closed: an input whose source transaction is neither in the BEEF
/// nor carried (genuinely — see `merge_input_ancestry`) on the input errors
/// naming the txid. This is defence-in-depth behind `merge_input_beef_signer`,
/// which is responsible for making `input_beef` cover every input.
pub(crate) fn build_beef(
    tx: &bsv::transaction::transaction::Transaction,
    input_beef: &Option<Vec<u8>>,
) -> WalletResult<Beef> {
    let mut beef = Beef::new(bsv::transaction::beef::BEEF_V1);
    if let Some(ref input_beef_bytes) = input_beef {
        if !input_beef_bytes.is_empty() {
            beef.merge_beef_from_binary(input_beef_bytes)
                .map_err(|e| WalletError::Internal(format!("Failed to merge input BEEF: {e}")))?;
        }
    }

    // Ancestors first, subject last, so dependency order holds without a
    // sort and `to_binary_atomic`'s truncation-after-subject keeps them.
    merge_input_ancestry(&mut beef, tx)?;

    let mut raw_tx = Vec::new();
    tx.to_binary(&mut raw_tx)
        .map_err(|e| WalletError::Internal(format!("Failed to serialize tx: {e}")))?;
    beef.merge_raw_tx(&raw_tx, None)
        .map_err(|e| WalletError::Internal(format!("Failed to merge raw tx: {e}")))?;

    Ok(beef)
}

/// Recursively merge the `source_transaction` graph of `tx`'s inputs into
/// `beef` — the toolbox port of TS `Beef.mergeTransaction`'s
/// sourceTransaction recursion (@bsv/sdk Beef.ts), which the Rust SDK's
/// `Beef` does not yet provide.
///
/// `Beef::merge_transaction` (bsv-sdk 0.5.2) is the TS `mergeTransactionGraph`
/// walk, and this is deliberately NOT delegated to it. Two properties here are
/// narrower than the reference and both are load-bearing: a branch that ends
/// without a proof and without a carried source is an ERROR rather than a
/// silent partial (the rust-mpc#352 closure requirement), and a carried
/// `source_transaction` whose computed txid does not match the input is
/// rejected — the signer fabricates output-padded stubs for sighash, and
/// merging one would put a transaction with the wrong txid into the BEEF.
/// The SDK's version, correctly, does neither.
fn merge_input_ancestry(
    beef: &mut Beef,
    tx: &bsv::transaction::transaction::Transaction,
) -> WalletResult<()> {
    for input in &tx.inputs {
        let Some(source_txid) = input.source_txid.as_ref().filter(|t| !t.is_empty()) else {
            continue;
        };
        if beef.find_txid(source_txid).is_some() {
            continue;
        }

        let genuine_source = input
            .source_transaction
            .as_deref()
            .filter(|src| src.id().is_ok_and(|computed| computed == *source_txid));
        let Some(src) = genuine_source else {
            return Err(WalletError::Internal(format!(
                "BEEF closure incomplete: input source transaction {source_txid} is not in \
                 the assembled BEEF and the input carries no source transaction for it \
                 (fail closed rather than return a partial BEEF)"
            )));
        };

        let mut src_bytes = Vec::new();
        src.to_binary(&mut src_bytes).map_err(|e| {
            WalletError::Internal(format!(
                "Failed to serialize source transaction {source_txid}: {e}"
            ))
        })?;

        if let Some(ref merkle_path) = src.merkle_path {
            // Proven ancestor: merge its bump and terminate this branch.
            let bump_index = beef.merge_bump(merkle_path).map_err(|e| {
                WalletError::Internal(format!(
                    "Failed to merge merkle path for source transaction {source_txid}: {e}"
                ))
            })?;
            beef.merge_raw_tx(&src_bytes, Some(bump_index))
                .map_err(|e| {
                    WalletError::Internal(format!(
                        "Failed to merge source transaction {source_txid}: {e}"
                    ))
                })?;
        } else {
            // Unproven ancestor: its own ancestry first, then itself.
            merge_input_ancestry(beef, src)?;
            beef.merge_raw_tx(&src_bytes, None).map_err(|e| {
                WalletError::Internal(format!(
                    "Failed to merge source transaction {source_txid}: {e}"
                ))
            })?;
        }
    }
    Ok(())
}

/// Serialize a Beef as Atomic BEEF bytes targeting a specific txid.
///
/// Delegates to the SDK's `Beef::to_binary_atomic`, which since bsv-sdk 0.5.2
/// is the port of TS `Beef.toBinaryAtomic` (@bsv/sdk Beef.ts) — BRC-95
/// semantics: the emitted BEEF is the subject's dependency closure only,
/// unreferenced bumps are pruned and retained indices re-derived, and
/// ancestors precede dependents. Byte-verified against the TS-golden vectors
/// (conformance/vectors/beef/beef_atomic_closure.json +
/// beef_spend_closure.json) in both crates. This wrapper stays as the
/// toolbox's single seam for the Atomic client-return shape, so callers never
/// reach for the plain `to_binary` (which, per TS, never emits the Atomic
/// prefix — `atomic_txid` on a parsed `Beef` is a record of what was read,
/// not a serialization instruction).
pub fn serialize_beef_atomic(beef: &Beef, txid: &str) -> WalletResult<Vec<u8>> {
    beef.to_binary_atomic(txid)
        .map_err(|e| WalletError::Internal(format!("Failed to serialize Atomic BEEF: {e}")))
}

/// Serialize the BROADCAST copy of a Beef: plain (never Atomic-framed),
/// dependency-sorted BEEF.
///
/// TS counterpart: ARC.ts `postBeef` posts a plain sorted BEEF (TS
/// `Beef.toBinary` sorts implicitly) — the Atomic frame is a client-return
/// shape, not a network shape. The signer's RESULT stays Atomic; only the
/// copy handed to `services.post_beef` uses this.
pub(crate) fn serialize_beef_for_broadcast(beef: &Beef) -> WalletResult<Vec<u8>> {
    let mut plain = beef.clone();
    plain.atomic_txid = None;
    plain.sort_txs();
    let mut buf = Vec::new();
    plain
        .to_binary(&mut buf)
        .map_err(|e| WalletError::Internal(format!("Failed to serialize broadcast BEEF: {e}")))?;
    Ok(buf)
}

/// Build Atomic BEEF bytes containing the transaction and its input proofs.
///
/// Convenience wrapper around `build_beef` + `serialize_beef_atomic`.
/// Used for the signable BEEF path (delayed signing) where verification
/// is NOT done since the tx is unsigned.
pub(crate) fn build_beef_bytes(
    tx: &bsv::transaction::transaction::Transaction,
    input_beef: &Option<Vec<u8>>,
) -> WalletResult<Vec<u8>> {
    let txid = tx
        .id()
        .map_err(|e| WalletError::Internal(format!("Failed to compute txid: {e}")))?;
    let beef = build_beef(tx, input_beef)?;
    serialize_beef_atomic(&beef, &txid)
}

/// Populate `dcr.input_beef` with BEEF proof data for ALL inputs.
///
/// Without this, the outgoing BEEF won't include source tx proofs and
/// recipients/miners will reject it during SPV verification.
///
/// Covers every input regardless of `providedBy` — a caller-named input
/// (`providedBy: you`) spending a wallet-known output (e.g. a minted token
/// spent by outpoint) needs its ancestor chain exactly as storage-allocated
/// change does; gating on `providedBy == storage` was the rust-mpc#352
/// defect (returned Atomic BEEF missing the caller-named input's parent,
/// violating the BRC-95 closure). Fail closed: an input whose ancestry is
/// neither already in the assembled BEEF nor producible from storage is an
/// error naming the txid — never a silently partial BEEF.
///
/// Also merges any stored `inputBEEF` from source transactions (which may
/// contain the original sender's BEEF chain, needed for full verification
/// when our UTXOs came from received payments).
pub(crate) async fn merge_input_beef_signer(
    storage: &WalletStorageManager,
    auth: &str,
    dcr: &mut crate::storage::action_types::StorageCreateActionResult,
) -> WalletResult<()> {
    use crate::storage::beef::{get_valid_beef_for_txid_for_user, TrustSelf};
    use bsv::transaction::beef::{Beef, BEEF_V2};
    use std::collections::HashSet;

    let active = match storage.active() {
        Some(a) => a.clone(),
        None => return Ok(()),
    };

    let user = active.find_user_by_identity_key(auth).await?;

    let mut beef = Beef::new(BEEF_V2);

    // Merge the base input_beef from storage — this is the foundation.
    if let Some(ref ib) = dcr.input_beef {
        if !ib.is_empty() {
            beef.merge_beef_from_binary(ib).map_err(|e| {
                WalletError::Internal(format!(
                    "Failed to merge base input BEEF ({} bytes): {e}",
                    ib.len()
                ))
            })?;
        }
    }

    // Merge BEEF for every input not already represented in the assembled
    // BEEF (the caller's inputBEEF is the base, merged above). TrustSelf::No:
    // the walk must produce full raw txs + proofs, never trust-elided
    // txid-only entries (#326 posture). Strictly scoped to `user.user_id` so
    // unmined transactions of other tenants are never hydrated.
    let mut known_txids: HashSet<String> = HashSet::new();
    for input in &dcr.inputs {
        let txid = &input.source_txid;
        if !txid.is_empty() && beef.find_txid(txid).is_none() {
            let user_id = user.as_ref().map(|u| u.user_id).ok_or_else(|| {
                WalletError::Unauthorized(format!(
                    "Cannot hydrate BEEF for input {txid}: authenticated user not found"
                ))
            })?;
            let tx_beef_bytes = get_valid_beef_for_txid_for_user(
                &*active,
                user_id,
                txid,
                TrustSelf::No,
                &known_txids,
            )
            .await
            .map_err(|e| {
                WalletError::Internal(format!("Failed to fetch BEEF for input {txid}: {e}"))
            })?
            .ok_or_else(|| {
                WalletError::Internal(format!(
                    "No BEEF ancestry available for input {txid}: not in the provided \
                         inputBEEF and storage cannot produce its transaction (fail closed \
                         rather than return a partial BEEF)"
                ))
            })?;

            beef.merge_beef_from_binary(&tx_beef_bytes).map_err(|e| {
                WalletError::Internal(format!("Failed to merge BEEF for input {txid}: {e}"))
            })?;

            known_txids.insert(txid.clone());
        }
    }

    // Merge any stored inputBEEF from source transactions belonging to THIS user.
    // F-16: Scope strictly by `user_id` so multi-tenant storage never merges another
    // user's transaction records when two users reference the same source txid.
    if let Some(user) = user {
        for input in &dcr.inputs {
            if !input.source_txid.is_empty() {
                let txs = active
                    .find_transactions(&crate::storage::find_args::FindTransactionsArgs {
                        partial: crate::storage::find_args::TransactionPartial {
                            user_id: Some(user.user_id),
                            txid: Some(input.source_txid.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| {
                        WalletError::Internal(format!(
                            "Failed to look up source tx {}: {e}",
                            input.source_txid
                        ))
                    })?;

                for tx_rec in &txs {
                    if let Some(ref ib) = tx_rec.input_beef {
                        if !ib.is_empty() {
                            beef.merge_beef_from_binary(ib).map_err(|e| {
                                WalletError::Internal(format!(
                                    "Failed to merge stored inputBEEF for {}: {e}",
                                    input.source_txid
                                ))
                            })?;
                        }
                    }
                }
            }
        }
    }

    // Serialize back
    if beef.txs.is_empty() {
        dcr.input_beef = None;
    } else {
        let mut buf = Vec::new();
        beef.to_binary(&mut buf).map_err(|e| {
            WalletError::Internal(format!(
                "Failed to serialize merged BEEF ({} txs): {e}",
                beef.txs.len()
            ))
        })?;
        dcr.input_beef = Some(buf);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use bsv::wallet::types::BooleanDefaultFalse;

    mod build_beef_ancestry {
        use crate::signer::methods::create_action::{build_beef, serialize_beef_atomic};
        use bsv::script::locking_script::LockingScript;
        use bsv::transaction::transaction::Transaction;
        use bsv::transaction::transaction_input::TransactionInput;
        use bsv::transaction::transaction_output::TransactionOutput;
        use bsv::transaction::Beef;

        fn simple_tx(satoshis: u64) -> Transaction {
            let mut tx = Transaction::new();
            tx.add_output(TransactionOutput {
                satoshis: Some(satoshis),
                locking_script: LockingScript::from_binary(&[0x51]),
                change: false,
            })
            .expect("test output has a value");
            tx
        }

        fn spend_of(parent: &Transaction, carry_source: bool) -> Transaction {
            let mut tx = Transaction::new();
            tx.inputs.push(TransactionInput {
                source_transaction: carry_source.then(|| Box::new(parent.clone())),
                source_txid: Some(parent.id().unwrap()),
                source_output_index: 0,
                unlocking_script: Some(
                    bsv::script::unlocking_script::UnlockingScript::from_binary(&[0x51]),
                ),
                sequence: 0xffffffff,
            });
            tx.add_output(TransactionOutput {
                satoshis: Some(1),
                locking_script: LockingScript::from_binary(&[0x51]),
                change: false,
            })
            .expect("test output has a value");
            tx
        }

        /// A source_transaction carried on the input must be merged into the
        /// BEEF (the TS mergeTransaction recursion), grandparents included.
        #[test]
        fn merges_carried_source_transaction_graph() {
            let grandparent = simple_tx(3);
            let mut parent = spend_of(&grandparent, true);
            parent.outputs[0].satoshis = Some(2);
            let child = spend_of(&parent, true);

            let beef = build_beef(&child, &None).expect("build_beef");
            for tx in [&grandparent, &parent, &child] {
                let txid = tx.id().unwrap();
                let btx = beef
                    .find_txid(&txid)
                    .unwrap_or_else(|| panic!("{txid} missing from beef"));
                assert!(!btx.is_txid_only(), "{txid} must be a full transaction");
            }

            // And the atomic serialization keeps the whole closure.
            let atomic = serialize_beef_atomic(&beef, &child.id().unwrap()).unwrap();
            let mut cursor = std::io::Cursor::new(&atomic);
            let parsed = Beef::from_binary(&mut cursor).unwrap();
            assert!(parsed.find_txid(&grandparent.id().unwrap()).is_some());
            assert!(parsed.find_txid(&parent.id().unwrap()).is_some());
        }

        /// An input whose source is neither in the BEEF nor carried on the
        /// input fails closed, naming the txid.
        #[test]
        fn missing_ancestry_errors_naming_the_txid() {
            let parent = simple_tx(2);
            let child = spend_of(&parent, false);
            let parent_txid = parent.id().unwrap();

            let err = build_beef(&child, &None).expect_err("must fail closed");
            assert!(
                err.to_string().contains(&parent_txid),
                "error must name the missing txid, got: {err}"
            );
        }

        /// The synthetic output-padded source stubs that
        /// complete_signed_transaction fabricates (whose computed txid does
        /// not match the input's source_txid) must not be merged — and since
        /// they cannot satisfy the closure, the build fails closed.
        #[test]
        fn synthetic_source_stub_is_not_merged() {
            let parent = simple_tx(2);
            let mut child = spend_of(&parent, false);
            // Fabricate the stub the signer builds: right output shape,
            // wrong txid.
            let mut stub = Transaction::new();
            stub.add_output(TransactionOutput {
                satoshis: Some(2),
                locking_script: LockingScript::from_binary(&[0x51]),
                change: false,
            })
            .expect("stub output has a value");
            stub.add_output(TransactionOutput {
                satoshis: Some(0),
                locking_script: LockingScript::from_binary(&[]),
                change: false,
            })
            .expect("stub padding output has a value");
            child.inputs[0].source_transaction = Some(Box::new(stub.clone()));
            let parent_txid = parent.id().unwrap();
            assert_ne!(stub.id().unwrap(), parent_txid);

            let err = build_beef(&child, &None).expect_err("stub must not satisfy closure");
            assert!(
                err.to_string().contains(&parent_txid),
                "error must name the real missing txid, got: {err}"
            );
        }

        /// Sources already present in the input BEEF are not re-merged and
        /// do not require a carried source_transaction.
        #[test]
        fn source_in_input_beef_is_sufficient() {
            let parent = simple_tx(2);
            let child = spend_of(&parent, false);

            let mut input_beef = Beef::new(bsv::transaction::beef::BEEF_V1);
            let mut parent_bytes = Vec::new();
            parent.to_binary(&mut parent_bytes).unwrap();
            input_beef.merge_raw_tx(&parent_bytes, None).unwrap();
            let mut ib_bytes = Vec::new();
            input_beef.to_binary(&mut ib_bytes).unwrap();

            let beef = build_beef(&child, &Some(ib_bytes)).expect("build_beef");
            assert!(beef.find_txid(&parent.id().unwrap()).is_some());
            assert!(beef.find_txid(&child.id().unwrap()).is_some());
        }
    }

    #[test]
    fn test_return_txid_only_controls_tx_field() {
        let return_txid_only = BooleanDefaultFalse(Some(true));
        let beef_bytes = vec![1, 2, 3];
        let tx: Option<Vec<u8>> = if return_txid_only.0.unwrap_or(false) {
            None
        } else {
            Some(beef_bytes.clone())
        };
        assert!(tx.is_none());

        let return_txid_only = BooleanDefaultFalse(Some(false));
        let tx: Option<Vec<u8>> = if return_txid_only.0.unwrap_or(false) {
            None
        } else {
            Some(beef_bytes.clone())
        };
        assert!(tx.is_some());

        // Default (None) should behave as false — tx is included
        let return_txid_only = BooleanDefaultFalse(None);
        let tx: Option<Vec<u8>> = if return_txid_only.0.unwrap_or(false) {
            None
        } else {
            Some(beef_bytes)
        };
        assert!(tx.is_some());
    }

    #[test]
    fn test_send_with_conditional() {
        let send_with_txids = vec!["aabb".to_string(), "ccdd".to_string()];

        let is_send_with = true;
        let result: Vec<String> = if is_send_with {
            send_with_txids.clone()
        } else {
            vec![]
        };
        assert_eq!(result.len(), 2);

        let is_send_with = false;
        let result: Vec<String> = if is_send_with {
            send_with_txids
        } else {
            vec![]
        };
        assert!(result.is_empty());
    }
}

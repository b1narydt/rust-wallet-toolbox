//! Storage internalizeAction implementation.
//!
//! Takes ownership of outputs from an external transaction by parsing
//! AtomicBEEF, validating merkle proofs, and mapping outputs to baskets.
//! Supports both wallet-payment and basket-insertion protocols.
//! Ported from wallet-toolbox/src/storage/methods/internalizeAction.ts.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use chrono::Utc;

use bsv::transaction::chain_tracker::ChainTracker;
use bsv::transaction::Beef;
use bsv::wallet::interfaces::InternalizeOutput;

use base64::Engine as _;
use rand::RngCore;

use crate::error::{WalletError, WalletResult};
use crate::services::traits::WalletServices;
use crate::status::TransactionStatus;
use crate::storage::action_types::{StorageInternalizeActionArgs, StorageInternalizeActionResult};
use crate::storage::find_args::{
    FindOutputsArgs, FindProvenTxReqsArgs, FindProvenTxsArgs, FindTransactionsArgs, OutputPartial,
    Paged, ProvenTxPartial, ProvenTxReqPartial, TransactionPartial,
};
use crate::storage::traits::reader_writer::StorageReaderWriter;
use crate::storage::{verify_one_or_none, TrxToken};
use crate::tables::{Output, ProvenTx, Transaction};
use crate::types::StorageProvidedBy;

/// Generate `n` cryptographically random bytes encoded as standard base64.
fn random_bytes_base64(n: usize) -> String {
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::STANDARD.encode(&buf)
}

/// Extract the block leaf index (`offset`) of `txid` from level 0 of a `MerklePath`.
fn merkle_path_leaf_index(bump: &bsv::transaction::merkle_path::MerklePath, txid: &str) -> i32 {
    bump.path
        .first()
        .and_then(|leaves| {
            leaves
                .iter()
                .find(|leaf| leaf.hash.as_deref() == Some(txid))
                .map(|leaf| leaf.offset as i32)
        })
        .unwrap_or(0)
}

/// Hydrate BRC-96 `txid-only` ancestor entries in `ab` from local storage (`proven_txs`
/// and the user's `transactions`) before full SPV verification.
///
/// Bounded to 16 rounds so multi-hop unmined chains resolve while preventing cycles.
/// Any `txid-only` entry not found in storage remains `txid-only` so `verify_atomic_beef`
/// still fails closed.
async fn hydrate_ancestry_from_storage<S: StorageReaderWriter + ?Sized>(
    storage: &S,
    user_id: i64,
    ab: &mut Beef,
    trx: Option<&TrxToken>,
) -> WalletResult<()> {
    const MAX_ROUNDS: usize = 16;
    let mut attempted: HashSet<String> = HashSet::new();

    for _ in 0..MAX_ROUNDS {
        let txid_only: Vec<String> = ab
            .txs
            .iter()
            .filter(|t| t.tx.is_none() && !attempted.contains(&t.txid))
            .map(|t| t.txid.clone())
            .collect();
        if txid_only.is_empty() {
            break;
        }

        let mut hydrated_any = false;
        for anc_txid in txid_only {
            attempted.insert(anc_txid.clone());

            // 1. Check proven_txs first (complete raw tx + merkle proof).
            let proven = verify_one_or_none(
                storage
                    .find_proven_txs(
                        &FindProvenTxsArgs {
                            partial: ProvenTxPartial {
                                txid: Some(anc_txid.clone()),
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        trx,
                    )
                    .await?,
            )?;
            if let Some(ptx) = proven {
                if !ptx.raw_tx.is_empty() && !ptx.merkle_path.is_empty() {
                    let mut mp_cursor = Cursor::new(&ptx.merkle_path);
                    if let Ok(mp) =
                        bsv::transaction::merkle_path::MerklePath::from_binary(&mut mp_cursor)
                    {
                        if let Ok(bump_idx) = ab.merge_bump(&mp) {
                            if ab.merge_raw_tx(&ptx.raw_tx, Some(bump_idx)).is_ok() {
                                hydrated_any = true;
                                continue;
                            }
                        }
                    }
                }
            }

            // 2. Fallback: check user's transactions table (raw_tx + stored input_beef).
            let txs = storage
                .find_transactions(
                    &FindTransactionsArgs {
                        partial: TransactionPartial {
                            user_id: Some(user_id),
                            txid: Some(anc_txid.clone()),
                            ..Default::default()
                        },
                        no_raw_tx: false,
                        ..Default::default()
                    },
                    trx,
                )
                .await?;
            if let Some(tx_row) = txs.into_iter().next() {
                if let Some(ref ib) = tx_row.input_beef {
                    if !ib.is_empty() {
                        let _ = ab.merge_beef_from_binary(ib);
                    }
                }
                if let Some(ref raw) = tx_row.raw_tx {
                    if !raw.is_empty() && ab.merge_raw_tx(raw, None).is_ok() {
                        hydrated_any = true;
                    }
                }
            }
        }

        if !hydrated_any {
            break;
        }
    }

    Ok(())
}

/// Merge a `transaction_id` into a `ProvenTxReq.notify` JSON payload (set-union on `transactionIds`).
fn merge_notify_transaction_id(existing_notify: &str, transaction_id: i64) -> String {
    let mut notify: serde_json::Value = serde_json::from_str::<serde_json::Value>(existing_notify)
        .ok()
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({ "transactionIds": [] }));
    let obj = notify.as_object_mut().expect("notify is object");
    let ids = obj
        .entry("transactionIds")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut();
    if let Some(arr) = ids {
        let target = serde_json::json!(transaction_id);
        if !arr.contains(&target) {
            arr.push(target);
        }
    }
    notify.to_string()
}

/// Append a note to a `ProvenTxReq.history` JSON object, normalizing legacy JSON arrays.
fn append_history_note(existing_history: &str, note: serde_json::Value) -> String {
    let mut history: serde_json::Value = match serde_json::from_str(existing_history) {
        Ok(serde_json::Value::Object(map)) => serde_json::Value::Object(map),
        Ok(serde_json::Value::Array(arr)) => serde_json::json!({ "notes": arr }),
        _ => serde_json::json!({ "notes": [] }),
    };
    if let Some(obj) = history.as_object_mut() {
        let notes = obj.entry("notes").or_insert_with(|| serde_json::json!([]));
        if !notes.is_array() {
            *notes = serde_json::json!([]);
        }
        if let Some(arr) = notes.as_array_mut() {
            arr.push(note);
        }
    }
    history.to_string()
}

/// Internalize outputs from an external transaction.
///
/// Parses AtomicBEEF, hydrates any BRC-96 txid-only ancestors known to storage,
/// validates merkle proofs via chain tracker, creates/merges Transaction, Output,
/// ProvenTx, and ProvenTxReq records, and handles both wallet-payment and
/// basket-insertion protocols.
pub async fn storage_internalize_action<S: StorageReaderWriter + ?Sized>(
    storage: &S,
    services: &dyn WalletServices,
    user_id: i64,
    args: &StorageInternalizeActionArgs,
    trx: Option<&TrxToken>,
) -> WalletResult<StorageInternalizeActionResult> {
    // Parse AtomicBEEF
    let mut cursor = Cursor::new(&args.tx);
    let mut ab = Beef::from_binary(&mut cursor).map_err(|e| WalletError::InvalidParameter {
        parameter: "tx".to_string(),
        must_be: format!("valid AtomicBEEF: {e}"),
    })?;

    // Hydrate any BRC-96 txid-only ancestors from local storage before verification (#68).
    hydrate_ancestry_from_storage(storage, user_id, &mut ab, trx).await?;

    // Full structural + SPV verification of the whole AtomicBEEF before any
    // output is taken into custody — the parity counterpart of TS
    // internalizeAction's `ab.verify(chainTracker, false)`. Fail closed.
    let chain_tracker = services.get_chain_tracker().await?;
    verify_atomic_beef(&ab, chain_tracker.as_ref()).await?;

    // TS requires `ab.atomicTxid`; the AtomicBEEF must name its subject tx.
    let txid = ab
        .atomic_txid
        .as_ref()
        .cloned()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| WalletError::InvalidParameter {
            parameter: "tx".to_string(),
            must_be: "a valid AtomicBEEF with an identified atomic txid".to_string(),
        })?;

    // Find the main transaction in the BEEF
    let beef_tx =
        ab.txs
            .iter()
            .find(|t| t.txid == txid)
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: "tx".to_string(),
                must_be: format!("valid AtomicBEEF containing transaction {txid}"),
            })?;

    let tx = beef_tx.tx.as_ref().ok_or_else(|| {
        WalletError::Internal(format!("BEEF transaction {txid} has no raw tx data"))
    })?;

    let num_outputs = tx.outputs.len();
    if num_outputs == 0 && !args.outputs.is_empty() {
        return Err(WalletError::InvalidParameter {
            parameter: "outputIndex".to_string(),
            must_be: "a valid output index (transaction has no outputs)".to_string(),
        });
    }

    // Validate output indices before any storage mutation. One output may be
    // internalized exactly once; duplicate requests must be a caller error,
    // not a partial insert followed by a database constraint failure.
    let mut output_indexes = HashSet::with_capacity(args.outputs.len());
    for out_spec in &args.outputs {
        let oi = output_index_of(out_spec);
        if oi as usize >= num_outputs {
            return Err(WalletError::InvalidParameter {
                parameter: "outputIndex".to_string(),
                must_be: format!("a valid output index in range 0 to {}", num_outputs - 1),
            });
        }
        if !output_indexes.insert(oi) {
            return Err(WalletError::InvalidParameter {
                parameter: "outputs".to_string(),
                must_be: "unique outputIndex values".to_string(),
            });
        }
    }

    // Check if this transaction already exists in storage (merge case)
    let find_tx_args = FindTransactionsArgs {
        partial: TransactionPartial {
            user_id: Some(user_id),
            txid: Some(txid.clone()),
            ..Default::default()
        },
        ..Default::default()
    };
    let existing_tx = verify_one_or_none(storage.find_transactions(&find_tx_args, trx).await?)?;
    let is_merge = existing_tx.is_some();

    if let Some(ref etx) = existing_tx {
        if etx.status != TransactionStatus::Completed
            && etx.status != TransactionStatus::Unproven
            && etx.status != TransactionStatus::Nosend
        {
            return Err(WalletError::InvalidParameter {
                parameter: "tx".to_string(),
                must_be: format!(
                    "target transaction of internalizeAction has valid status, got {}",
                    etx.status
                ),
            });
        }
    }

    // Resolve any locally known block hashes by height without issuing network
    // requests (matches TS internalizeAction offline verification invariant).
    let mut block_hashes: HashMap<u32, String> = HashMap::new();
    for bump in &ab.bumps {
        let height = bump.block_height;
        if let Entry::Vacant(entry) = block_hashes.entry(height) {
            let local_hash = storage
                .find_proven_txs(
                    &FindProvenTxsArgs {
                        partial: ProvenTxPartial {
                            height: Some(height as i32),
                            ..Default::default()
                        },
                        paged: Some(Paged {
                            limit: 1,
                            offset: 0,
                        }),
                        ..Default::default()
                    },
                    trx,
                )
                .await
                .ok()
                .and_then(|rows| {
                    rows.into_iter()
                        .map(|r| r.block_hash)
                        .find(|h| !h.is_empty())
                })
                .unwrap_or_default();
            entry.insert(local_hash);
        }
    }

    // Serialize the hydrated BEEF once for storage on Transaction / ProvenTxReq.
    let hydrated_beef_bytes: Vec<u8> = {
        let mut buf = Vec::new();
        if ab.to_binary_atomic(&txid).map(|b| buf = b).is_err() {
            let _ = ab.to_binary(&mut buf);
        }
        if buf.is_empty() {
            args.tx.clone()
        } else {
            buf
        }
    };

    // Get or create the default basket
    let default_basket = storage
        .find_or_insert_output_basket(user_id, "default", trx)
        .await?;

    // Calculate net satoshis change
    let mut satoshis: i64 = 0;

    // Pre-calculate satoshis for each output spec
    for out_spec in &args.outputs {
        let oi = output_index_of(out_spec);
        let txo = &tx.outputs[oi as usize];
        let output_satoshis = txo.satoshis.unwrap_or(0) as i64;

        match out_spec {
            InternalizeOutput::WalletPayment { .. } => {
                if is_merge {
                    let find_out = FindOutputsArgs {
                        partial: OutputPartial {
                            user_id: Some(user_id),
                            txid: Some(txid.clone()),
                            vout: Some(oi as i32),
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    let eo = verify_one_or_none(storage.find_outputs(&find_out, trx).await?)?;
                    if let Some(ref existing_output) = eo {
                        if existing_output.basket_id == Some(default_basket.basket_id) {
                            // Ignore existing change output
                        } else {
                            satoshis += output_satoshis;
                        }
                    } else {
                        satoshis += output_satoshis;
                    }
                } else {
                    satoshis += output_satoshis;
                }
            }
            InternalizeOutput::BasketInsertion { .. } => {
                if is_merge {
                    let find_out = FindOutputsArgs {
                        partial: OutputPartial {
                            user_id: Some(user_id),
                            txid: Some(txid.clone()),
                            vout: Some(oi as i32),
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    let eo = verify_one_or_none(storage.find_outputs(&find_out, trx).await?)?;
                    if let Some(ref existing_output) = eo {
                        if existing_output.basket_id == Some(default_basket.basket_id) {
                            satoshis -= output_satoshis;
                        }
                    }
                }
            }
        }
    }

    // Check if the BEEF includes a merkle proof for the main transaction
    let has_proof = beef_tx.has_proof();

    let tx_status = if has_proof {
        TransactionStatus::Completed
    } else {
        TransactionStatus::Unproven
    };

    // Reuse caller transaction if provided; otherwise open one and rollback on error.
    let owned_trx = if trx.is_none() {
        Some(storage.begin_transaction().await?)
    } else {
        None
    };
    let active_trx = trx.or(owned_trx.as_ref());

    let work_result: WalletResult<()> = async {
        // Store ALL proven ancestor transactions from the BEEF into proven_txs table.
        // This ensures get_valid_beef_for_txid can later reconstruct BEEF for any
        // transaction that spends outputs from these ancestors.
        let now_for_proven = Utc::now().naive_utc();
        for btx in &ab.txs {
            if let Some(bump_idx) = btx.bump_index {
                if let Some(bump) = ab.bumps.get(bump_idx) {
                    if let Some(ref bsv_tx) = btx.tx {
                        let ancestor_txid = &btx.txid;
                        let merkle_root =
                            bump.compute_root(Some(ancestor_txid)).unwrap_or_default();

                        let raw_tx_bytes = bsv_tx.to_bytes().unwrap_or_default();
                        let mut bump_bytes = Vec::new();
                        let _ = bump.to_binary(&mut bump_bytes);

                        // Check if ProvenTx already exists
                        let find_proven = FindProvenTxsArgs {
                            partial: ProvenTxPartial {
                                txid: Some(ancestor_txid.clone()),
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                        let existing = verify_one_or_none(
                            storage.find_proven_txs(&find_proven, active_trx).await?,
                        )?;

                        if existing.is_none() && !raw_tx_bytes.is_empty() && !bump_bytes.is_empty()
                        {
                            let leaf_index = merkle_path_leaf_index(bump, ancestor_txid);
                            let block_hash = block_hashes
                                .get(&bump.block_height)
                                .cloned()
                                .unwrap_or_default();
                            let new_proven = ProvenTx {
                                created_at: now_for_proven,
                                updated_at: now_for_proven,
                                proven_tx_id: 0,
                                txid: ancestor_txid.clone(),
                                height: bump.block_height as i32,
                                index: leaf_index,
                                merkle_path: bump_bytes,
                                raw_tx: raw_tx_bytes,
                                block_hash,
                                merkle_root,
                            };
                            storage.insert_proven_tx(&new_proven, active_trx).await?;
                        }
                    }
                }
            }
        }

        // Create or find ProvenTx for the MAIN transaction if it has proof
        let mut proven_tx_id: Option<i64> = None;
        if has_proof {
            if let Some(bump_idx) = beef_tx.bump_index {
                if let Some(bump) = ab.bumps.get(bump_idx) {
                    let merkle_root = bump.compute_root(Some(&txid)).map_err(|e| {
                        WalletError::Internal(format!("Failed to compute merkle root: {e}"))
                    })?;

                    let now = Utc::now().naive_utc();
                    let raw_tx_bytes = tx.to_bytes().unwrap_or_default();

                    let mut bump_bytes = Vec::new();
                    bump.to_binary(&mut bump_bytes).map_err(|e| {
                        WalletError::Internal(format!("Failed to serialize merkle path: {e}"))
                    })?;

                    // Check if ProvenTx already exists (may have been inserted above)
                    let find_proven = FindProvenTxsArgs {
                        partial: ProvenTxPartial {
                            txid: Some(txid.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    let existing_proven = verify_one_or_none(
                        storage.find_proven_txs(&find_proven, active_trx).await?,
                    )?;

                    if let Some(ep) = existing_proven {
                        proven_tx_id = Some(ep.proven_tx_id);
                    } else {
                        let leaf_index = merkle_path_leaf_index(bump, &txid);
                        let block_hash = block_hashes
                            .get(&bump.block_height)
                            .cloned()
                            .unwrap_or_default();
                        let new_proven = ProvenTx {
                            created_at: now,
                            updated_at: now,
                            proven_tx_id: 0,
                            txid: txid.clone(),
                            height: bump.block_height as i32,
                            index: leaf_index,
                            merkle_path: bump_bytes,
                            raw_tx: raw_tx_bytes,
                            block_hash,
                            merkle_root,
                        };
                        let ptx_id = storage.insert_proven_tx(&new_proven, active_trx).await?;
                        proven_tx_id = Some(ptx_id);
                    }
                }
            }
        }

        // Create or update the Transaction record
        let transaction_id = if let Some(ref etx) = existing_tx {
            let tid = etx.transaction_id;
            let merged_status = if etx.status == TransactionStatus::Completed || has_proof {
                TransactionStatus::Completed
            } else {
                etx.status.clone()
            };
            let merged_proven_tx_id = proven_tx_id.or(etx.proven_tx_id);
            let merged_satoshis = etx.satoshis + satoshis;
            if satoshis != 0
                || merged_status != etx.status
                || merged_proven_tx_id != etx.proven_tx_id
            {
                let update = TransactionPartial {
                    status: Some(merged_status),
                    satoshis: Some(merged_satoshis),
                    proven_tx_id: merged_proven_tx_id,
                    ..Default::default()
                };
                storage.update_transaction(tid, &update, active_trx).await?;
            }
            tid
        } else {
            let now = Utc::now().naive_utc();
            // Store raw_tx so get_valid_beef_for_txid can build BEEF later
            // (needed by createAction's merge_input_beef for remote clients)
            let raw_tx_bytes = tx.to_bytes().unwrap_or_default();
            let beef_bytes = if hydrated_beef_bytes.is_empty() {
                None
            } else {
                Some(hydrated_beef_bytes.clone())
            };
            let new_tx = Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id,
                proven_tx_id,
                status: tx_status,
                // Per-user random 12-byte base64 reference (TS parity: randomBytesBase64(12))
                // so multiple tenants internalizing the same txid never collide on UNIQUE(reference).
                reference: random_bytes_base64(12),
                is_outgoing: false,
                satoshis,
                description: args.description.clone(),
                version: Some(tx.version as i32),
                lock_time: Some(i64::from(tx.lock_time)),
                txid: Some(txid.clone()),
                input_beef: beef_bytes,
                raw_tx: Some(raw_tx_bytes),
            };
            storage.insert_transaction(&new_tx, active_trx).await?
        };

        // Add deduplicated labels using Postgres-safe check-before-insert (no 25P02 poisoning).
        let mut seen_labels = HashSet::new();
        for label in &args.labels {
            if !seen_labels.insert(label.as_str()) {
                continue;
            }
            let tx_label = storage
                .find_or_insert_tx_label(user_id, label, active_trx)
                .await?;
            storage
                .find_or_insert_tx_label_map(transaction_id, tx_label.tx_label_id, active_trx)
                .await?;
        }

        // Process each output specification
        for out_spec in &args.outputs {
            let oi = output_index_of(out_spec);
            let txo = &tx.outputs[oi as usize];
            let vout = oi as i32;
            let output_satoshis = txo.satoshis.unwrap_or(0) as i64;
            let locking_script = txo.locking_script.to_binary();

            match out_spec {
                InternalizeOutput::WalletPayment {
                    output_index: _,
                    payment,
                } => {
                    let sender_key = Some(payment.sender_identity_key.to_der_hex());
                    // BRC-29/BRC-42 derivation params come in as raw bytes on the wire
                    // and MUST be stored as base64 text.
                    let prefix = Some(
                        base64::engine::general_purpose::STANDARD
                            .encode(&payment.derivation_prefix),
                    );
                    let suffix = Some(
                        base64::engine::general_purpose::STANDARD
                            .encode(&payment.derivation_suffix),
                    );

                    if is_merge {
                        let find_out = FindOutputsArgs {
                            partial: OutputPartial {
                                user_id: Some(user_id),
                                txid: Some(txid.clone()),
                                vout: Some(vout),
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                        let eo =
                            verify_one_or_none(storage.find_outputs(&find_out, active_trx).await?)?;

                        if let Some(existing_output) = eo {
                            if existing_output.basket_id == Some(default_basket.basket_id) {
                                continue; // No-op for existing change output
                            }
                            // Convert to change/wallet-payment output, preserving BRC-29 derivation params.
                            let update = OutputPartial {
                                basket_id: Some(default_basket.basket_id),
                                output_type: Some("P2PKH".to_string()),
                                change: Some(true),
                                spendable: Some(true),
                                provided_by: Some(StorageProvidedBy::Storage),
                                purpose: Some("change".to_string()),
                                sender_identity_key: sender_key.clone(),
                                derivation_prefix: prefix.clone(),
                                derivation_suffix: suffix.clone(),
                                ..Default::default()
                            };
                            storage
                                .update_output(existing_output.output_id, &update, active_trx)
                                .await?;
                        } else {
                            store_new_wallet_payment(
                                storage,
                                transaction_id,
                                user_id,
                                &txid,
                                vout,
                                output_satoshis,
                                &locking_script,
                                default_basket.basket_id,
                                sender_key.as_deref(),
                                prefix.as_deref(),
                                suffix.as_deref(),
                                active_trx,
                            )
                            .await?;
                        }
                    } else {
                        store_new_wallet_payment(
                            storage,
                            transaction_id,
                            user_id,
                            &txid,
                            vout,
                            output_satoshis,
                            &locking_script,
                            default_basket.basket_id,
                            sender_key.as_deref(),
                            prefix.as_deref(),
                            suffix.as_deref(),
                            active_trx,
                        )
                        .await?;
                    }
                }
                InternalizeOutput::BasketInsertion {
                    output_index: _,
                    insertion,
                } => {
                    let basket_name = if insertion.basket.is_empty() {
                        "default"
                    } else {
                        &insertion.basket
                    };
                    let basket = storage
                        .find_or_insert_output_basket(user_id, basket_name, active_trx)
                        .await?;

                    let output_id = if is_merge {
                        let find_out = FindOutputsArgs {
                            partial: OutputPartial {
                                user_id: Some(user_id),
                                txid: Some(txid.clone()),
                                vout: Some(vout),
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                        let eo =
                            verify_one_or_none(storage.find_outputs(&find_out, active_trx).await?)?;

                        if let Some(existing_output) = eo {
                            let update = OutputPartial {
                                basket_id: Some(basket.basket_id),
                                output_type: Some("custom".to_string()),
                                change: Some(false),
                                spendable: Some(true),
                                provided_by: Some(StorageProvidedBy::You),
                                purpose: Some(String::new()),
                                custom_instructions: insertion.custom_instructions.clone(),
                                ..Default::default()
                            };
                            storage
                                .update_output(existing_output.output_id, &update, active_trx)
                                .await?;
                            existing_output.output_id
                        } else {
                            store_new_basket_insertion(
                                storage,
                                transaction_id,
                                user_id,
                                &txid,
                                vout,
                                output_satoshis,
                                &locking_script,
                                basket.basket_id,
                                insertion.custom_instructions.as_deref(),
                                active_trx,
                            )
                            .await?
                        }
                    } else {
                        store_new_basket_insertion(
                            storage,
                            transaction_id,
                            user_id,
                            &txid,
                            vout,
                            output_satoshis,
                            &locking_script,
                            basket.basket_id,
                            insertion.custom_instructions.as_deref(),
                            active_trx,
                        )
                        .await?
                    };

                    // Add deduplicated tags using Postgres-safe check-before-insert.
                    let mut seen_tags = HashSet::new();
                    for tag in &insertion.tags {
                        if !seen_tags.insert(tag.as_str()) {
                            continue;
                        }
                        let output_tag = storage
                            .find_or_insert_output_tag(user_id, tag, active_trx)
                            .await?;
                        storage
                            .find_or_insert_output_tag_map(
                                output_id,
                                output_tag.output_tag_id,
                                active_trx,
                            )
                            .await?;
                    }
                }
            }
        }

        // Create or merge ProvenTxReq when no proof exists (for monitor to collect proof later).
        // Checking by txid handles both single-user merges and multi-tenant shared txids
        // without hitting UNIQUE(txid) constraint failures.
        if !has_proof {
            let existing_req = verify_one_or_none(
                storage
                    .find_proven_tx_reqs(
                        &FindProvenTxReqsArgs {
                            partial: ProvenTxReqPartial {
                                txid: Some(txid.clone()),
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        active_trx,
                    )
                    .await?,
            )?;
            let note = serde_json::json!({
                "what": "internalizeAction",
                "userId": user_id,
                "when": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            });
            if let Some(req) = existing_req {
                let merged_notify = merge_notify_transaction_id(&req.notify, transaction_id);
                let merged_history = append_history_note(&req.history, note);
                storage
                    .update_proven_tx_req(
                        req.proven_tx_req_id,
                        &ProvenTxReqPartial {
                            notify: Some(merged_notify),
                            history: Some(merged_history),
                            ..Default::default()
                        },
                        active_trx,
                    )
                    .await?;
            } else {
                let now = Utc::now().naive_utc();
                let raw_tx_bytes = tx.to_bytes().unwrap_or_default();
                let notify = serde_json::json!({
                    "transactionIds": [transaction_id]
                });
                let new_req = crate::tables::ProvenTxReq {
                    created_at: now,
                    updated_at: now,
                    proven_tx_req_id: 0,
                    proven_tx_id: None,
                    status: crate::status::ProvenTxReqStatus::Unmined,
                    attempts: 0,
                    notified: false,
                    txid: txid.clone(),
                    batch: None,
                    history: serde_json::json!({ "notes": [note] }).to_string(),
                    notify: serde_json::to_string(&notify).unwrap_or_default(),
                    raw_tx: raw_tx_bytes,
                    input_beef: Some(hydrated_beef_bytes.clone()),
                };
                storage.insert_proven_tx_req(&new_req, active_trx).await?;
            }
        }

        Ok(())
    }
    .await;

    if let Err(err) = work_result {
        if let Some(t) = owned_trx {
            let _ = storage.rollback_transaction(t).await;
        }
        return Err(err);
    }

    if let Some(t) = owned_trx {
        storage.commit_transaction(t).await?;
    }

    Ok(StorageInternalizeActionResult {
        accepted: true,
        is_merge,
        txid,
        satoshis,
        send_with_results: None,
        not_delayed_results: None,
    })
}

/// Full structural + SPV verification of an AtomicBEEF, mirroring the
/// TypeScript `Beef.verify(chainTracker, allowTxidOnly = false)` that
/// wallet-toolbox's `internalizeAction` runs before accepting a transaction.
///
/// A BEEF is accepted only if EVERY transaction is either:
///   * proven by a merkle bump whose txid is a leaf of that bump and whose
///     computed root the chain tracker confirms for the bump's block height, or
///   * an unproven raw transaction whose every input txid chains (transitively)
///     to a proven ancestor already present in the BEEF.
///
/// Rejected (fail closed):
///   * `txid-only` transactions — internalize passes `allowTxidOnly = false`.
///   * unproven transactions with a dangling input (source txid not in the BEEF).
///   * a transaction that names a bump index it is not actually a leaf of.
///   * bumps whose leaves disagree on the merkle root for a block height.
///   * any collected merkle root the chain tracker rejects.
async fn verify_atomic_beef(ab: &Beef, chain_tracker: &dyn ChainTracker) -> WalletResult<()> {
    // Every rejection is an InvalidParameter on `tx` (the AtomicBEEF the
    // caller handed in), but each failure mode names exactly what is wrong
    // and which txid/bump/height offends — a bare "not a valid AtomicBEEF"
    // gave an integrator nothing to fix.
    let invalid = |why: String| WalletError::InvalidParameter {
        parameter: "tx".to_string(),
        must_be: format!("a valid AtomicBEEF: {why}"),
    };

    // Txids whose validity has been established. Seeded with bump-proven txids.
    let mut valid_txids: HashSet<String> = HashSet::new();
    // Collected merkle roots per block height, to confirm against the tracker.
    let mut roots: HashMap<u32, String> = HashMap::new();

    // (0) No duplicate txids: two entries for one txid make which-copy-wins
    //     parser-dependent, so a verifier must reject rather than choose.
    let mut seen_txids: HashSet<&str> = HashSet::new();
    for btx in &ab.txs {
        if !seen_txids.insert(btx.txid.as_str()) {
            return Err(invalid(format!(
                "transaction {} appears more than once",
                btx.txid
            )));
        }
    }

    // (1) `txid-only` transactions are not permitted (allowTxidOnly = false).
    if let Some(btx) = ab.txs.iter().find(|btx| btx.is_txid_only()) {
        return Err(invalid(format!(
            "transaction {} is txid-only (internalize requires full transactions)",
            btx.txid
        )));
    }

    // (2) Record every txid proven by a bump leaf and confirm each bump's root
    //     is internally consistent for its block height.
    for (bump_idx, bump) in ab.bumps.iter().enumerate() {
        let Some(level0) = bump.path.first() else {
            continue;
        };
        for leaf in level0 {
            if !leaf.txid {
                continue;
            }
            let Some(hash) = leaf.hash.as_ref().filter(|h| !h.is_empty()) else {
                continue;
            };
            valid_txids.insert(hash.clone());
            let root = bump.compute_root(Some(hash)).map_err(|e| {
                WalletError::Internal(format!(
                    "Failed to compute merkle root of bump {bump_idx} (height {}) for txid {hash}: {e}",
                    bump.block_height
                ))
            })?;
            match roots.entry(bump.block_height) {
                Entry::Occupied(existing) => {
                    if existing.get() != &root {
                        return Err(invalid(format!(
                            "bumps disagree on the merkle root for height {}: {} vs {} (txid {hash})",
                            bump.block_height,
                            existing.get(),
                            root
                        )));
                    }
                }
                Entry::Vacant(slot) => {
                    slot.insert(root);
                }
            }
        }
    }

    // (3) Every transaction that claims a bump must actually be a leaf of it.
    for btx in &ab.txs {
        if let Some(bump_idx) = btx.bump_index {
            let bump = ab.bumps.get(bump_idx).ok_or_else(|| {
                invalid(format!(
                    "transaction {} names bump index {bump_idx}, but the BEEF carries only {} bumps",
                    btx.txid,
                    ab.bumps.len()
                ))
            })?;
            let proven = bump.path.first().is_some_and(|level0| {
                level0
                    .iter()
                    .any(|l| l.hash.as_deref() == Some(btx.txid.as_str()))
            });
            if !proven {
                return Err(invalid(format!(
                    "transaction {} names bump index {bump_idx} (height {}) but is not one of its leaves",
                    btx.txid, bump.block_height
                )));
            }
            valid_txids.insert(btx.txid.clone());
        }
    }

    // (4) Fixpoint over unproven transactions: a transaction becomes valid once
    //     all of its input txids are valid. Proven transactions have empty
    //     `input_txids` (see BeefTx) and are already valid from step (3).
    //     Iterate until no further progress, then require that every
    //     transaction reached validity — this rejects dangling inputs and
    //     dependency cycles.
    loop {
        let mut progressed = false;
        for btx in &ab.txs {
            if valid_txids.contains(&btx.txid) {
                continue;
            }
            if btx.input_txids.iter().all(|i| valid_txids.contains(i)) {
                valid_txids.insert(btx.txid.clone());
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    if let Some(btx) = ab.txs.iter().find(|btx| !valid_txids.contains(&btx.txid)) {
        let missing: Vec<&str> = btx
            .input_txids
            .iter()
            .filter(|i| !valid_txids.contains(*i))
            .map(|s| s.as_str())
            .collect();
        return Err(invalid(format!(
            "transaction {} does not chain to a proven ancestor (unresolved inputs: {})",
            btx.txid,
            missing.join(", ")
        )));
    }

    // (5) SPV: confirm every collected merkle root against the chain tracker.
    for (height, root) in &roots {
        let ok = chain_tracker
            .is_valid_root_for_height(root, *height)
            .await
            .map_err(|e| {
                WalletError::Internal(format!(
                    "Chain tracker error verifying root {root} at height {height}: {e}"
                ))
            })?;
        if !ok {
            return Err(invalid(format!(
                "chain tracker rejects merkle root {root} for height {height}"
            )));
        }
    }

    Ok(())
}

/// Extract the output_index from either variant of InternalizeOutput.
fn output_index_of(out: &InternalizeOutput) -> u32 {
    match out {
        InternalizeOutput::WalletPayment { output_index, .. } => *output_index,
        InternalizeOutput::BasketInsertion { output_index, .. } => *output_index,
    }
}

/// Create a new wallet payment output record.
// Each argument maps directly to a column of the `outputs` row being inserted;
// grouping them into a struct would just shadow the row shape without
// reducing coupling. Kept as-is for call-site clarity.
#[allow(clippy::too_many_arguments)]
async fn store_new_wallet_payment<S: StorageReaderWriter + ?Sized>(
    storage: &S,
    transaction_id: i64,
    user_id: i64,
    txid: &str,
    vout: i32,
    satoshis: i64,
    locking_script: &[u8],
    basket_id: i64,
    sender_identity_key: Option<&str>,
    derivation_prefix: Option<&str>,
    derivation_suffix: Option<&str>,
    trx: Option<&TrxToken>,
) -> WalletResult<i64> {
    let now = Utc::now().naive_utc();
    let output = Output {
        created_at: now,
        updated_at: now,
        output_id: 0,
        transaction_id,
        user_id,
        spendable: true,
        locking_script: Some(locking_script.to_vec()),
        vout,
        basket_id: Some(basket_id),
        satoshis,
        txid: Some(txid.to_string()),
        sender_identity_key: sender_identity_key.map(|s| s.to_string()),
        output_type: "P2PKH".to_string(),
        provided_by: StorageProvidedBy::Storage,
        purpose: "change".to_string(),
        derivation_prefix: derivation_prefix.map(|s| s.to_string()),
        derivation_suffix: derivation_suffix.map(|s| s.to_string()),
        change: true,
        spent_by: None,
        custom_instructions: None,
        output_description: Some(String::new()),
        spending_description: None,
        script_length: None,
        script_offset: None,
        sequence_number: None,
    };
    storage.insert_output(&output, trx).await
}

/// Create a new basket insertion output record.
// Each argument maps directly to a column of the `outputs` row being inserted;
// grouping them into a struct would just shadow the row shape without
// reducing coupling. Kept as-is for call-site clarity.
#[allow(clippy::too_many_arguments)]
async fn store_new_basket_insertion<S: StorageReaderWriter + ?Sized>(
    storage: &S,
    transaction_id: i64,
    user_id: i64,
    txid: &str,
    vout: i32,
    satoshis: i64,
    locking_script: &[u8],
    basket_id: i64,
    custom_instructions: Option<&str>,
    trx: Option<&TrxToken>,
) -> WalletResult<i64> {
    let now = Utc::now().naive_utc();
    let output = Output {
        created_at: now,
        updated_at: now,
        output_id: 0,
        transaction_id,
        user_id,
        spendable: true,
        locking_script: Some(locking_script.to_vec()),
        vout,
        basket_id: Some(basket_id),
        satoshis,
        txid: Some(txid.to_string()),
        output_type: "custom".to_string(),
        custom_instructions: custom_instructions.map(|s| s.to_string()),
        change: false,
        spent_by: None,
        output_description: Some(String::new()),
        spending_description: None,
        provided_by: StorageProvidedBy::You,
        purpose: String::new(),
        sender_identity_key: None,
        derivation_prefix: None,
        derivation_suffix: None,
        script_length: None,
        script_offset: None,
        sequence_number: None,
    };
    storage.insert_output(&output, trx).await
}

#[cfg(test)]
#[cfg(feature = "sqlite")]
mod tests {
    use super::*;
    use crate::services::types;
    use crate::storage::find_args::{
        FindOutputsArgs, FindProvenTxReqsArgs, FindTransactionsArgs, OutputPartial,
        ProvenTxReqPartial, TransactionPartial,
    };
    use crate::storage::sqlx_impl::SqliteStorage;
    use crate::storage::traits::provider::StorageProvider;
    use crate::storage::traits::reader::StorageReader;
    use crate::storage::traits::reader_writer::StorageReaderWriter;
    use crate::storage::StorageConfig;
    use crate::types::Chain;

    use async_trait::async_trait;
    use bsv::primitives::public_key::PublicKey;
    use bsv::script::LockingScript;
    use bsv::transaction::chain_tracker::ChainTracker;
    use bsv::transaction::error::TransactionError;
    use bsv::transaction::{Transaction as BsvTransaction, TransactionInput, TransactionOutput};
    use bsv::wallet::interfaces::{BasketInsertion, Payment};

    // Mock chain tracker that accepts all proofs
    struct MockChainTracker;

    #[async_trait]
    impl ChainTracker for MockChainTracker {
        async fn is_valid_root_for_height(
            &self,
            _root: &str,
            _height: u32,
        ) -> Result<bool, TransactionError> {
            Ok(true)
        }
    }

    // Mock WalletServices for testing
    struct MockWalletServices;

    #[async_trait]
    impl WalletServices for MockWalletServices {
        fn chain(&self) -> Chain {
            Chain::Test
        }

        async fn get_chain_tracker(&self) -> WalletResult<Box<dyn ChainTracker>> {
            Ok(Box::new(MockChainTracker))
        }

        async fn get_merkle_path(
            &self,
            _txid: &str,
            _use_next: bool,
        ) -> types::GetMerklePathResult {
            types::GetMerklePathResult {
                name: Some("mock".to_string()),
                merkle_path: None,
                header: None,
                error: None,
            }
        }

        async fn get_raw_tx(&self, txid: &str, _use_next: bool) -> types::GetRawTxResult {
            types::GetRawTxResult {
                txid: txid.to_string(),
                name: Some("mock".to_string()),
                raw_tx: None,
                error: None,
            }
        }

        async fn post_beef(&self, _beef: &[u8], _txids: &[String]) -> Vec<types::PostBeefResult> {
            vec![]
        }

        async fn get_utxo_status(
            &self,
            _output: &str,
            _output_format: Option<types::GetUtxoStatusOutputFormat>,
            _outpoint: Option<&str>,
            _use_next: bool,
        ) -> types::GetUtxoStatusResult {
            types::GetUtxoStatusResult {
                name: "mock".to_string(),
                status: "success".to_string(),
                error: None,
                is_utxo: Some(false),
                details: vec![],
            }
        }

        async fn get_status_for_txids(
            &self,
            _txids: &[String],
            _use_next: bool,
        ) -> types::GetStatusForTxidsResult {
            types::GetStatusForTxidsResult {
                name: "mock".to_string(),
                status: "success".to_string(),
                error: None,
                results: vec![],
            }
        }

        async fn get_script_hash_history(
            &self,
            _hash: &str,
            _use_next: bool,
        ) -> types::GetScriptHashHistoryResult {
            types::GetScriptHashHistoryResult {
                name: "mock".to_string(),
                status: "success".to_string(),
                error: None,
                history: vec![],
            }
        }

        async fn hash_to_header(&self, _hash: &str) -> WalletResult<types::BlockHeader> {
            Err(WalletError::NotImplemented("mock".to_string()))
        }

        async fn get_header_for_height(&self, _height: u32) -> WalletResult<Vec<u8>> {
            Ok(vec![0u8; 80])
        }

        async fn get_height(&self) -> WalletResult<u32> {
            Ok(100_000)
        }

        async fn n_lock_time_is_final(&self, _input: types::NLockTimeInput) -> WalletResult<bool> {
            Ok(true)
        }

        async fn get_bsv_exchange_rate(&self) -> WalletResult<types::BsvExchangeRate> {
            Ok(types::BsvExchangeRate::default())
        }

        async fn get_fiat_exchange_rate(
            &self,
            _currency: &str,
            _base: Option<&str>,
        ) -> WalletResult<f64> {
            Ok(1.0)
        }

        async fn get_fiat_exchange_rates(
            &self,
            _target_currencies: &[String],
        ) -> WalletResult<types::FiatExchangeRates> {
            Ok(types::FiatExchangeRates::default())
        }

        fn get_services_call_history(&self, _reset: bool) -> types::ServicesCallHistory {
            types::ServicesCallHistory { services: vec![] }
        }

        async fn get_beef_for_txid(&self, _txid: &str) -> WalletResult<Beef> {
            Err(WalletError::NotImplemented("mock".to_string()))
        }

        fn hash_output_script(&self, _script: &[u8]) -> String {
            String::new()
        }

        async fn is_utxo(
            &self,
            _locking_script: &[u8],
            _txid: &str,
            _vout: u32,
        ) -> WalletResult<bool> {
            Ok(false)
        }
    }

    /// Helper to set up storage for internalize tests.
    async fn setup_test_storage() -> (SqliteStorage, i64) {
        let config = StorageConfig {
            url: "sqlite::memory:".to_string(),
            ..Default::default()
        };
        let storage = SqliteStorage::new_sqlite(config, Chain::Test)
            .await
            .expect("create storage");
        storage.migrate_database().await.expect("migrate");
        storage.make_available().await.expect("make available");

        let (user, _) = storage
            .find_or_insert_user("test_identity_key", None)
            .await
            .expect("create user");

        let _ = storage
            .find_or_insert_output_basket(user.user_id, "default", None)
            .await
            .expect("create basket");

        (storage, user.user_id)
    }

    /// Build a *valid* AtomicBEEF whose subject transaction is unproven but
    /// chains to a proven ancestor, so it passes full BEEF verification while
    /// still exercising the not-yet-mined receive path (status `Unproven`, a
    /// `ProvenTxReq` is created). The BEEF contains:
    ///   * a proven parent transaction, included with a single-tx-block bump, and
    ///   * an unproven child (the atomic/subject tx) that spends the parent.
    ///
    /// Returns the serialized BEEF bytes and the child (subject) txid.
    fn create_test_atomic_beef() -> (Vec<u8>, String) {
        use bsv::script::UnlockingScript;
        use bsv::transaction::beef_tx::BeefTx;
        use bsv::transaction::merkle_path::{MerklePath, MerklePathLeaf};

        // --- Proven parent: a mined transaction, proven by a merkle bump. ---
        let mut parent = BsvTransaction::new();
        parent.version = 1;
        parent.lock_time = 0;
        parent
            .add_input(TransactionInput {
                source_transaction: None,
                source_txid: Some("b".repeat(64)),
                source_output_index: 0,
                unlocking_script: Some(UnlockingScript::from_binary(&[0x00])),
                sequence: 0xFFFFFFFF,
            })
            .expect("parent input has a source txid");
        let pscript =
            LockingScript::from_hex("76a914ffffffffffffffffffffffffffffffffffffffff88ac").unwrap();
        parent
            .add_output(TransactionOutput {
                satoshis: Some(5000),
                locking_script: pscript,
                change: false,
            })
            .expect("parent output has a value");
        let parent_txid = parent.id().expect("compute parent txid");

        // Single-tx-block BUMP proving the parent (computeRoot returns the txid).
        let level0 = vec![MerklePathLeaf {
            offset: 0,
            hash: Some(parent_txid.clone()),
            txid: true,
            duplicate: false,
        }];
        let bump = MerklePath::new(800_000, vec![level0]).expect("valid merkle path");

        // --- Unproven child (the atomic/subject tx) spending the proven parent. ---
        let mut child = BsvTransaction::new();
        child.version = 1;
        child.lock_time = 0;
        child
            .add_input(TransactionInput {
                source_transaction: None,
                source_txid: Some(parent_txid.clone()),
                source_output_index: 0,
                unlocking_script: Some(UnlockingScript::from_binary(&[0x00])),
                sequence: 0xFFFFFFFF,
            })
            .expect("child input has a source txid");
        let script1 =
            LockingScript::from_hex("76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac").unwrap();
        child
            .add_output(TransactionOutput {
                satoshis: Some(1000),
                locking_script: script1,
                change: false,
            })
            .expect("child output has a value");
        let script2 =
            LockingScript::from_hex("76a91400112233445566778899aabbccddeeff0011223388ac").unwrap();
        child
            .add_output(TransactionOutput {
                satoshis: Some(2000),
                locking_script: script2,
                change: false,
            })
            .expect("child output has a value");
        let child_txid = child.id().expect("compute child txid");

        // Assemble: bump + proven parent (bump_index 0) + unproven child.
        let mut beef = Beef::new(bsv::transaction::beef::BEEF_V1);
        beef.bumps.push(bump);
        beef.txs
            .push(BeefTx::from_tx(parent, Some(0)).expect("parent beef tx"));
        beef.txs
            .push(BeefTx::from_tx(child, None).expect("child beef tx"));
        let beef_bytes = beef
            .to_binary_atomic(&child_txid)
            .expect("serialize atomic beef");

        (beef_bytes, child_txid)
    }

    #[tokio::test]
    async fn test_internalize_wallet_payment() {
        let (storage, user_id) = setup_test_storage().await;
        let services = MockWalletServices;
        let (beef_bytes, txid) = create_test_atomic_beef();

        let sender_key = PublicKey::from_string(&("02".to_owned() + &"ab".repeat(32))).unwrap();

        let args = StorageInternalizeActionArgs {
            tx: beef_bytes,
            description: "test payment".to_string(),
            labels: vec!["test-label".to_string()],
            seek_permission: true,
            outputs: vec![InternalizeOutput::WalletPayment {
                output_index: 0,
                payment: Payment {
                    derivation_prefix: b"prefix1".to_vec(),
                    derivation_suffix: b"suffix1".to_vec(),
                    sender_identity_key: sender_key,
                },
            }],
        };

        let result = storage_internalize_action(&storage, &services, user_id, &args, None)
            .await
            .expect("internalize_action should succeed");

        assert!(result.accepted);
        assert!(!result.is_merge);
        assert_eq!(result.txid, txid);
        assert_eq!(result.satoshis, 1000);

        // Verify transaction was created
        let tx_args = FindTransactionsArgs {
            partial: TransactionPartial {
                user_id: Some(user_id),
                txid: Some(txid.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let txs = storage
            .find_transactions(&tx_args, None)
            .await
            .expect("find txs");
        assert_eq!(txs.len(), 1);
        assert!(!txs[0].is_outgoing);
        assert_eq!(txs[0].status, TransactionStatus::Unproven);

        // Verify output was created in default basket
        let out_args = FindOutputsArgs {
            partial: OutputPartial {
                user_id: Some(user_id),
                txid: Some(txid.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let outputs = storage
            .find_outputs(&out_args, None)
            .await
            .expect("find outputs");
        assert_eq!(outputs.len(), 1);
        assert!(outputs[0].change);
        assert!(outputs[0].spendable);
        assert_eq!(outputs[0].output_type, "P2PKH");
        assert_eq!(outputs[0].purpose, "change");

        // Regression: BRC-29 derivation params arrive as raw bytes
        // but MUST be stored as base64 text so the signer can
        // reconstruct the same key_id the sender used to lock the
        // output. Previously this path used `String::from_utf8_lossy`
        // which corrupts non-UTF-8 bytes to U+FFFD and makes the
        // stored output unspendable (ARC error 461 — OP_EQUALVERIFY
        // failure). Assert the stored value is exactly the base64
        // encoding of the input bytes.
        use base64::Engine as _;
        let expected_prefix = base64::engine::general_purpose::STANDARD.encode(b"prefix1");
        let expected_suffix = base64::engine::general_purpose::STANDARD.encode(b"suffix1");
        assert_eq!(
            outputs[0].derivation_prefix.as_deref(),
            Some(expected_prefix.as_str())
        );
        assert_eq!(
            outputs[0].derivation_suffix.as_deref(),
            Some(expected_suffix.as_str())
        );

        // Verify ProvenTxReq was created
        let req_args = FindProvenTxReqsArgs {
            partial: ProvenTxReqPartial {
                txid: Some(txid.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let reqs = storage
            .find_proven_tx_reqs(&req_args, None)
            .await
            .expect("find reqs");
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].status, crate::status::ProvenTxReqStatus::Unmined);
    }

    /// Regression test for fix #4 — non-UTF-8 byte sequences in
    /// BRC-29 derivation params MUST be stored as base64 text, not
    /// routed through `String::from_utf8_lossy`. The old
    /// `from_utf8_lossy` path replaced every non-UTF-8 byte with
    /// U+FFFD, silently corrupting the stored key_id so the signer
    /// could not reconstruct the spending key. This test exercises
    /// the corruption-vulnerable code path directly by feeding bytes
    /// that would have been mangled (0xFF, 0xFE, 0xFD, 0x80 …).
    #[tokio::test]
    async fn test_internalize_wallet_payment_non_utf8_derivation_params() {
        let (storage, user_id) = setup_test_storage().await;
        let services = MockWalletServices;
        let (beef_bytes, txid) = create_test_atomic_beef();

        let sender_key = PublicKey::from_string(&("02".to_owned() + &"ab".repeat(32))).unwrap();

        // Every byte here is outside ASCII and most are invalid as
        // UTF-8 start bytes. `from_utf8_lossy` would produce several
        // U+FFFD characters; base64 must preserve the exact bytes.
        let raw_prefix: Vec<u8> = vec![0xFF, 0xFE, 0xFD, 0x80, 0xC0, 0xC1, 0xF5, 0xF6];
        let raw_suffix: Vec<u8> = vec![0x81, 0x82, 0x83, 0x84, 0xE0, 0xE1, 0xE2, 0xE3];

        let args = StorageInternalizeActionArgs {
            tx: beef_bytes,
            description: "non-utf8 derivation".to_string(),
            labels: vec![],
            seek_permission: true,
            outputs: vec![InternalizeOutput::WalletPayment {
                output_index: 0,
                payment: Payment {
                    derivation_prefix: raw_prefix.clone(),
                    derivation_suffix: raw_suffix.clone(),
                    sender_identity_key: sender_key,
                },
            }],
        };

        let result = storage_internalize_action(&storage, &services, user_id, &args, None)
            .await
            .expect("internalize_action should succeed for non-utf8 derivation bytes");
        assert!(result.accepted);
        assert_eq!(result.txid, txid);

        let out_args = FindOutputsArgs {
            partial: OutputPartial {
                user_id: Some(user_id),
                txid: Some(txid.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let outputs = storage
            .find_outputs(&out_args, None)
            .await
            .expect("find outputs");
        assert_eq!(outputs.len(), 1);

        use base64::Engine as _;
        let expected_prefix = base64::engine::general_purpose::STANDARD.encode(&raw_prefix);
        let expected_suffix = base64::engine::general_purpose::STANDARD.encode(&raw_suffix);

        // The stored value must round-trip exactly to the input
        // bytes. If this ever reverts to `from_utf8_lossy`, the
        // stored strings will contain U+FFFD sequences and this
        // assertion will fail.
        assert_eq!(
            outputs[0].derivation_prefix.as_deref(),
            Some(expected_prefix.as_str()),
            "derivation_prefix must be base64-encoded, not from_utf8_lossy"
        );
        assert_eq!(
            outputs[0].derivation_suffix.as_deref(),
            Some(expected_suffix.as_str()),
            "derivation_suffix must be base64-encoded, not from_utf8_lossy"
        );

        // Explicit guard: the stored text must NOT contain the
        // Unicode replacement character, which is the signature of
        // the pre-fix `from_utf8_lossy` corruption path.
        assert!(
            !outputs[0]
                .derivation_prefix
                .as_deref()
                .unwrap()
                .contains('\u{FFFD}'),
            "derivation_prefix contains U+FFFD — from_utf8_lossy regression"
        );
        assert!(
            !outputs[0]
                .derivation_suffix
                .as_deref()
                .unwrap()
                .contains('\u{FFFD}'),
            "derivation_suffix contains U+FFFD — from_utf8_lossy regression"
        );

        // Round-trip: base64-decode the stored value back to the
        // original bytes. This is the invariant the signer relies on
        // to derive the same key the sender used.
        let decoded_prefix = base64::engine::general_purpose::STANDARD
            .decode(outputs[0].derivation_prefix.as_deref().unwrap())
            .expect("stored prefix must be valid base64");
        let decoded_suffix = base64::engine::general_purpose::STANDARD
            .decode(outputs[0].derivation_suffix.as_deref().unwrap())
            .expect("stored suffix must be valid base64");
        assert_eq!(decoded_prefix, raw_prefix);
        assert_eq!(decoded_suffix, raw_suffix);
    }

    #[tokio::test]
    async fn test_internalize_basket_insertion() {
        let (storage, user_id) = setup_test_storage().await;
        let services = MockWalletServices;
        let (beef_bytes, txid) = create_test_atomic_beef();

        let args = StorageInternalizeActionArgs {
            tx: beef_bytes,
            description: "test basket insert".to_string(),
            labels: vec![],
            seek_permission: true,
            outputs: vec![InternalizeOutput::BasketInsertion {
                output_index: 1,
                insertion: BasketInsertion {
                    basket: "custom-basket".to_string(),
                    custom_instructions: Some("special instructions".to_string()),
                    tags: vec!["tag1".to_string()],
                },
            }],
        };

        let result = storage_internalize_action(&storage, &services, user_id, &args, None)
            .await
            .expect("internalize_action should succeed");

        assert!(result.accepted);
        assert!(!result.is_merge);
        assert_eq!(result.txid, txid);
        assert_eq!(result.satoshis, 0);

        // Verify output was created with custom type
        let out_args = FindOutputsArgs {
            partial: OutputPartial {
                user_id: Some(user_id),
                txid: Some(txid.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let outputs = storage
            .find_outputs(&out_args, None)
            .await
            .expect("find outputs");
        assert_eq!(outputs.len(), 1);
        assert!(!outputs[0].change);
        assert_eq!(outputs[0].output_type, "custom");
        assert_eq!(
            outputs[0].custom_instructions,
            Some("special instructions".to_string())
        );
    }

    #[tokio::test]
    async fn test_internalize_invalid_beef_rejection() {
        let (storage, user_id) = setup_test_storage().await;
        let services = MockWalletServices;

        let args = StorageInternalizeActionArgs {
            tx: vec![0x00, 0x01, 0x02, 0x03],
            description: "bad beef".to_string(),
            labels: vec![],
            seek_permission: true,
            outputs: vec![],
        };

        let result = storage_internalize_action(&storage, &services, user_id, &args, None).await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code(), "WERR_INVALID_PARAMETER");
    }

    /// Build a *dangling* AtomicBEEF: a single unproven transaction whose only
    /// input references a source txid that is NOT present in the BEEF and is not
    /// proven by any bump. TS `Beef.verify(chainTracker, false)` rejects this
    /// (the tx neither has a proof nor chains to a proven ancestor), so
    /// internalize must reject it. Returns the serialized BEEF bytes.
    fn create_dangling_atomic_beef() -> Vec<u8> {
        use bsv::script::UnlockingScript;
        use bsv::transaction::beef_tx::BeefTx;

        let mut tx = BsvTransaction::new();
        tx.version = 1;
        tx.lock_time = 0;
        // Input points at a txid that is absent from the BEEF -> dangling.
        tx.add_input(TransactionInput {
            source_transaction: None,
            source_txid: Some("a".repeat(64)),
            source_output_index: 0,
            unlocking_script: Some(UnlockingScript::from_binary(&[0x00])),
            sequence: 0xFFFFFFFF,
        })
        .expect("dangling fixture still names a source txid");
        let script =
            LockingScript::from_hex("76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac").unwrap();
        tx.add_output(TransactionOutput {
            satoshis: Some(1000),
            locking_script: script,
            change: false,
        })
        .expect("dangling fixture output has a value");
        let txid = tx.id().expect("compute txid");

        // No bumps: the transaction is unproven and its input is dangling.
        let beef_tx = BeefTx::from_tx(tx, None).expect("create beef tx");
        let mut beef = Beef::new(bsv::transaction::beef::BEEF_V1);
        beef.txs.push(beef_tx);
        beef.to_binary_atomic(&txid).expect("serialize atomic beef")
    }

    /// A proofless / dangling AtomicBEEF (an unproven tx whose input does not
    /// chain to any proven ancestor in the BEEF) must be rejected before any
    /// output is taken into custody — matching TS `internalizeAction`'s
    /// `ab.verify(chainTracker)`. Fails closed.
    #[tokio::test]
    async fn test_internalize_rejects_unproven_dangling_beef() {
        let (storage, user_id) = setup_test_storage().await;
        let services = MockWalletServices;
        let beef_bytes = create_dangling_atomic_beef();

        let sender_key = PublicKey::from_string(&("02".to_owned() + &"ab".repeat(32))).unwrap();

        let args = StorageInternalizeActionArgs {
            tx: beef_bytes,
            description: "dangling beef".to_string(),
            labels: vec![],
            seek_permission: true,
            outputs: vec![InternalizeOutput::WalletPayment {
                output_index: 0,
                payment: Payment {
                    derivation_prefix: b"prefix1".to_vec(),
                    derivation_suffix: b"suffix1".to_vec(),
                    sender_identity_key: sender_key,
                },
            }],
        };

        let result = storage_internalize_action(&storage, &services, user_id, &args, None).await;
        assert!(
            result.is_err(),
            "internalize must reject a proofless/dangling AtomicBEEF"
        );
        assert_eq!(result.unwrap_err().code(), "WERR_INVALID_PARAMETER");

        // Nothing should have been taken into custody.
        let out_args = FindOutputsArgs {
            partial: OutputPartial {
                user_id: Some(user_id),
                ..Default::default()
            },
            ..Default::default()
        };
        let outputs = storage
            .find_outputs(&out_args, None)
            .await
            .expect("find outputs");
        assert!(
            outputs.is_empty(),
            "no outputs may be created when the BEEF is rejected"
        );
    }

    #[tokio::test]
    async fn test_internalize_both_protocols() {
        let (storage, user_id) = setup_test_storage().await;
        let services = MockWalletServices;
        let (beef_bytes, txid) = create_test_atomic_beef();

        let sender_key = PublicKey::from_string(&("02".to_owned() + &"ab".repeat(32))).unwrap();

        let args = StorageInternalizeActionArgs {
            tx: beef_bytes,
            description: "both protocols".to_string(),
            labels: vec![],
            seek_permission: true,
            outputs: vec![
                InternalizeOutput::WalletPayment {
                    output_index: 0,
                    payment: Payment {
                        derivation_prefix: b"p1".to_vec(),
                        derivation_suffix: b"s1".to_vec(),
                        sender_identity_key: sender_key,
                    },
                },
                InternalizeOutput::BasketInsertion {
                    output_index: 1,
                    insertion: BasketInsertion {
                        basket: "my-basket".to_string(),
                        custom_instructions: None,
                        tags: vec![],
                    },
                },
            ],
        };

        let result = storage_internalize_action(&storage, &services, user_id, &args, None)
            .await
            .expect("internalize_action should succeed");

        assert!(result.accepted);
        assert_eq!(result.satoshis, 1000);

        // Verify two outputs created
        let out_args = FindOutputsArgs {
            partial: OutputPartial {
                user_id: Some(user_id),
                txid: Some(txid.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let outputs = storage
            .find_outputs(&out_args, None)
            .await
            .expect("find outputs");
        assert_eq!(outputs.len(), 2);

        let change_outputs: Vec<_> = outputs.iter().filter(|o| o.change).collect();
        let custom_outputs: Vec<_> = outputs.iter().filter(|o| !o.change).collect();
        assert_eq!(change_outputs.len(), 1);
        assert_eq!(custom_outputs.len(), 1);
        assert_eq!(change_outputs[0].output_type, "P2PKH");
        assert_eq!(custom_outputs[0].output_type, "custom");
    }

    // -----------------------------------------------------------------------
    // verify_atomic_beef failure modes: each rejection names the offending
    // txid / bump / height (rust-mpc#352 P3-b).
    // -----------------------------------------------------------------------

    /// Chain tracker that rejects every root.
    struct RejectingChainTracker;

    #[async_trait]
    impl ChainTracker for RejectingChainTracker {
        async fn is_valid_root_for_height(
            &self,
            _root: &str,
            _height: u32,
        ) -> Result<bool, TransactionError> {
            Ok(false)
        }
    }

    fn vab_simple_tx(sats: u64) -> BsvTransaction {
        let mut tx = BsvTransaction::new();
        tx.add_output(TransactionOutput {
            satoshis: Some(sats),
            locking_script: LockingScript::from_binary(&[0x51]),
            change: false,
        })
        .expect("test output has a value");
        tx
    }

    fn vab_bump_for(txid: &str, height: u32) -> bsv::transaction::merkle_path::MerklePath {
        bsv::transaction::merkle_path::MerklePath {
            block_height: height,
            path: vec![vec![bsv::transaction::merkle_path::MerklePathLeaf {
                offset: 0,
                hash: Some(txid.to_string()),
                txid: true,
                duplicate: false,
            }]],
        }
    }

    fn vab_err(result: WalletResult<()>) -> String {
        result.expect_err("must reject").to_string()
    }

    #[tokio::test]
    async fn verify_atomic_beef_rejects_duplicate_txid_naming_it() {
        let tx = vab_simple_tx(100);
        let txid = tx.id().unwrap();
        let mut beef = Beef::new(bsv::transaction::beef::BEEF_V2);
        let btx = bsv::transaction::beef_tx::BeefTx::from_tx(tx, None).unwrap();
        beef.txs.push(btx.clone());
        beef.txs.push(btx);

        let msg = vab_err(verify_atomic_beef(&beef, &MockChainTracker).await);
        assert!(msg.contains("more than once"), "got: {msg}");
        assert!(msg.contains(&txid), "must name the txid, got: {msg}");
    }

    #[tokio::test]
    async fn verify_atomic_beef_rejects_txid_only_naming_it() {
        let missing = "ab".repeat(32);
        let mut beef = Beef::new(bsv::transaction::beef::BEEF_V2);
        beef.txs.push(bsv::transaction::beef_tx::BeefTx::from_txid(
            missing.clone(),
        ));

        let msg = vab_err(verify_atomic_beef(&beef, &MockChainTracker).await);
        assert!(msg.contains("txid-only"), "got: {msg}");
        assert!(msg.contains(&missing), "must name the txid, got: {msg}");
    }

    #[tokio::test]
    async fn verify_atomic_beef_rejects_dangling_input_naming_both_txids() {
        let parent = vab_simple_tx(200);
        let parent_txid = parent.id().unwrap();
        let mut child = BsvTransaction::new();
        child.inputs.push(TransactionInput {
            source_transaction: None,
            source_txid: Some(parent_txid.clone()),
            source_output_index: 0,
            unlocking_script: Some(bsv::script::UnlockingScript::from_binary(&[0x51])),
            sequence: 0xffffffff,
        });
        child
            .add_output(TransactionOutput {
                satoshis: Some(100),
                locking_script: LockingScript::from_binary(&[0x51]),
                change: false,
            })
            .expect("child output has a value");
        let child_txid = child.id().unwrap();
        let mut beef = Beef::new(bsv::transaction::beef::BEEF_V2);
        beef.txs
            .push(bsv::transaction::beef_tx::BeefTx::from_tx(child, None).unwrap());

        let msg = vab_err(verify_atomic_beef(&beef, &MockChainTracker).await);
        assert!(
            msg.contains(&child_txid),
            "must name the dependent, got: {msg}"
        );
        assert!(
            msg.contains(&parent_txid),
            "must name the unresolved input, got: {msg}"
        );
    }

    #[tokio::test]
    async fn verify_atomic_beef_rejects_out_of_range_bump_index() {
        let tx = vab_simple_tx(300);
        let txid = tx.id().unwrap();
        let mut beef = Beef::new(bsv::transaction::beef::BEEF_V2);
        let mut btx = bsv::transaction::beef_tx::BeefTx::from_tx(tx, None).unwrap();
        btx.bump_index = Some(3);
        beef.txs.push(btx);

        let msg = vab_err(verify_atomic_beef(&beef, &MockChainTracker).await);
        assert!(msg.contains("bump index 3"), "got: {msg}");
        assert!(msg.contains(&txid), "must name the txid, got: {msg}");
    }

    #[tokio::test]
    async fn verify_atomic_beef_rejects_non_leaf_bump_claim() {
        let tx = vab_simple_tx(400);
        let txid = tx.id().unwrap();
        let other = "cd".repeat(32);
        let mut beef = Beef::new(bsv::transaction::beef::BEEF_V2);
        beef.bumps.push(vab_bump_for(&other, 800100));
        let mut btx = bsv::transaction::beef_tx::BeefTx::from_tx(tx, None).unwrap();
        btx.bump_index = Some(0);
        beef.txs.push(btx);

        let msg = vab_err(verify_atomic_beef(&beef, &MockChainTracker).await);
        assert!(msg.contains("not one of its leaves"), "got: {msg}");
        assert!(msg.contains(&txid), "must name the txid, got: {msg}");
    }

    #[tokio::test]
    async fn verify_atomic_beef_rejects_tracker_refused_root_naming_height() {
        let tx = vab_simple_tx(500);
        let txid = tx.id().unwrap();
        let mut beef = Beef::new(bsv::transaction::beef::BEEF_V2);
        beef.bumps.push(vab_bump_for(&txid, 800200));
        let btx = bsv::transaction::beef_tx::BeefTx::from_tx(tx, Some(0)).unwrap();
        beef.txs.push(btx);

        // Sanity: the same shape passes with an accepting tracker.
        verify_atomic_beef(&beef, &MockChainTracker)
            .await
            .expect("accepting tracker passes");

        let msg = vab_err(verify_atomic_beef(&beef, &RejectingChainTracker).await);
        assert!(msg.contains("chain tracker rejects"), "got: {msg}");
        assert!(msg.contains("800200"), "must name the height, got: {msg}");
    }
}

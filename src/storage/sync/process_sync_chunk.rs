//! processSyncChunk implementation -- applies incoming entities with ID remapping.
//!
//! For each entity type in the incoming chunk:
//! 1. Check if the entity exists locally (by natural key, not ID).
//! 2. If exists: merge using MergeEntity, update if changed, map foreign->local ID.
//! 3. If not exists: insert, map foreign->local ID.
//! 4. Update sync_map max_updated_at to the latest timestamp seen.
//!
//! Entities are processed in dependency order so that foreign key remapping
//! has all needed mappings available when processing dependent entities.

use std::io::Cursor;

use bsv::primitives::hash::sha256d;
use bsv::transaction::chain_tracker::ChainTracker;
use bsv::transaction::merkle_path::MerklePath;
use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{WalletError, WalletResult};
use crate::status::ProvenTxReqStatus;
use crate::storage::find_args::*;
use crate::storage::sync::merge::MergeEntity;
use crate::storage::sync::sync_map::{EntitySyncMap, SyncChunk, SyncMap};
use crate::storage::traits::provider::StorageProvider;
use crate::storage::TrxToken;
use crate::tables::ProvenTx;

/// Validate the cryptographic structure of an incoming synced `ProvenTx`:
/// 1. `raw_tx` is non-empty and `reverse(sha256d(raw_tx))` matches `txid`.
/// 2. `merkle_path` decodes as a valid BUMP `MerklePath`.
/// 3. `txid` appears at level 0 of the `MerklePath`.
/// 4. `merkle_path.block_height == ptx.height`.
/// 5. `merkle_path.compute_root(Some(txid))` matches `ptx.merkle_root` (if set).
pub fn validate_sync_proof_structure(ptx: &ProvenTx) -> WalletResult<(MerklePath, String)> {
    if ptx.raw_tx.is_empty() {
        return Err(WalletError::InvalidParameter {
            parameter: "provenTx.rawTx".to_string(),
            must_be: format!("non-empty raw transaction bytes for txid {}", ptx.txid),
        });
    }
    let mut hash = sha256d(&ptx.raw_tx);
    hash.reverse();
    let computed_txid: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    if !computed_txid.eq_ignore_ascii_case(&ptx.txid) {
        return Err(WalletError::InvalidParameter {
            parameter: "provenTx.rawTx".to_string(),
            must_be: format!(
                "raw transaction hashing to txid {} (computed {computed_txid})",
                ptx.txid
            ),
        });
    }

    if ptx.merkle_path.is_empty() {
        return Err(WalletError::InvalidParameter {
            parameter: "provenTx.merklePath".to_string(),
            must_be: format!("non-empty merkle path bytes for txid {}", ptx.txid),
        });
    }
    let mut cursor = Cursor::new(&ptx.merkle_path);
    let mp = MerklePath::from_binary(&mut cursor).map_err(|e| WalletError::InvalidParameter {
        parameter: "provenTx.merklePath".to_string(),
        must_be: format!("valid BUMP binary for txid {}: {e}", ptx.txid),
    })?;

    if mp.block_height as i32 != ptx.height {
        return Err(WalletError::InvalidParameter {
            parameter: "provenTx.height".to_string(),
            must_be: format!(
                "matching merklePath block_height {} (got {})",
                mp.block_height, ptx.height
            ),
        });
    }

    let has_txid_leaf = mp
        .path
        .first()
        .map(|lvl0| {
            lvl0.iter().any(|leaf| {
                leaf.hash
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&ptx.txid))
            })
        })
        .unwrap_or(false);
    if !has_txid_leaf {
        return Err(WalletError::InvalidParameter {
            parameter: "provenTx.merklePath".to_string(),
            must_be: format!("level-0 merkle path leaf containing txid {}", ptx.txid),
        });
    }

    let computed_root =
        mp.compute_root(Some(&ptx.txid))
            .map_err(|e| WalletError::InvalidParameter {
                parameter: "provenTx.merklePath".to_string(),
                must_be: format!("computable merkle root for txid {}: {e}", ptx.txid),
            })?;

    if !ptx.merkle_root.is_empty() && !computed_root.eq_ignore_ascii_case(&ptx.merkle_root) {
        return Err(WalletError::InvalidParameter {
            parameter: "provenTx.merkleRoot".to_string(),
            must_be: format!(
                "computed merkle root {computed_root} (got {})",
                ptx.merkle_root
            ),
        });
    }

    Ok((mp, computed_root))
}

/// Validate a synced `ProvenTx` structurally AND against a `ChainTracker`.
pub async fn validate_sync_proof(
    ptx: &ProvenTx,
    chain_tracker: &dyn ChainTracker,
) -> WalletResult<()> {
    let (mp, computed_root) = validate_sync_proof_structure(ptx)?;
    let valid = chain_tracker
        .is_valid_root_for_height(&computed_root, mp.block_height)
        .await
        .map_err(|e| {
            WalletError::Internal(format!(
                "ChainTracker error validating synced proof for {}: {e}",
                ptx.txid
            ))
        })?;
    if !valid {
        return Err(WalletError::InvalidParameter {
            parameter: "provenTx".to_string(),
            must_be: format!(
                "valid SPV proof for txid {} at height {} (merkle root {computed_root} rejected by ChainTracker)",
                ptx.txid, mp.block_height
            ),
        });
    }
    Ok(())
}

/// Validate every `ProvenTx` in an incoming `SyncChunk` against `chain_tracker`.
pub async fn validate_sync_chunk_proofs(
    chunk: &SyncChunk,
    chain_tracker: &dyn ChainTracker,
) -> WalletResult<()> {
    if let Some(ref proven_txs) = chunk.proven_txs {
        for ptx in proven_txs {
            validate_sync_proof(ptx, chain_tracker).await?;
        }
    }
    Ok(())
}

/// Validate all incoming `ProvenTx` SPV proofs against `chain_tracker`, then
/// apply the `SyncChunk` to local storage.
pub async fn process_sync_chunk_validated(
    storage: &dyn StorageProvider,
    chunk: SyncChunk,
    sync_map: &mut SyncMap,
    chain_tracker: &dyn ChainTracker,
    trx: Option<&TrxToken>,
) -> WalletResult<ProcessSyncChunkResult> {
    validate_sync_chunk_proofs(&chunk, chain_tracker).await?;
    process_sync_chunk(storage, chunk, sync_map, trx).await
}

/// Remap a *required* foreign key through the sync id-map, failing loudly when
/// the mapping is absent.
///
/// TypeScript indexes `syncMap.<entity>.idMap[fk]` directly for required foreign
/// keys (e.g. `EntityOutput.transactionId`); an unmapped id becomes `undefined`
/// and the subsequent NOT NULL insert throws. Rust must mirror that fail-closed
/// behavior rather than silently substituting the sender's raw foreign id, which
/// would attach the row to an unrelated local record.
fn remap_required_fk(
    esm: &EntitySyncMap,
    foreign_id: i64,
    dependent_entity: &str,
    fk_field: &str,
) -> WalletResult<i64> {
    esm.get_local_id(foreign_id).ok_or_else(|| {
        WalletError::Internal(format!(
            "processSyncChunk: {dependent_entity}.{fk_field} references unmapped foreign id \
             {foreign_id} (no local id in syncMap.{}); refusing to fall back to the raw foreign id",
            esm.entity_name
        ))
    })
}

/// Process an incoming SyncChunk by merging its entities into local storage.
///
/// Entities are processed in dependency order:
/// 1. User (no dependencies)
/// 2. ProvenTx, OutputBasket, TxLabel, OutputTag (depend on User)
/// 3. Transaction (depends on ProvenTx)
/// 4. Output (depends on Transaction, OutputBasket)
/// 5. TxLabelMap (depends on TxLabel, Transaction)
/// 6. OutputTagMap (depends on OutputTag, Output)
/// 7. Certificate (depends on User)
/// 8. CertificateField (depends on Certificate)
/// 9. Commission (depends on Transaction)
/// 10. ProvenTxReq (depends on ProvenTx)
pub async fn process_sync_chunk(
    storage: &dyn StorageProvider,
    chunk: SyncChunk,
    sync_map: &mut SyncMap,
    trx: Option<&TrxToken>,
) -> WalletResult<ProcessSyncChunkResult> {
    let mut result = ProcessSyncChunkResult::default();

    // 1. User — reject cross-tenant hijack where chunk.user carries a
    // different identity_key than chunk.user_identity_key.
    if let Some(ref user) = chunk.user {
        if user.identity_key != chunk.user_identity_key {
            return Err(WalletError::InvalidParameter {
                parameter: "syncChunk.user.identityKey".to_string(),
                must_be: format!(
                    "matching chunk.userIdentityKey '{}' (got '{}')",
                    chunk.user_identity_key, user.identity_key
                ),
            });
        }
        let (local_user, _created) = storage
            .find_or_insert_user(&chunk.user_identity_key, trx)
            .await?;

        // Update if incoming is newer
        if user.updated_at > local_user.updated_at {
            storage
                .update_user(
                    local_user.user_id,
                    &UserPartial {
                        active_storage: Some(user.active_storage.clone()),
                        updated_at: Some(user.updated_at.max(local_user.updated_at)),
                        ..Default::default()
                    },
                    trx,
                )
                .await?;
            result.updates += 1;
        }
    }

    // Look up local user_id for the chunk's identity key
    let local_user = storage
        .find_user_by_identity_key(&chunk.user_identity_key, trx)
        .await?;
    let local_user_id = match local_user {
        Some(u) => u.user_id,
        None => {
            return Err(WalletError::Internal(format!(
                "processSyncChunk: user not found for identity key {}",
                chunk.user_identity_key
            )));
        }
    };

    // 2. ProvenTx (no FK dependencies beyond user)
    if let Some(proven_txs) = chunk.proven_txs {
        for incoming in &proven_txs {
            sync_map.proven_tx.update_max(incoming.updated_at);
            sync_map.proven_tx.count += 1;

            // Find by natural key: txid
            let existing = storage
                .find_proven_txs(
                    &FindProvenTxsArgs {
                        partial: ProvenTxPartial {
                            txid: Some(incoming.txid.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            let foreign_id = incoming.proven_tx_id;
            if let Some(local) = existing.into_iter().next() {
                // Existing: map only. ProvenTxs are immutable facts and are
                // never updated on merge (TS EntityProvenTx.mergeExisting
                // returns false unconditionally).
                sync_map
                    .proven_tx
                    .map_id(foreign_id, local.proven_tx_id)
                    .map_err(WalletError::Internal)?;
            } else {
                // New: insert
                let local_id = storage.insert_proven_tx(incoming, trx).await?;
                sync_map
                    .proven_tx
                    .map_id(foreign_id, local_id)
                    .map_err(WalletError::Internal)?;
                result.inserts += 1;
            }
        }
    }

    // 3. OutputBasket
    if let Some(output_baskets) = chunk.output_baskets {
        for incoming in &output_baskets {
            sync_map.output_basket.update_max(incoming.updated_at);
            sync_map.output_basket.count += 1;

            let foreign_id = incoming.basket_id;

            // Find by natural key (user + name). A miss inserts the FULL
            // incoming row, timestamps included (TS mergeNew): inserting a
            // stub stamped with the local clock would leave the row ahead of
            // its source, and the strictly-newer rule would then reject every
            // later legitimate update.
            let existing = storage
                .find_output_baskets(
                    &FindOutputBasketsArgs {
                        partial: OutputBasketPartial {
                            user_id: Some(local_user_id),
                            name: Some(incoming.name.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            if let Some(local) = existing.into_iter().next() {
                if local.should_update(incoming) {
                    storage
                        .update_output_basket(
                            local.basket_id,
                            &OutputBasketPartial {
                                number_of_desired_utxos: Some(i64::from(
                                    incoming.number_of_desired_utxos,
                                )),
                                minimum_desired_utxo_value: Some(i64::from(
                                    incoming.minimum_desired_utxo_value,
                                )),
                                is_deleted: Some(incoming.is_deleted),
                                updated_at: Some(incoming.updated_at.max(local.updated_at)),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    result.updates += 1;
                }
                sync_map
                    .output_basket
                    .map_id(foreign_id, local.basket_id)
                    .map_err(WalletError::Internal)?;
            } else {
                let mut to_insert = incoming.clone();
                to_insert.user_id = local_user_id;
                to_insert.basket_id = 0; // auto-increment
                let local_id = storage.insert_output_basket(&to_insert, trx).await?;
                sync_map
                    .output_basket
                    .map_id(foreign_id, local_id)
                    .map_err(WalletError::Internal)?;
                result.inserts += 1;
            }
        }
    }

    // 4. TxLabel
    if let Some(tx_labels) = chunk.tx_labels {
        for incoming in &tx_labels {
            sync_map.tx_label.update_max(incoming.updated_at);
            sync_map.tx_label.count += 1;

            let foreign_id = incoming.tx_label_id;

            // Find by natural key (user + label); a miss inserts the full
            // incoming row, timestamps included (TS mergeNew) — see the
            // outputBasket branch for why a stub insert would wedge the row.
            let existing = storage
                .find_tx_labels(
                    &FindTxLabelsArgs {
                        partial: TxLabelPartial {
                            user_id: Some(local_user_id),
                            label: Some(incoming.label.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            if let Some(local) = existing.into_iter().next() {
                if local.should_update(incoming) {
                    storage
                        .update_tx_label(
                            local.tx_label_id,
                            &TxLabelPartial {
                                is_deleted: Some(incoming.is_deleted),
                                updated_at: Some(incoming.updated_at.max(local.updated_at)),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    result.updates += 1;
                }
                sync_map
                    .tx_label
                    .map_id(foreign_id, local.tx_label_id)
                    .map_err(WalletError::Internal)?;
            } else {
                let mut to_insert = incoming.clone();
                to_insert.user_id = local_user_id;
                to_insert.tx_label_id = 0; // auto-increment
                let local_id = storage.insert_tx_label(&to_insert, trx).await?;
                sync_map
                    .tx_label
                    .map_id(foreign_id, local_id)
                    .map_err(WalletError::Internal)?;
                result.inserts += 1;
            }
        }
    }

    // 5. OutputTag
    if let Some(output_tags) = chunk.output_tags {
        for incoming in &output_tags {
            sync_map.output_tag.update_max(incoming.updated_at);
            sync_map.output_tag.count += 1;

            let foreign_id = incoming.output_tag_id;

            // Find by natural key (user + tag); a miss inserts the full
            // incoming row, timestamps included (TS mergeNew) — see the
            // outputBasket branch for why a stub insert would wedge the row.
            let existing = storage
                .find_output_tags(
                    &FindOutputTagsArgs {
                        partial: OutputTagPartial {
                            user_id: Some(local_user_id),
                            tag: Some(incoming.tag.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            if let Some(local) = existing.into_iter().next() {
                if local.should_update(incoming) {
                    storage
                        .update_output_tag(
                            local.output_tag_id,
                            &OutputTagPartial {
                                is_deleted: Some(incoming.is_deleted),
                                updated_at: Some(incoming.updated_at.max(local.updated_at)),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    result.updates += 1;
                }
                sync_map
                    .output_tag
                    .map_id(foreign_id, local.output_tag_id)
                    .map_err(WalletError::Internal)?;
            } else {
                let mut to_insert = incoming.clone();
                to_insert.user_id = local_user_id;
                to_insert.output_tag_id = 0; // auto-increment
                let local_id = storage.insert_output_tag(&to_insert, trx).await?;
                sync_map
                    .output_tag
                    .map_id(foreign_id, local_id)
                    .map_err(WalletError::Internal)?;
                result.inserts += 1;
            }
        }
    }

    // 6. Transaction (depends on ProvenTx for proven_tx_id FK)
    if let Some(transactions) = chunk.transactions {
        for incoming in &transactions {
            sync_map.transaction.update_max(incoming.updated_at);
            sync_map.transaction.count += 1;

            let foreign_id = incoming.transaction_id;

            // Remap proven_tx_id FK if present. Optional FK: TS uses
            // `ei.provenTxId ? idMap[ei.provenTxId] : undefined`, so a present but
            // unmapped id becomes undefined (None) rather than the raw foreign id.
            let local_proven_tx_id = incoming
                .proven_tx_id
                .and_then(|fk| sync_map.proven_tx.get_local_id(fk));

            // Find by natural key: reference + user_id (unique per user)
            let existing = storage
                .find_transactions(
                    &FindTransactionsArgs {
                        partial: TransactionPartial {
                            user_id: Some(local_user_id),
                            reference: Some(incoming.reference.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            if let Some(local) = existing.into_iter().next() {
                if local.should_update(incoming) {
                    // Full TS merge field set (EntityTransaction.mergeExisting):
                    // everything except the identity fields transactionId /
                    // userId / reference. rawTx and inputBEEF matter most — a
                    // backup that replicated the row between createAction and
                    // signAction only ever receives them through this update.
                    storage
                        .update_transaction(
                            local.transaction_id,
                            &TransactionPartial {
                                proven_tx_id: local_proven_tx_id,
                                status: Some(incoming.status.clone()),
                                txid: incoming.txid.clone(),
                                version: incoming.version,
                                lock_time: incoming.lock_time,
                                is_outgoing: Some(incoming.is_outgoing),
                                satoshis: Some(incoming.satoshis),
                                description: Some(incoming.description.clone()),
                                raw_tx: incoming.raw_tx.clone(),
                                input_beef: incoming.input_beef.clone(),
                                updated_at: Some(incoming.updated_at.max(local.updated_at)),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    result.updates += 1;
                }
                sync_map
                    .transaction
                    .map_id(foreign_id, local.transaction_id)
                    .map_err(WalletError::Internal)?;
            } else {
                // Insert with remapped user_id and proven_tx_id
                let mut to_insert = incoming.clone();
                to_insert.user_id = local_user_id;
                to_insert.proven_tx_id = local_proven_tx_id;
                to_insert.transaction_id = 0; // auto-increment
                let local_id = storage.insert_transaction(&to_insert, trx).await?;
                sync_map
                    .transaction
                    .map_id(foreign_id, local_id)
                    .map_err(WalletError::Internal)?;
                result.inserts += 1;
            }
        }
    }

    // 7. Output (depends on Transaction and OutputBasket for FKs)
    if let Some(outputs) = chunk.outputs {
        for incoming in &outputs {
            sync_map.output.update_max(incoming.updated_at);
            sync_map.output.count += 1;

            let foreign_id = incoming.output_id;

            // Remap transaction_id FK (required — fail loudly if unmapped)
            let local_tx_id = remap_required_fk(
                &sync_map.transaction,
                incoming.transaction_id,
                "output",
                "transaction_id",
            )?;

            // Remap basket_id FK if present (optional — None if unmapped)
            let local_basket_id = incoming
                .basket_id
                .and_then(|fk| sync_map.output_basket.get_local_id(fk));

            // Remap spent_by FK if present (optional — None if unmapped)
            let local_spent_by = incoming
                .spent_by
                .and_then(|fk| sync_map.transaction.get_local_id(fk));

            // Find by natural key: transaction_id + vout
            let existing = storage
                .find_outputs(
                    &FindOutputsArgs {
                        partial: OutputPartial {
                            transaction_id: Some(local_tx_id),
                            vout: Some(incoming.vout),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            if let Some(local) = existing.into_iter().next() {
                if local.should_update(incoming) {
                    // Full TS merge field set (EntityOutput.mergeExisting / planOutputMerge):
                    // merge lockingScript, customInstructions, basketId (including clearing
                    // to NULL on remote relinquish), and spentBy (including clearing to NULL
                    // on remote abort).
                    storage
                        .update_output(
                            local.output_id,
                            &OutputPartial {
                                spendable: Some(incoming.spendable),
                                change: Some(incoming.change),
                                output_type: Some(incoming.output_type.clone()),
                                provided_by: Some(incoming.provided_by.clone()),
                                purpose: Some(incoming.purpose.clone()),
                                output_description: incoming.output_description.clone(),
                                spending_description: incoming.spending_description.clone(),
                                sender_identity_key: incoming.sender_identity_key.clone(),
                                custom_instructions: incoming.custom_instructions.clone(),
                                script_length: incoming.script_length,
                                script_offset: incoming.script_offset,
                                locking_script: incoming.locking_script.clone(),
                                basket_id: local_basket_id,
                                clear_basket_id: incoming.basket_id.is_none(),
                                spent_by: local_spent_by,
                                clear_spent_by: incoming.spent_by.is_none(),
                                updated_at: Some(incoming.updated_at.max(local.updated_at)),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    result.updates += 1;
                }
                sync_map
                    .output
                    .map_id(foreign_id, local.output_id)
                    .map_err(WalletError::Internal)?;
            } else {
                let mut to_insert = incoming.clone();
                to_insert.user_id = local_user_id;
                to_insert.transaction_id = local_tx_id;
                to_insert.basket_id = local_basket_id;
                to_insert.spent_by = local_spent_by;
                to_insert.output_id = 0; // auto-increment
                let local_id = storage.insert_output(&to_insert, trx).await?;
                sync_map
                    .output
                    .map_id(foreign_id, local_id)
                    .map_err(WalletError::Internal)?;
                result.inserts += 1;
            }
        }
    }

    // 8. TxLabelMap (depends on TxLabel and Transaction)
    if let Some(tx_label_maps) = chunk.tx_label_maps {
        for incoming in &tx_label_maps {
            sync_map.tx_label_map.update_max(incoming.updated_at);
            sync_map.tx_label_map.count += 1;

            // Remap FKs (both required — fail loudly if unmapped)
            let local_tx_label_id = remap_required_fk(
                &sync_map.tx_label,
                incoming.tx_label_id,
                "txLabelMap",
                "tx_label_id",
            )?;
            let local_tx_id = remap_required_fk(
                &sync_map.transaction,
                incoming.transaction_id,
                "txLabelMap",
                "transaction_id",
            )?;

            // Find by natural key: tx_label_id + transaction_id
            let existing = storage
                .find_tx_label_maps(
                    &FindTxLabelMapsArgs {
                        partial: TxLabelMapPartial {
                            tx_label_id: Some(local_tx_label_id),
                            transaction_id: Some(local_tx_id),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            if let Some(local) = existing.into_iter().next() {
                if local.should_update(incoming) {
                    storage
                        .update_tx_label_map(
                            local.transaction_id,
                            local.tx_label_id,
                            &TxLabelMapPartial {
                                is_deleted: Some(incoming.is_deleted),
                                updated_at: Some(incoming.updated_at.max(local.updated_at)),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    result.updates += 1;
                }
            } else {
                let mut to_insert = incoming.clone();
                to_insert.tx_label_id = local_tx_label_id;
                to_insert.transaction_id = local_tx_id;
                storage.insert_tx_label_map(&to_insert, trx).await?;
                result.inserts += 1;
            }
        }
    }

    // 9. OutputTagMap (depends on OutputTag and Output)
    if let Some(output_tag_maps) = chunk.output_tag_maps {
        for incoming in &output_tag_maps {
            sync_map.output_tag_map.update_max(incoming.updated_at);
            sync_map.output_tag_map.count += 1;

            // Remap FKs (both required — fail loudly if unmapped)
            let local_tag_id = remap_required_fk(
                &sync_map.output_tag,
                incoming.output_tag_id,
                "outputTagMap",
                "output_tag_id",
            )?;
            let local_output_id = remap_required_fk(
                &sync_map.output,
                incoming.output_id,
                "outputTagMap",
                "output_id",
            )?;

            // Find by natural key: output_tag_id + output_id
            let existing = storage
                .find_output_tag_maps(
                    &FindOutputTagMapsArgs {
                        partial: OutputTagMapPartial {
                            output_tag_id: Some(local_tag_id),
                            output_id: Some(local_output_id),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            if let Some(local) = existing.into_iter().next() {
                if local.should_update(incoming) {
                    storage
                        .update_output_tag_map(
                            local.output_id,
                            local.output_tag_id,
                            &OutputTagMapPartial {
                                is_deleted: Some(incoming.is_deleted),
                                updated_at: Some(incoming.updated_at.max(local.updated_at)),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    result.updates += 1;
                }
            } else {
                let mut to_insert = incoming.clone();
                to_insert.output_tag_id = local_tag_id;
                to_insert.output_id = local_output_id;
                storage.insert_output_tag_map(&to_insert, trx).await?;
                result.inserts += 1;
            }
        }
    }

    // 10. Certificate (depends on User)
    if let Some(certificates) = chunk.certificates {
        for incoming in &certificates {
            sync_map.certificate.update_max(incoming.updated_at);
            sync_map.certificate.count += 1;

            let foreign_id = incoming.certificate_id;

            // Find by natural key: serial_number + certifier (unique per certificate)
            let existing = storage
                .find_certificates(
                    &FindCertificatesArgs {
                        partial: CertificatePartial {
                            user_id: Some(local_user_id),
                            serial_number: Some(incoming.serial_number.clone()),
                            certifier: Some(incoming.certifier.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            if let Some(local) = existing.into_iter().next() {
                if local.should_update(incoming) {
                    storage
                        .update_certificate(
                            local.certificate_id,
                            &CertificatePartial {
                                cert_type: Some(incoming.cert_type.clone()),
                                subject: Some(incoming.subject.clone()),
                                serial_number: Some(incoming.serial_number.clone()),
                                verifier: incoming.verifier.clone(),
                                revocation_outpoint: Some(incoming.revocation_outpoint.clone()),
                                signature: Some(incoming.signature.clone()),
                                is_deleted: Some(incoming.is_deleted),
                                updated_at: Some(incoming.updated_at.max(local.updated_at)),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    result.updates += 1;
                }
                sync_map
                    .certificate
                    .map_id(foreign_id, local.certificate_id)
                    .map_err(WalletError::Internal)?;
            } else {
                let mut to_insert = incoming.clone();
                to_insert.user_id = local_user_id;
                to_insert.certificate_id = 0;
                let local_id = storage.insert_certificate(&to_insert, trx).await?;
                sync_map
                    .certificate
                    .map_id(foreign_id, local_id)
                    .map_err(WalletError::Internal)?;
                result.inserts += 1;
            }
        }
    }

    // 11. CertificateField (depends on Certificate)
    if let Some(certificate_fields) = chunk.certificate_fields {
        for incoming in &certificate_fields {
            sync_map.certificate_field.update_max(incoming.updated_at);
            sync_map.certificate_field.count += 1;

            // Remap certificate_id FK (required — fail loudly if unmapped)
            let local_cert_id = remap_required_fk(
                &sync_map.certificate,
                incoming.certificate_id,
                "certificateField",
                "certificate_id",
            )?;

            // Find by natural key: certificate_id + field_name
            let existing = storage
                .find_certificate_fields(
                    &FindCertificateFieldsArgs {
                        partial: CertificateFieldPartial {
                            certificate_id: Some(local_cert_id),
                            field_name: Some(incoming.field_name.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            if let Some(local) = existing.into_iter().next() {
                if local.should_update(incoming) {
                    storage
                        .update_certificate_field(
                            local.certificate_id,
                            &local.field_name,
                            &CertificateFieldPartial {
                                field_value: Some(incoming.field_value.clone()),
                                master_key: Some(incoming.master_key.clone()),
                                updated_at: Some(incoming.updated_at.max(local.updated_at)),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    result.updates += 1;
                }
            } else {
                let mut to_insert = incoming.clone();
                to_insert.user_id = local_user_id;
                to_insert.certificate_id = local_cert_id;
                storage.insert_certificate_field(&to_insert, trx).await?;
                result.inserts += 1;
            }
        }
    }

    // 12. Commission (depends on Transaction)
    if let Some(commissions) = chunk.commissions {
        for incoming in &commissions {
            sync_map.commission.update_max(incoming.updated_at);
            sync_map.commission.count += 1;

            let foreign_id = incoming.commission_id;

            // Remap transaction_id FK (required — fail loudly if unmapped)
            let local_tx_id = remap_required_fk(
                &sync_map.transaction,
                incoming.transaction_id,
                "commission",
                "transaction_id",
            )?;

            // Find by natural key: transaction_id + key_offset
            let existing = storage
                .find_commissions(
                    &FindCommissionsArgs {
                        partial: CommissionPartial {
                            user_id: Some(local_user_id),
                            transaction_id: Some(local_tx_id),
                            key_offset: Some(incoming.key_offset.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            if let Some(local) = existing.into_iter().next() {
                if local.should_update(incoming) {
                    storage
                        .update_commission(
                            local.commission_id,
                            // TS merges only isRedeemed (EntityCommission.
                            // mergeExisting) — a commission's satoshis are
                            // fixed at creation.
                            &CommissionPartial {
                                is_redeemed: Some(incoming.is_redeemed),
                                updated_at: Some(incoming.updated_at.max(local.updated_at)),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    result.updates += 1;
                }
                sync_map
                    .commission
                    .map_id(foreign_id, local.commission_id)
                    .map_err(WalletError::Internal)?;
            } else {
                let mut to_insert = incoming.clone();
                to_insert.user_id = local_user_id;
                to_insert.transaction_id = local_tx_id;
                to_insert.commission_id = 0;
                let local_id = storage.insert_commission(&to_insert, trx).await?;
                sync_map
                    .commission
                    .map_id(foreign_id, local_id)
                    .map_err(WalletError::Internal)?;
                result.inserts += 1;
            }
        }
    }

    // 13. ProvenTxReq (depends on ProvenTx)
    if let Some(proven_tx_reqs) = chunk.proven_tx_reqs {
        for incoming in &proven_tx_reqs {
            sync_map.proven_tx_req.update_max(incoming.updated_at);
            sync_map.proven_tx_req.count += 1;

            let foreign_id = incoming.proven_tx_req_id;

            // Remap proven_tx_id FK if present (optional — None if unmapped)
            let local_proven_tx_id = incoming
                .proven_tx_id
                .and_then(|fk| sync_map.proven_tx.get_local_id(fk));

            // Remap incoming notify.transactionIds through sync_map.transaction,
            // dropping any foreign transaction IDs that do not map locally so a
            // remote peer cannot target unrelated local transactions (P0-3).
            let remapped_notify = remap_notify_json(&incoming.notify, &sync_map.transaction);

            // Find by natural key: txid
            let existing = storage
                .find_proven_tx_reqs(
                    &FindProvenTxReqsArgs {
                        partial: ProvenTxReqPartial {
                            txid: Some(incoming.txid.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            if let Some(local) = existing.into_iter().next() {
                let merged_notify = merge_notify_json(&local.notify, &remapped_notify);
                let merged_history = merge_history_json(&local.history, &incoming.history);
                let notify_changed = merged_notify != local.notify;
                let history_changed = merged_history != local.history;
                let incoming_newer = local.should_update(incoming);

                if incoming_newer || notify_changed || history_changed {
                    let local_terminal = is_terminal_req_status(&local.status);
                    let incoming_terminal = is_terminal_req_status(&incoming.status);
                    let allow_status_update =
                        incoming_newer && (!local_terminal || incoming_terminal);

                    storage
                        .update_proven_tx_req(
                            local.proven_tx_req_id,
                            &ProvenTxReqPartial {
                                proven_tx_id: if local.proven_tx_id.is_none() {
                                    local_proven_tx_id
                                } else {
                                    None
                                },
                                status: if allow_status_update {
                                    Some(incoming.status.clone())
                                } else {
                                    None
                                },
                                notified: if allow_status_update {
                                    Some(incoming.notified || local.notified)
                                } else {
                                    None
                                },
                                notify: if notify_changed {
                                    Some(merged_notify)
                                } else {
                                    None
                                },
                                history: if history_changed {
                                    Some(merged_history)
                                } else {
                                    None
                                },
                                updated_at: Some(incoming.updated_at.max(local.updated_at)),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    result.updates += 1;
                }
                sync_map
                    .proven_tx_req
                    .map_id(foreign_id, local.proven_tx_req_id)
                    .map_err(WalletError::Internal)?;
            } else {
                let mut to_insert = incoming.clone();
                to_insert.proven_tx_id = local_proven_tx_id;
                to_insert.proven_tx_req_id = 0;
                to_insert.notify = remapped_notify;
                to_insert.history = merge_history_json("{\"notes\":[]}", &incoming.history);
                let local_id = storage.insert_proven_tx_req(&to_insert, trx).await?;
                sync_map
                    .proven_tx_req
                    .map_id(foreign_id, local_id)
                    .map_err(WalletError::Internal)?;
                result.inserts += 1;
            }
        }
    }

    Ok(result)
}

fn is_terminal_req_status(status: &ProvenTxReqStatus) -> bool {
    matches!(
        status,
        ProvenTxReqStatus::Completed | ProvenTxReqStatus::DoubleSpend
    )
}

/// Remap `notify.transactionIds` through `tx_map`, dropping any unmapped
/// foreign IDs and deduplicating local IDs.
fn remap_notify_json(notify: &str, tx_map: &EntitySyncMap) -> String {
    let mut obj = match serde_json::from_str::<Value>(notify) {
        Ok(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    let mut local_ids: Vec<i64> = Vec::new();
    if let Some(arr) = obj.get("transactionIds").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(fid) = item.as_i64() {
                if let Some(lid) = tx_map.get_local_id(fid) {
                    if !local_ids.contains(&lid) {
                        local_ids.push(lid);
                    }
                }
            }
        }
    }
    obj.insert(
        "transactionIds".to_string(),
        Value::Array(local_ids.into_iter().map(Value::from).collect()),
    );
    serde_json::to_string(&Value::Object(obj)).unwrap_or_else(|_| "{\"transactionIds\":[]}".into())
}

/// Set-union `notify.transactionIds` from local and remapped incoming notify JSON.
fn merge_notify_json(local_notify: &str, remapped_incoming_notify: &str) -> String {
    let mut obj = match serde_json::from_str::<Value>(local_notify) {
        Ok(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    let mut merged: Vec<i64> = obj
        .get("transactionIds")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_i64()).collect())
        .unwrap_or_default();

    if let Ok(Value::Object(inc_map)) = serde_json::from_str::<Value>(remapped_incoming_notify) {
        if let Some(arr) = inc_map.get("transactionIds").and_then(|v| v.as_array()) {
            for id in arr.iter().filter_map(|v| v.as_i64()) {
                if !merged.contains(&id) {
                    merged.push(id);
                }
            }
        }
    }

    obj.insert(
        "transactionIds".to_string(),
        Value::Array(merged.into_iter().map(Value::from).collect()),
    );
    serde_json::to_string(&Value::Object(obj)).unwrap_or_else(|_| local_notify.to_string())
}

/// Merge `history.notes` from local and incoming JSON strings, normalizing
/// legacy array-shaped histories into `{"notes": [...]}`.
fn merge_history_json(local_history: &str, incoming_history: &str) -> String {
    fn extract_notes(raw: &str) -> (serde_json::Map<String, Value>, Vec<Value>) {
        match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(mut map)) => {
                let notes = map
                    .remove("notes")
                    .and_then(|v| v.as_array().cloned())
                    .unwrap_or_default();
                (map, notes)
            }
            Ok(Value::Array(arr)) => (serde_json::Map::new(), arr),
            _ => (serde_json::Map::new(), Vec::new()),
        }
    }

    let (mut base_map, mut notes) = extract_notes(local_history);
    let (_inc_map, inc_notes) = extract_notes(incoming_history);
    for note in inc_notes {
        if !notes.contains(&note) {
            notes.push(note);
        }
    }
    base_map.insert("notes".to_string(), Value::Array(notes));
    serde_json::to_string(&Value::Object(base_map))
        .unwrap_or_else(|_| json!({ "notes": [] }).to_string())
}

/// Result of processing a sync chunk.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSyncChunkResult {
    /// Whether the sync is complete (no more chunks pending).
    /// TS server may return `0`/`1` instead of `false`/`true`.
    #[serde(deserialize_with = "crate::serde_helpers::bool_from_int_or_bool")]
    pub done: bool,
    /// Latest updated_at timestamp seen in this chunk.
    #[serde(
        rename = "maxUpdated_at",
        default,
        with = "crate::serde_datetime::option"
    )]
    pub max_updated_at: Option<NaiveDateTime>,
    /// Number of entities inserted.
    pub inserts: i64,
    /// Number of entities updated.
    pub updates: i64,
}

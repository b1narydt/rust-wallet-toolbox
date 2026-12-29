//! BEEF construction from storage via recursive input chain walking.
//!
//! Builds a valid BEEF (BRC-62) for a given txid by recursively collecting
//! proven transactions and their merkle proofs from storage. This is needed
//! by the signer pipeline to build valid BEEF for transactions.

use std::collections::HashSet;
use std::io::Cursor;

use crate::error::{WalletError, WalletResult};
use crate::storage::find_args::*;
use crate::storage::traits::reader::StorageReader;
use crate::storage::traits::wallet_provider::WalletStorageProvider;

use bsv::transaction::beef::{Beef, BEEF_V2};
use bsv::transaction::beef_tx::BeefTx;
use bsv::transaction::chain_tracker::ChainTracker;
use bsv::transaction::merkle_path::MerklePath;
use bsv::transaction::transaction::Transaction as BsvTransaction;

/// Maximum ancestor chain depth traversed during recursive BEEF hydration.
///
/// Prevents stack/heap exhaustion and DB query amplification on deep unmined chains.
pub const MAX_BEEF_DEPTH: usize = 64;

/// Maximum distinct transactions collected into a single hydrated BEEF.
pub const MAX_BEEF_TXS: usize = 1024;

/// How to handle self-signed (wallet-created) transactions in BEEF construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustSelf {
    /// Trust transactions known to have been created by this wallet.
    /// Include them as txid-only entries without proof.
    Known,
    /// Trust both known and newly-created wallet transactions.
    KnownAndNew,
    /// Do not trust any self-signed transactions -- require full proofs.
    No,
}

/// Collected transaction data during recursive BEEF building.
struct CollectedTx {
    /// The raw transaction bytes.
    raw_tx: Vec<u8>,
    /// The txid of this transaction.
    txid: String,
    /// If proven, the merkle path bytes.
    merkle_path: Option<Vec<u8>>,
    /// Whether this is a txid-only entry (trusted, no raw_tx needed in BEEF).
    txid_only: bool,
    /// Stored inputBEEF from the transaction record (serialized BEEF containing ancestor proofs).
    input_beef: Option<Vec<u8>>,
}

/// Build a valid BEEF for `txid`, strictly scoping unmined `transactions` table
/// lookups to `user_id` (`proven_txs` is chain-public and remains global).
///
/// Always prefer this entrypoint over [`get_valid_beef_for_txid`] on any
/// authenticated multi-tenant wallet surface.
pub async fn get_valid_beef_for_txid_for_user(
    storage: &(dyn WalletStorageProvider + Send + Sync),
    user_id: i64,
    txid: &str,
    trust_self: TrustSelf,
    known_txids: &HashSet<String>,
) -> WalletResult<Option<Vec<u8>>> {
    let Some(beef) =
        build_beef_for_provider_inner(storage, Some(user_id), txid, trust_self, known_txids)
            .await?
    else {
        return Ok(None);
    };
    serialize_beef(&beef).map(Some)
}

/// Build a valid BEEF for the given txid by recursively walking input chains.
///
/// Looks up the txid in ProvenTx table first. If found with merkle_path, it's
/// a proven leaf. Otherwise looks up in Transaction table for raw_tx and
/// recurses into input txids.
///
/// Note: For authenticated multi-tenant callers, prefer
/// [`get_valid_beef_for_txid_for_user`] so unmined `transactions` rows are
/// strictly scoped to the caller's `user_id`.
///
/// Returns serialized BEEF bytes, or None if the transaction cannot be found.
pub async fn get_valid_beef_for_txid(
    storage: &(dyn WalletStorageProvider + Send + Sync),
    txid: &str,
    trust_self: TrustSelf,
    known_txids: &HashSet<String>,
) -> WalletResult<Option<Vec<u8>>> {
    let Some(beef) =
        build_beef_for_provider_inner(storage, None, txid, trust_self, known_txids).await?
    else {
        return Ok(None);
    };
    serialize_beef(&beef).map(Some)
}

/// Build a valid BEEF for `txid` and verify every embedded merkle proof root
/// against `chain_tracker` before returning (Issue #66).
///
/// Fails closed with `WalletError::InvalidParameter` if any stored `ProvenTx`
/// or ancestor `inputBEEF` contains a merkle root rejected by `chain_tracker`
/// (e.g., an orphaned/reorged block proof).
pub async fn get_valid_beef_for_txid_verified(
    storage: &(dyn WalletStorageProvider + Send + Sync),
    txid: &str,
    trust_self: TrustSelf,
    known_txids: &HashSet<String>,
    chain_tracker: &dyn ChainTracker,
) -> WalletResult<Option<Vec<u8>>> {
    let Some(beef) =
        build_beef_for_provider_inner(storage, None, txid, trust_self, known_txids).await?
    else {
        return Ok(None);
    };
    verify_beef_object_proofs(&beef, chain_tracker).await?;
    serialize_beef(&beef).map(Some)
}

/// Verify that every BUMP merkle proof in a serialized BEEF computes a merkle
/// root accepted by `chain_tracker` at its declared block height.
pub async fn verify_beef_proofs(
    beef_bytes: &[u8],
    chain_tracker: &dyn ChainTracker,
) -> WalletResult<()> {
    let mut cursor = Cursor::new(beef_bytes);
    let beef = Beef::from_binary(&mut cursor).map_err(|e| WalletError::InvalidParameter {
        parameter: "beef".to_string(),
        must_be: format!("valid binary BEEF: {e}"),
    })?;
    verify_beef_object_proofs(&beef, chain_tracker).await
}

async fn verify_beef_object_proofs(
    beef: &Beef,
    chain_tracker: &dyn ChainTracker,
) -> WalletResult<()> {
    for (idx, bump) in beef.bumps.iter().enumerate() {
        let computed_root = bump
            .compute_root(None)
            .map_err(|e| WalletError::InvalidParameter {
                parameter: "beef.bumps".to_string(),
                must_be: format!("valid merkle path at bump index {idx}: {e}"),
            })?;
        let valid = chain_tracker
            .is_valid_root_for_height(&computed_root, bump.block_height)
            .await
            .map_err(|e| {
                WalletError::Internal(format!(
                    "ChainTracker error validating BEEF bump {idx} at height {}: {e}",
                    bump.block_height
                ))
            })?;
        if !valid {
            return Err(WalletError::InvalidParameter {
                parameter: "beef.bumps".to_string(),
                must_be: format!(
                    "valid merkle root {computed_root} at height {} (rejected by ChainTracker)",
                    bump.block_height
                ),
            });
        }
    }
    Ok(())
}

/// TS-parity hydration entry point — `getBeefForTransaction` (TS
/// wallet-toolbox `storage/methods/getBeefForTransaction.ts`).
///
/// Returns the COMPLETE, parsed `Beef` directly (without redundant serialize +
/// re-parse round-trip), hydrated from storage's own rows (`ProvenTx` proofs,
/// `Transaction` `raw_tx` + stored `inputBEEF`). Fails closed if `txid` cannot
/// be hydrated.
///
/// `TrustSelf::No` — full raw txs + merkle proofs, no trust-elided txid-only
/// entries (#326 posture). Pass known txids only when the consumer has
/// declared them (they become txid-only entries).
pub async fn get_beef_for_transaction(
    storage: &(dyn WalletStorageProvider + Send + Sync),
    txid: &str,
    known_txids: &HashSet<String>,
) -> WalletResult<Beef> {
    build_beef_for_provider_inner(storage, None, txid, TrustSelf::No, known_txids)
        .await?
        .ok_or_else(|| {
            WalletError::Internal(format!(
                "getBeefForTransaction: storage cannot hydrate a BEEF for {txid} \
                 (not proven and no stored transaction)"
            ))
        })
}

/// Tenant-scoped `StorageReader` variant returning a parsed [`Beef`] directly
/// (zero redundant binary round-trip).
pub async fn get_beef_for_storage_reader_for_user<S: StorageReader + ?Sized>(
    storage: &S,
    user_id: i64,
    txid: &str,
    trust_self: TrustSelf,
    known_txids: &HashSet<String>,
) -> WalletResult<Option<Beef>> {
    let mut collected: Vec<CollectedTx> = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();
    collect_tx_bfs_reader(
        storage,
        Some(user_id),
        txid,
        trust_self,
        known_txids,
        &mut collected,
        &mut visited,
    )
    .await?;
    assemble_beef_from_collected(collected)
}

/// Tenant-scoped `StorageReader` variant returning serialized BEEF bytes.
///
/// Scopes all unmined `transactions` queries strictly to `user_id`.
pub async fn get_valid_beef_for_storage_reader_for_user<S: StorageReader + ?Sized>(
    storage: &S,
    user_id: i64,
    txid: &str,
    trust_self: TrustSelf,
    known_txids: &HashSet<String>,
) -> WalletResult<Option<Vec<u8>>> {
    let Some(beef) =
        get_beef_for_storage_reader_for_user(storage, user_id, txid, trust_self, known_txids)
            .await?
    else {
        return Ok(None);
    };
    serialize_beef(&beef).map(Some)
}

/// Variant accepting a `StorageReader` for use from within storage methods.
///
/// Uses the low-level `StorageReader` trait (with explicit `None` trx args)
/// instead of `WalletStorageProvider`. For authenticated paths, prefer
/// [`get_valid_beef_for_storage_reader_for_user`].
pub async fn get_valid_beef_for_storage_reader<S: StorageReader + ?Sized>(
    storage: &S,
    txid: &str,
    trust_self: TrustSelf,
    known_txids: &HashSet<String>,
) -> WalletResult<Option<Vec<u8>>> {
    let mut collected: Vec<CollectedTx> = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();
    collect_tx_bfs_reader(
        storage,
        None,
        txid,
        trust_self,
        known_txids,
        &mut collected,
        &mut visited,
    )
    .await?;
    let Some(beef) = assemble_beef_from_collected(collected)? else {
        return Ok(None);
    };
    serialize_beef(&beef).map(Some)
}

async fn build_beef_for_provider_inner(
    storage: &dyn WalletStorageProvider,
    user_id: Option<i64>,
    txid: &str,
    trust_self: TrustSelf,
    known_txids: &HashSet<String>,
) -> WalletResult<Option<Beef>> {
    let mut collected: Vec<CollectedTx> = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();

    collect_tx_bfs_provider(
        storage,
        user_id,
        txid,
        trust_self,
        known_txids,
        &mut collected,
        &mut visited,
    )
    .await?;

    assemble_beef_from_collected(collected)
}

/// Maximum number of txids queried per SQL `IN (...)` batch during BEEF frontier traversal.
const BEEF_BATCH_CHUNK_SIZE: usize = 100;

/// Process one chunk of unvisited frontier txids given batch-fetched `ProvenTx` and
/// `Transaction` maps, appending resolved entries to `collected` and discovering the
/// next BFS frontier level.
#[allow(clippy::too_many_arguments)]
fn process_beef_batch(
    chunk: &[String],
    mut proven_map: std::collections::HashMap<String, crate::tables::ProvenTx>,
    mut tx_map: std::collections::HashMap<String, crate::tables::Transaction>,
    trust_self: TrustSelf,
    known_txids: &HashSet<String>,
    collected: &mut Vec<CollectedTx>,
    visited: &mut HashSet<String>,
    next_frontier: &mut Vec<String>,
    next_seen: &mut HashSet<String>,
) -> WalletResult<()> {
    for cur_txid in chunk {
        if let Some(ptx) = proven_map.remove(cur_txid.as_str()) {
            if trust_self == TrustSelf::Known {
                collected.push(CollectedTx {
                    raw_tx: Vec::new(),
                    txid: cur_txid.clone(),
                    merkle_path: None,
                    txid_only: true,
                    input_beef: None,
                });
            } else {
                collected.push(CollectedTx {
                    raw_tx: ptx.raw_tx,
                    txid: cur_txid.clone(),
                    merkle_path: Some(ptx.merkle_path),
                    txid_only: false,
                    input_beef: None,
                });
            }
            continue;
        }

        let Some(tx_record) = tx_map.remove(cur_txid.as_str()) else {
            if known_txids.contains(cur_txid.as_str()) {
                collected.push(CollectedTx {
                    raw_tx: Vec::new(),
                    txid: cur_txid.clone(),
                    merkle_path: None,
                    txid_only: true,
                    input_beef: None,
                });
            }
            continue;
        };

        if trust_self == TrustSelf::Known {
            collected.push(CollectedTx {
                raw_tx: Vec::new(),
                txid: cur_txid.clone(),
                merkle_path: None,
                txid_only: true,
                input_beef: None,
            });
            continue;
        }

        let Some(raw_tx) = tx_record.raw_tx else {
            if known_txids.contains(cur_txid.as_str()) {
                collected.push(CollectedTx {
                    raw_tx: Vec::new(),
                    txid: cur_txid.clone(),
                    merkle_path: None,
                    txid_only: true,
                    input_beef: None,
                });
            }
            continue;
        };

        let stored_input_beef = tx_record.input_beef.filter(|ib| !ib.is_empty());

        let bsv_tx = {
            let mut cursor = Cursor::new(&raw_tx);
            BsvTransaction::from_binary(&mut cursor).map_err(|e| {
                WalletError::Internal(format!("Failed to parse raw_tx for {cur_txid}: {e}"))
            })?
        };

        for input in &bsv_tx.inputs {
            if let Some(ref source_txid) = input.source_txid {
                if visited.contains(source_txid.as_str()) {
                    continue;
                }
                if known_txids.contains(source_txid.as_str()) {
                    if visited.len() >= MAX_BEEF_TXS {
                        return Err(WalletError::InvalidParameter {
                            parameter: "beef".to_string(),
                            must_be: format!("at most {MAX_BEEF_TXS} transactions per BEEF"),
                        });
                    }
                    visited.insert(source_txid.clone());
                    collected.push(CollectedTx {
                        raw_tx: Vec::new(),
                        txid: source_txid.clone(),
                        merkle_path: None,
                        txid_only: true,
                        input_beef: None,
                    });
                } else if next_seen.insert(source_txid.clone()) {
                    next_frontier.push(source_txid.clone());
                }
            }
        }

        collected.push(CollectedTx {
            raw_tx,
            txid: cur_txid.clone(),
            merkle_path: None,
            txid_only: false,
            input_beef: stored_input_beef,
        });
    }

    Ok(())
}

/// Collect transaction data for BEEF construction via batched BFS frontier queries (#70).
///
/// Walks the input graph level-by-level, batch-fetching `proven_txs` and `transactions`
/// with `txids: Some(chunk)` (omitting `raw_tx`/`input_beef` in `TrustSelf::Known` mode)
/// and skipping any `ProvenTx` whose `merkle_path` was cleared by reorg invalidation (#66).
async fn collect_tx_bfs_provider(
    storage: &dyn WalletStorageProvider,
    user_id: Option<i64>,
    root_txid: &str,
    trust_self: TrustSelf,
    known_txids: &HashSet<String>,
    collected: &mut Vec<CollectedTx>,
    visited: &mut HashSet<String>,
) -> WalletResult<()> {
    let mut frontier = vec![root_txid.to_string()];
    let mut depth = 0usize;

    while !frontier.is_empty() {
        if depth > MAX_BEEF_DEPTH {
            return Err(WalletError::InvalidParameter {
                parameter: "beef".to_string(),
                must_be: format!(
                    "ancestor depth <= {MAX_BEEF_DEPTH} (exceeded while resolving {})",
                    frontier[0]
                ),
            });
        }

        let mut batch = Vec::with_capacity(frontier.len());
        for txid in frontier.drain(..) {
            if visited.contains(&txid) {
                continue;
            }
            if visited.len() >= MAX_BEEF_TXS {
                return Err(WalletError::InvalidParameter {
                    parameter: "beef".to_string(),
                    must_be: format!("at most {MAX_BEEF_TXS} transactions per BEEF"),
                });
            }
            visited.insert(txid.clone());
            batch.push(txid);
        }

        let mut next_frontier = Vec::new();
        let mut next_seen = HashSet::new();

        for chunk in batch.chunks(BEEF_BATCH_CHUNK_SIZE) {
            let proven_rows = storage
                .find_proven_txs(&FindProvenTxsArgs {
                    txids: Some(chunk.to_vec()),
                    no_raw_tx: trust_self == TrustSelf::Known,
                    ..Default::default()
                })
                .await?;
            // Skip any ProvenTx whose merkle_path was cleared on reorg invalidation (#66).
            let mut proven_map = std::collections::HashMap::with_capacity(proven_rows.len());
            for ptx in proven_rows {
                if !ptx.merkle_path.is_empty() {
                    proven_map.entry(ptx.txid.clone()).or_insert(ptx);
                }
            }

            let unproven: Vec<String> = chunk
                .iter()
                .filter(|t| !proven_map.contains_key(t.as_str()))
                .cloned()
                .collect();

            let mut tx_map = std::collections::HashMap::new();
            if !unproven.is_empty() {
                let tx_rows = storage
                    .find_transactions(&FindTransactionsArgs {
                        partial: TransactionPartial {
                            user_id,
                            ..Default::default()
                        },
                        txids: Some(unproven),
                        no_raw_tx: trust_self == TrustSelf::Known,
                        ..Default::default()
                    })
                    .await?;
                for row in tx_rows {
                    let Some(ref row_txid) = row.txid else {
                        continue;
                    };
                    let replace =
                        tx_map
                            .get(row_txid)
                            .is_none_or(|prev: &crate::tables::Transaction| {
                                prev.raw_tx.is_none() && row.raw_tx.is_some()
                            });
                    if replace {
                        tx_map.insert(row_txid.clone(), row);
                    }
                }
            }

            process_beef_batch(
                chunk,
                proven_map,
                tx_map,
                trust_self,
                known_txids,
                collected,
                visited,
                &mut next_frontier,
                &mut next_seen,
            )?;
        }

        frontier = next_frontier;
        depth += 1;
    }

    Ok(())
}

/// Assemble a sorted `Beef` struct from collected transactions.
///
/// Assembles through the SDK's merge semantics (the shapes TS
/// `getBeefForTransaction` produces by building on a `Beef`):
///   * bumps go through `merge_bump`, which dedups identical bumps by
///     (block height, computed root) and combines their leaves;
///   * transactions go through `merge_raw_tx` / txid-only presence checks,
///     so a tx also carried by a stored inputBEEF cannot appear twice;
///   * `sort_txs()` runs so ancestors precede children on the wire.
fn assemble_beef_from_collected(collected: Vec<CollectedTx>) -> WalletResult<Option<Beef>> {
    if collected.is_empty() {
        return Ok(None);
    }

    let mut beef = Beef::new(BEEF_V2);

    for ctx in &collected {
        if ctx.txid_only {
            if beef.find_txid(&ctx.txid).is_none() {
                beef.txs.push(BeefTx::from_txid(ctx.txid.clone()));
            }
            continue;
        }

        let bump_index = if let Some(ref mp_bytes) = ctx.merkle_path {
            let mp = {
                let mut cursor = Cursor::new(mp_bytes);
                MerklePath::from_binary(&mut cursor).map_err(|e| {
                    WalletError::Internal(format!(
                        "Failed to parse merkle_path for {}: {}",
                        ctx.txid, e
                    ))
                })?
            };
            let idx = beef.merge_bump(&mp).map_err(|e| {
                WalletError::Internal(format!("Failed to merge bump for {}: {}", ctx.txid, e))
            })?;
            Some(idx)
        } else {
            None
        };

        beef.merge_raw_tx(&ctx.raw_tx, bump_index).map_err(|e| {
            WalletError::Internal(format!("Failed to merge raw_tx for {}: {}", ctx.txid, e))
        })?;

        // Merge stored inputBEEF (ancestor proof chains for this transaction's inputs)
        if let Some(ref ib) = ctx.input_beef {
            beef.merge_beef_from_binary(ib).map_err(|e| {
                WalletError::Internal(format!(
                    "Failed to merge stored inputBEEF for {}: {}",
                    ctx.txid, e
                ))
            })?;
        }
    }

    // Ancestors before children on the wire (the SDK's plain to_binary does
    // not sort, unlike TS).
    beef.sort_txs();

    Ok(Some(beef))
}

fn serialize_beef(beef: &Beef) -> WalletResult<Vec<u8>> {
    let mut buf = Vec::new();
    beef.to_binary(&mut buf)
        .map_err(|e| WalletError::Internal(format!("Failed to serialize BEEF: {e}")))?;
    Ok(buf)
}

/// Collect transaction data via batched BFS frontier queries using `StorageReader` (#70, #66).
///
/// Used by `get_valid_beef_for_storage_reader*` which is called from within
/// storage method implementations where `WalletStorageProvider` isn't available.
async fn collect_tx_bfs_reader<S: StorageReader + ?Sized>(
    storage: &S,
    user_id: Option<i64>,
    root_txid: &str,
    trust_self: TrustSelf,
    known_txids: &HashSet<String>,
    collected: &mut Vec<CollectedTx>,
    visited: &mut HashSet<String>,
) -> WalletResult<()> {
    let mut frontier = vec![root_txid.to_string()];
    let mut depth = 0usize;

    while !frontier.is_empty() {
        if depth > MAX_BEEF_DEPTH {
            return Err(WalletError::InvalidParameter {
                parameter: "beef".to_string(),
                must_be: format!(
                    "ancestor depth <= {MAX_BEEF_DEPTH} (exceeded while resolving {})",
                    frontier[0]
                ),
            });
        }

        let mut batch = Vec::with_capacity(frontier.len());
        for txid in frontier.drain(..) {
            if visited.contains(&txid) {
                continue;
            }
            if visited.len() >= MAX_BEEF_TXS {
                return Err(WalletError::InvalidParameter {
                    parameter: "beef".to_string(),
                    must_be: format!("at most {MAX_BEEF_TXS} transactions per BEEF"),
                });
            }
            visited.insert(txid.clone());
            batch.push(txid);
        }

        let mut next_frontier = Vec::new();
        let mut next_seen = HashSet::new();

        for chunk in batch.chunks(BEEF_BATCH_CHUNK_SIZE) {
            let proven_rows = storage
                .find_proven_txs(
                    &FindProvenTxsArgs {
                        txids: Some(chunk.to_vec()),
                        no_raw_tx: trust_self == TrustSelf::Known,
                        ..Default::default()
                    },
                    None,
                )
                .await?;
            // Skip any ProvenTx whose merkle_path was cleared on reorg invalidation (#66).
            let mut proven_map = std::collections::HashMap::with_capacity(proven_rows.len());
            for ptx in proven_rows {
                if !ptx.merkle_path.is_empty() {
                    proven_map.entry(ptx.txid.clone()).or_insert(ptx);
                }
            }

            let unproven: Vec<String> = chunk
                .iter()
                .filter(|t| !proven_map.contains_key(t.as_str()))
                .cloned()
                .collect();

            let mut tx_map = std::collections::HashMap::new();
            if !unproven.is_empty() {
                let tx_rows = storage
                    .find_transactions(
                        &FindTransactionsArgs {
                            partial: TransactionPartial {
                                user_id,
                                ..Default::default()
                            },
                            txids: Some(unproven),
                            no_raw_tx: trust_self == TrustSelf::Known,
                            ..Default::default()
                        },
                        None,
                    )
                    .await?;
                for row in tx_rows {
                    let Some(ref row_txid) = row.txid else {
                        continue;
                    };
                    let replace =
                        tx_map
                            .get(row_txid)
                            .is_none_or(|prev: &crate::tables::Transaction| {
                                prev.raw_tx.is_none() && row.raw_tx.is_some()
                            });
                    if replace {
                        tx_map.insert(row_txid.clone(), row);
                    }
                }
            }

            process_beef_batch(
                chunk,
                proven_map,
                tx_map,
                trust_self,
                known_txids,
                collected,
                visited,
                &mut next_frontier,
                &mut next_seen,
            )?;
        }

        frontier = next_frontier;
        depth += 1;
    }

    Ok(())
}

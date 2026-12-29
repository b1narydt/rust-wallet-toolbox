//! listOutputs query with BEEF construction and specOp handling.
//!
//! Ported from wallet-toolbox/src/storage/methods/listOutputsKnex.ts.
//! Translates bsv-sdk `ListOutputsArgs` into low-level storage queries,
//! returning `ListOutputsResult` with optional BEEF provenance.

use std::collections::{HashMap, HashSet};

use bsv::transaction::beef::{Beef, BEEF_V1};
use bsv::wallet::interfaces::{
    ListOutputsArgs, ListOutputsResult, Output as SdkOutput, OutputInclude, QueryMode,
};

use crate::error::{WalletError, WalletResult};
use crate::services::traits::WalletServices;
use crate::status::TransactionStatus;
use crate::storage::beef::{get_beef_for_storage_reader_for_user, TrustSelf};
use crate::storage::find_args::{
    FindOutputBasketsArgs, FindOutputTagMapsArgs, FindOutputTagsArgs, FindOutputsArgs,
    FindTransactionsArgs, FindTxLabelMapsArgs, FindTxLabelsArgs, OutputBasketPartial,
    OutputPartial, OutputTagMapPartial, OutputTagPartial, Paged, TransactionPartial,
    TxLabelMapPartial, TxLabelPartial,
};
use crate::storage::traits::reader::StorageReader;
use crate::storage::traits::reader_writer::StorageReaderWriter;
use crate::storage::TrxToken;
use crate::tables::Output;
use crate::wallet::types::{
    SPEC_OP_INVALID_CHANGE, SPEC_OP_SET_WALLET_CHANGE_PARAMS, SPEC_OP_WALLET_BALANCE,
};

/// Maximum number of IDs per SQL `IN (...)` batch query (stays well below
/// SQLite's default 999 host-parameter limit).
const ENRICHMENT_IN_CHUNK_SIZE: usize = 500;

// ---------------------------------------------------------------------------
// SpecOp dispatch for list_outputs
// ---------------------------------------------------------------------------

/// Special operations routed through list_outputs via basket name overloading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListOutputsSpecOp {
    /// Sum spendable satoshis in the effective basket.
    WalletBalance,
    /// Check UTXOs against network and tag/release invalid ones.
    InvalidChange,
    /// Update change output parameters on the default basket.
    SetChangeParams,
}

/// Resolve whether a list_outputs call is a specOp based on basket name or tags.
///
/// Returns (specOp, effective_basket, effective_tags). If no specOp is detected,
/// `specOp` is `None` and the basket/tags are returned unchanged.
pub fn resolve_list_outputs_spec_op(
    basket: &str,
    tags: &[String],
) -> (Option<ListOutputsSpecOp>, String, Vec<String>) {
    // Check basket-based specOps first
    match basket {
        b if b == SPEC_OP_WALLET_BALANCE => {
            return (
                Some(ListOutputsSpecOp::WalletBalance),
                "default".to_string(),
                tags.to_vec(),
            );
        }
        b if b == SPEC_OP_INVALID_CHANGE => {
            return (
                Some(ListOutputsSpecOp::InvalidChange),
                "default".to_string(),
                tags.to_vec(),
            );
        }
        b if b == SPEC_OP_SET_WALLET_CHANGE_PARAMS => {
            return (
                Some(ListOutputsSpecOp::SetChangeParams),
                "default".to_string(),
                tags.to_vec(),
            );
        }
        _ => {}
    }

    // Check tag-based specOps
    if tags.iter().any(|t| t == SPEC_OP_WALLET_BALANCE) {
        let filtered: Vec<String> = tags
            .iter()
            .filter(|t| t.as_str() != SPEC_OP_WALLET_BALANCE)
            .cloned()
            .collect();
        return (
            Some(ListOutputsSpecOp::WalletBalance),
            basket.to_string(),
            filtered,
        );
    }

    (None, basket.to_string(), tags.to_vec())
}

/// Handle the WalletBalance specOp: sum satoshis of all spendable outputs.
async fn handle_wallet_balance(
    storage: &dyn StorageReader,
    user_id: i64,
    basket_name: &str,
    trx: Option<&TrxToken>,
) -> WalletResult<ListOutputsResult> {
    let baskets = storage
        .find_output_baskets(
            &FindOutputBasketsArgs {
                partial: OutputBasketPartial {
                    user_id: Some(user_id),
                    name: Some(basket_name.to_string()),
                    ..Default::default()
                },
                ..Default::default()
            },
            trx,
        )
        .await?;

    if baskets.is_empty() {
        return Ok(ListOutputsResult {
            total_outputs: 0,
            beef: None,
            outputs: vec![],
        });
    }

    let basket_id = baskets[0].basket_id;

    let outputs = storage
        .find_outputs(
            &FindOutputsArgs {
                partial: OutputPartial {
                    user_id: Some(user_id),
                    basket_id: Some(basket_id),
                    spendable: Some(true),
                    ..Default::default()
                },
                tx_status: Some(TX_STATUS_ALLOWED.to_vec()),
                no_script: true,
                ..Default::default()
            },
            trx,
        )
        .await?;

    let total_satoshis: u64 = outputs.iter().fold(0u64, |acc, o| {
        acc.saturating_add(u64::try_from(o.satoshis).unwrap_or(0))
    });

    let sdk_outputs: Vec<SdkOutput> = outputs
        .iter()
        .map(|o| SdkOutput {
            satoshis: u64::try_from(o.satoshis).unwrap_or(0),
            spendable: o.spendable,
            outpoint: format!("{}.{}", o.txid.as_deref().unwrap_or(""), o.vout),
            locking_script: None,
            custom_instructions: None,
            tags: None,
            labels: None,
        })
        .collect();

    // ListOutputsResult.total_outputs is constrained to u32 by the BRC-100 SDK
    // interface; saturate at u32::MAX instead of wrapping modulo 2^32 for
    // balances exceeding 42.95 BSV. Callers needing full u64 precision should
    // sum `result.outputs` (see `Wallet::balance_and_utxos`).
    let total_outputs = u32::try_from(total_satoshis).unwrap_or(u32::MAX);

    Ok(ListOutputsResult {
        total_outputs,
        beef: None,
        outputs: sdk_outputs,
    })
}

/// Handle the InvalidChange specOp: identify and optionally release invalid outputs.
///
/// Mirrors TS `specOpInvalidChange`:
/// - When `"all"` is in `tags`, checks all spendable outputs across baskets;
///   otherwise checks spendable change outputs in `basket_name` (`"default"`).
/// - When `services` is provided, verifies UTXO liveness via `services.is_utxo`.
///   Inconclusive provider responses (`Err(_)`) are treated conservatively as
///   unknown and never marked unspendable.
/// - When `"release"` is in `tags`, invalid outputs are updated to `spendable = false`.
async fn handle_invalid_change(
    storage: &dyn StorageReaderWriter,
    user_id: i64,
    basket_name: &str,
    tags: &[String],
    services: Option<&dyn WalletServices>,
    trx: Option<&TrxToken>,
) -> WalletResult<ListOutputsResult> {
    let release = tags.iter().any(|t| t == "release");
    let check_all = tags.iter().any(|t| t == "all");

    let basket_id = if check_all {
        None
    } else {
        let baskets = storage
            .find_output_baskets(
                &FindOutputBasketsArgs {
                    partial: OutputBasketPartial {
                        user_id: Some(user_id),
                        name: Some(basket_name.to_string()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                trx,
            )
            .await?;

        if baskets.is_empty() {
            return Ok(ListOutputsResult {
                total_outputs: 0,
                beef: None,
                outputs: vec![],
            });
        }
        Some(baskets[0].basket_id)
    };

    let outputs = storage
        .find_outputs(
            &FindOutputsArgs {
                partial: OutputPartial {
                    user_id: Some(user_id),
                    basket_id,
                    spendable: Some(true),
                    change: if check_all { None } else { Some(true) },
                    ..Default::default()
                },
                tx_status: Some(TX_STATUS_ALLOWED.to_vec()),
                no_script: false,
                ..Default::default()
            },
            trx,
        )
        .await?;

    // Batch-fetch raw transactions for outputs missing an inline locking_script
    // so we can still verify UTXO liveness via services.is_utxo.
    let mut raw_tx_by_txid: HashMap<String, Vec<u8>> = HashMap::new();
    if services.is_some() {
        let mut missing_txids: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for o in &outputs {
            if o.locking_script.is_none() {
                if let Some(ref txid) = o.txid {
                    if seen.insert(txid.as_str()) {
                        missing_txids.push(txid.clone());
                    }
                }
            }
        }
        for chunk in missing_txids.chunks(ENRICHMENT_IN_CHUNK_SIZE) {
            let txs = storage
                .find_transactions(
                    &FindTransactionsArgs {
                        partial: TransactionPartial {
                            user_id: Some(user_id),
                            ..Default::default()
                        },
                        txids: Some(chunk.to_vec()),
                        no_raw_tx: false,
                        ..Default::default()
                    },
                    trx,
                )
                .await?;
            for tx in txs {
                if let (Some(txid), Some(raw)) = (tx.txid, tx.raw_tx) {
                    raw_tx_by_txid.insert(txid, raw);
                }
            }
        }
    }

    let mut invalid_outputs: Vec<SdkOutput> = Vec::new();

    for o in &outputs {
        let mut is_invalid = false;

        let Some(ref txid) = o.txid else {
            if release && o.spendable {
                storage
                    .update_output(
                        o.output_id,
                        &OutputPartial {
                            spendable: Some(false),
                            ..Default::default()
                        },
                        trx,
                    )
                    .await?;
            }
            invalid_outputs.push(SdkOutput {
                satoshis: u64::try_from(o.satoshis).unwrap_or(0),
                spendable: if release { false } else { o.spendable },
                outpoint: format!(".{}", o.vout),
                locking_script: None,
                custom_instructions: None,
                tags: None,
                labels: None,
            });
            continue;
        };

        if o.vout < 0 || o.satoshis <= 0 {
            is_invalid = true;
        } else if let Some(svc) = services {
            let script_opt: Option<Vec<u8>> = o.locking_script.clone().or_else(|| {
                raw_tx_by_txid.get(txid).and_then(|raw| {
                    let mut cursor = std::io::Cursor::new(raw);
                    bsv::transaction::transaction::Transaction::from_binary(&mut cursor)
                        .ok()
                        .and_then(|parsed| {
                            parsed
                                .outputs
                                .get(o.vout as usize)
                                .map(|out| out.locking_script.to_binary())
                        })
                })
            });

            if let Some(script) = script_opt {
                match svc.is_utxo(&script, txid, o.vout as u32).await {
                    Ok(true) => {}
                    Ok(false) => {
                        is_invalid = true;
                    }
                    Err(_) => {
                        // Inconclusive / provider outage — never treat Unknown as spent.
                    }
                }
            }
        }

        if is_invalid {
            let new_spendable = if release {
                if o.spendable {
                    storage
                        .update_output(
                            o.output_id,
                            &OutputPartial {
                                spendable: Some(false),
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                }
                false
            } else {
                o.spendable
            };

            invalid_outputs.push(SdkOutput {
                satoshis: u64::try_from(o.satoshis).unwrap_or(0),
                spendable: new_spendable,
                outpoint: format!("{txid}.{}", o.vout),
                locking_script: None,
                custom_instructions: None,
                tags: None,
                labels: None,
            });
        }
    }

    Ok(ListOutputsResult {
        total_outputs: u32::try_from(invalid_outputs.len()).unwrap_or(u32::MAX),
        beef: None,
        outputs: invalid_outputs,
    })
}

/// Handle the SetChangeParams specOp: update change parameters on the default basket.
async fn handle_set_change_params(
    storage: &dyn StorageReaderWriter,
    user_id: i64,
    tags: &[String],
    trx: Option<&TrxToken>,
) -> WalletResult<ListOutputsResult> {
    let count: i64 = tags.first().and_then(|t| t.parse().ok()).unwrap_or(0);
    let satoshis: i64 = tags.get(1).and_then(|t| t.parse().ok()).unwrap_or(0);

    let baskets = storage
        .find_output_baskets(
            &FindOutputBasketsArgs {
                partial: OutputBasketPartial {
                    user_id: Some(user_id),
                    name: Some("default".to_string()),
                    ..Default::default()
                },
                ..Default::default()
            },
            trx,
        )
        .await?;

    if let Some(basket) = baskets.first() {
        storage
            .update_output_basket(
                basket.basket_id,
                &OutputBasketPartial {
                    number_of_desired_utxos: Some(count),
                    minimum_desired_utxo_value: Some(satoshis),
                    ..Default::default()
                },
                trx,
            )
            .await?;
    }

    Ok(ListOutputsResult {
        total_outputs: 0,
        beef: None,
        outputs: vec![],
    })
}

/// Execute a listOutputs query with specOp support against a read-write storage backend.
///
/// This version takes `StorageReaderWriter` to support SetChangeParams and
/// InvalidChange specOps without network services.
pub async fn list_outputs_rw(
    storage: &dyn StorageReaderWriter,
    auth: &str,
    user_id: i64,
    args: &ListOutputsArgs,
    trx: Option<&TrxToken>,
) -> WalletResult<ListOutputsResult> {
    list_outputs_rw_with_services(storage, auth, user_id, args, None, trx).await
}

/// Execute a listOutputs query with specOp support and optional `WalletServices`
/// access (required for network UTXO verification in `SPEC_OP_INVALID_CHANGE`).
pub async fn list_outputs_rw_with_services(
    storage: &dyn StorageReaderWriter,
    auth: &str,
    user_id: i64,
    args: &ListOutputsArgs,
    services: Option<&dyn WalletServices>,
    trx: Option<&TrxToken>,
) -> WalletResult<ListOutputsResult> {
    let (spec_op, effective_basket, effective_tags) =
        resolve_list_outputs_spec_op(&args.basket, &args.tags);

    if let Some(op) = spec_op {
        return match op {
            ListOutputsSpecOp::WalletBalance => {
                handle_wallet_balance(storage, user_id, &effective_basket, trx).await
            }
            ListOutputsSpecOp::InvalidChange => {
                handle_invalid_change(
                    storage,
                    user_id,
                    &effective_basket,
                    &effective_tags,
                    services,
                    trx,
                )
                .await
            }
            ListOutputsSpecOp::SetChangeParams => {
                handle_set_change_params(storage, user_id, &effective_tags, trx).await
            }
        };
    }

    // Fall through to normal query path
    list_outputs(storage, auth, user_id, args, trx).await
}

/// Allowed transaction statuses for outputs to be visible in list results.
const TX_STATUS_ALLOWED: &[TransactionStatus] = &[
    TransactionStatus::Completed,
    TransactionStatus::Unproven,
    TransactionStatus::Nosend,
    TransactionStatus::Sending,
];

/// Execute a listOutputs query against the given storage reader.
///
/// Translates the bsv-sdk `ListOutputsArgs` to low-level find/count calls,
/// applying basket filtering, tag filtering, pagination, and optional includes
/// (locking scripts, custom instructions, tags, labels, and `EntireTransactions` BEEF).
pub async fn list_outputs(
    storage: &dyn StorageReader,
    _auth: &str,
    user_id: i64,
    args: &ListOutputsArgs,
    trx: Option<&TrxToken>,
) -> WalletResult<ListOutputsResult> {
    let limit = i64::from(args.limit.unwrap_or(10));
    let raw_offset = args.offset.unwrap_or(0);
    if raw_offset == i64::MIN {
        return Err(WalletError::InvalidParameter {
            parameter: "offset".to_string(),
            must_be: "greater than i64::MIN".to_string(),
        });
    }
    let descending = raw_offset < 0;
    let offset = if raw_offset < 0 {
        (-raw_offset) - 1
    } else {
        raw_offset
    };

    let include_locking_scripts = matches!(args.include, Some(OutputInclude::LockingScripts))
        || matches!(args.include, Some(OutputInclude::EntireTransactions));
    let include_transactions = matches!(args.include, Some(OutputInclude::EntireTransactions));
    let include_custom_instructions = *args.include_custom_instructions;
    let include_tags_flag = *args.include_tags;
    let include_labels_flag = *args.include_labels;

    let is_query_mode_all = matches!(args.tag_query_mode, Some(QueryMode::All));

    // Resolve basket name to basket_id
    let basket_name = &args.basket;
    let mut basket_id: Option<i64> = None;

    if !basket_name.is_empty() {
        let baskets = storage
            .find_output_baskets(
                &FindOutputBasketsArgs {
                    partial: OutputBasketPartial {
                        user_id: Some(user_id),
                        name: Some(basket_name.clone()),
                        is_deleted: Some(false),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                trx,
            )
            .await?;

        if baskets.len() != 1 {
            // Basket not found -- return empty result
            return Ok(ListOutputsResult {
                total_outputs: 0,
                beef: None,
                outputs: vec![],
            });
        }
        basket_id = Some(baskets[0].basket_id);
    }

    // Deduplicate tag names before resolving to tag IDs in batched IN queries
    // so duplicate inputs don't break "all" mode length checks and we avoid N+1 SQL.
    let mut unique_tags: Vec<String> = Vec::with_capacity(args.tags.len());
    let mut seen_tag_names = HashSet::with_capacity(args.tags.len());
    for tag in &args.tags {
        if seen_tag_names.insert(tag.as_str()) {
            unique_tags.push(tag.clone());
        }
    }
    let mut tag_ids: Vec<i64> = Vec::new();

    if !unique_tags.is_empty() {
        let mut seen_tag_ids = HashSet::new();
        for chunk in unique_tags.chunks(ENRICHMENT_IN_CHUNK_SIZE) {
            let found = storage
                .find_output_tags(
                    &FindOutputTagsArgs {
                        partial: OutputTagPartial {
                            user_id: Some(user_id),
                            is_deleted: Some(false),
                            ..Default::default()
                        },
                        tags: Some(chunk.to_vec()),
                        ..Default::default()
                    },
                    trx,
                )
                .await?;
            for ot in found {
                if seen_tag_ids.insert(ot.output_tag_id) {
                    tag_ids.push(ot.output_tag_id);
                }
            }
        }
    }

    // Short-circuit: "all" mode requires all unique tags present
    if is_query_mode_all && tag_ids.len() < unique_tags.len() {
        return Ok(ListOutputsResult {
            total_outputs: 0,
            beef: None,
            outputs: vec![],
        });
    }

    // Short-circuit: "any" mode with no matching tags
    if !is_query_mode_all && tag_ids.is_empty() && !unique_tags.is_empty() {
        return Ok(ListOutputsResult {
            total_outputs: 0,
            beef: None,
            outputs: vec![],
        });
    }

    let sql_tag_ids = if unique_tags.is_empty() {
        None
    } else {
        Some(tag_ids.clone())
    };

    // Build the output query with pre-pagination SQL tag filtering
    let find_args = FindOutputsArgs {
        partial: OutputPartial {
            user_id: Some(user_id),
            basket_id,
            spendable: Some(true),
            ..Default::default()
        },
        tx_status: Some(TX_STATUS_ALLOWED.to_vec()),
        tag_ids: sql_tag_ids.clone(),
        tag_query_mode_all: is_query_mode_all,
        paged: Some(Paged { limit, offset }),
        descending,
        no_script: !include_locking_scripts,
        ..Default::default()
    };

    let filtered_outputs: Vec<Output> = storage.find_outputs(&find_args, trx).await?;

    // Get total count for pagination (avoid returning `offset` on empty out-of-range pages).
    let total_outputs = if !filtered_outputs.is_empty() && filtered_outputs.len() < limit as usize {
        u32::try_from(offset)
            .unwrap_or(u32::MAX)
            .saturating_add(u32::try_from(filtered_outputs.len()).unwrap_or(u32::MAX))
    } else if filtered_outputs.is_empty() && offset == 0 {
        0
    } else {
        let count_args = FindOutputsArgs {
            partial: OutputPartial {
                user_id: Some(user_id),
                basket_id,
                spendable: Some(true),
                ..Default::default()
            },
            tx_status: Some(TX_STATUS_ALLOWED.to_vec()),
            tag_ids: sql_tag_ids,
            tag_query_mode_all: is_query_mode_all,
            no_script: true,
            ..Default::default()
        };
        let total = storage.count_outputs(&count_args, trx).await?;
        u32::try_from(total).unwrap_or(u32::MAX)
    };

    // Batch-fetch output tags for the page (eliminates N+1 queries)
    let mut tags_by_output: HashMap<i64, Vec<String>> = HashMap::new();
    if include_tags_flag && !filtered_outputs.is_empty() {
        let output_ids: Vec<i64> = filtered_outputs.iter().map(|o| o.output_id).collect();
        let mut tag_maps = Vec::new();
        for chunk in output_ids.chunks(ENRICHMENT_IN_CHUNK_SIZE) {
            tag_maps.extend(
                storage
                    .find_output_tag_maps(
                        &FindOutputTagMapsArgs {
                            partial: OutputTagMapPartial {
                                is_deleted: Some(false),
                                ..Default::default()
                            },
                            output_ids: Some(chunk.to_vec()),
                            ..Default::default()
                        },
                        trx,
                    )
                    .await?,
            );
        }

        let mut seen_tag_ids = HashSet::new();
        let referenced_tag_ids: Vec<i64> = tag_maps
            .iter()
            .map(|m| m.output_tag_id)
            .filter(|id| seen_tag_ids.insert(*id))
            .collect();
        let mut tag_names_by_id: HashMap<i64, String> = HashMap::new();
        for chunk in referenced_tag_ids.chunks(ENRICHMENT_IN_CHUNK_SIZE) {
            for t in storage
                .find_output_tags(
                    &FindOutputTagsArgs {
                        partial: OutputTagPartial {
                            user_id: Some(user_id),
                            is_deleted: Some(false),
                            ..Default::default()
                        },
                        output_tag_ids: Some(chunk.to_vec()),
                        ..Default::default()
                    },
                    trx,
                )
                .await?
            {
                tag_names_by_id.insert(t.output_tag_id, t.tag);
            }
        }

        for m in tag_maps {
            if let Some(name) = tag_names_by_id.get(&m.output_tag_id) {
                tags_by_output
                    .entry(m.output_id)
                    .or_default()
                    .push(name.clone());
            }
        }
    }

    // Batch-fetch transaction labels for the page (eliminates N+1 queries)
    let mut labels_by_transaction: HashMap<i64, Vec<String>> = HashMap::new();
    if include_labels_flag && !filtered_outputs.is_empty() {
        let mut seen_tx_ids = HashSet::new();
        let tx_ids: Vec<i64> = filtered_outputs
            .iter()
            .map(|o| o.transaction_id)
            .filter(|id| seen_tx_ids.insert(*id))
            .collect();
        let mut label_maps = Vec::new();
        for chunk in tx_ids.chunks(ENRICHMENT_IN_CHUNK_SIZE) {
            label_maps.extend(
                storage
                    .find_tx_label_maps(
                        &FindTxLabelMapsArgs {
                            partial: TxLabelMapPartial {
                                is_deleted: Some(false),
                                ..Default::default()
                            },
                            transaction_ids: Some(chunk.to_vec()),
                            ..Default::default()
                        },
                        trx,
                    )
                    .await?,
            );
        }

        let mut seen_label_ids = HashSet::new();
        let referenced_label_ids: Vec<i64> = label_maps
            .iter()
            .map(|m| m.tx_label_id)
            .filter(|id| seen_label_ids.insert(*id))
            .collect();
        let mut label_names_by_id: HashMap<i64, String> = HashMap::new();
        for chunk in referenced_label_ids.chunks(ENRICHMENT_IN_CHUNK_SIZE) {
            for tl in storage
                .find_tx_labels(
                    &FindTxLabelsArgs {
                        partial: TxLabelPartial {
                            user_id: Some(user_id),
                            is_deleted: Some(false),
                            ..Default::default()
                        },
                        tx_label_ids: Some(chunk.to_vec()),
                        ..Default::default()
                    },
                    trx,
                )
                .await?
            {
                label_names_by_id.insert(tl.tx_label_id, tl.label);
            }
        }

        for m in label_maps {
            if let Some(label) = label_names_by_id.get(&m.tx_label_id) {
                labels_by_transaction
                    .entry(m.transaction_id)
                    .or_default()
                    .push(label.clone());
            }
        }
    }

    // Build SdkOutput results
    let mut outputs: Vec<SdkOutput> = Vec::with_capacity(filtered_outputs.len());

    for o in &filtered_outputs {
        let outpoint = format!("{}.{}", o.txid.as_deref().unwrap_or(""), o.vout);

        let tags = if include_tags_flag {
            tags_by_output
                .get(&o.output_id)
                .filter(|v| !v.is_empty())
                .cloned()
        } else {
            None
        };

        let labels = if include_labels_flag {
            labels_by_transaction
                .get(&o.transaction_id)
                .filter(|v| !v.is_empty())
                .cloned()
        } else {
            None
        };

        outputs.push(SdkOutput {
            satoshis: u64::try_from(o.satoshis).unwrap_or(0),
            spendable: o.spendable,
            outpoint,
            locking_script: if include_locking_scripts {
                o.locking_script.clone()
            } else {
                None
            },
            custom_instructions: if include_custom_instructions {
                o.custom_instructions.clone()
            } else {
                None
            },
            tags,
            labels,
        });
    }

    // Assemble tenant-scoped BEEF for EntireTransactions include mode (TS parity).
    let beef = if include_transactions && !filtered_outputs.is_empty() {
        let mut combined = Beef::new(BEEF_V1);
        let mut seen_txids = HashSet::new();
        let empty_known: HashSet<String> = HashSet::new();
        for o in &filtered_outputs {
            if let Some(ref txid) = o.txid {
                if !txid.is_empty() && seen_txids.insert(txid.as_str()) {
                    if let Some(tx_beef) = get_beef_for_storage_reader_for_user(
                        storage,
                        user_id,
                        txid,
                        TrustSelf::No,
                        &empty_known,
                    )
                    .await?
                    {
                        combined.merge_beef(&tx_beef).map_err(|e| {
                            WalletError::Internal(format!(
                                "Failed to merge BEEF for output transaction {txid}: {e}"
                            ))
                        })?;
                    }
                }
            }
        }
        if combined.txs.is_empty() {
            None
        } else {
            let mut bytes = Vec::new();
            combined.to_binary(&mut bytes).map_err(|e| {
                WalletError::Internal(format!("Failed to serialize listOutputs BEEF: {e}"))
            })?;
            Some(bytes)
        }
    } else {
        None
    };

    Ok(ListOutputsResult {
        total_outputs,
        beef,
        outputs,
    })
}

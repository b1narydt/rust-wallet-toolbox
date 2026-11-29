//! Storage processAction implementation.
//!
//! Commits a signed transaction to storage: creates ProvenTxReq record,
//! updates Transaction and Output records, handles status state machine.
//! Ported from wallet-toolbox/src/storage/methods/processAction.ts.

use std::collections::HashSet;

use base64::Engine as _;
use bsv::wallet::interfaces::{ActionResultStatus, SendWithResult};
use chrono::Utc;
use rand::RngCore;

use crate::error::{WalletError, WalletResult};
use crate::status::{ProvenTxReqStatus, TransactionStatus};
use crate::storage::action_types::{StorageProcessActionArgs, StorageProcessActionResult};
use crate::storage::find_args::{
    FindOutputsArgs, FindProvenTxReqsArgs, FindProvenTxsArgs, FindTransactionsArgs, OutputPartial,
    ProvenTxPartial, ProvenTxReqPartial, TransactionPartial,
};
use crate::storage::traits::reader_writer::StorageReaderWriter;
use crate::storage::{verify_one, verify_one_or_none, TrxToken};
use crate::tables::ProvenTxReq;

use crate::signer::types::MAXIMUM_SEND_WITH_TRANSACTIONS as MAX_POST_BEEF_TXIDS;

/// Status pair for ProvenTxReq and Transaction during processAction.
struct ReqTxStatus {
    req: ProvenTxReqStatus,
    tx: TransactionStatus,
}

/// Commit a signed transaction to storage.
///
/// Validates the transaction exists, determines the correct status based on
/// nosend/delayed/sendWith flags, creates a ProvenTxReq record, and updates
/// Transaction and Output records.
pub async fn storage_process_action<S: StorageReaderWriter + ?Sized>(
    storage: &S,
    user_id: i64,
    args: &StorageProcessActionArgs,
    _trx: Option<&TrxToken>,
) -> WalletResult<StorageProcessActionResult> {
    let mut r = StorageProcessActionResult {
        send_with_results: None,
        not_delayed_results: None,
        log: None,
    };

    // TS `normalizeProcessActionArgs` (index.client.mjs:7399-7408): check the
    // sendWith list before any read or write. Checked later, a bad list would
    // fail the call after the new transaction is committed and queued, and a
    // caller who retried would pay twice.
    let send_with = normalize_post_txids(&args.send_with)?;
    if args.is_send_with == send_with.is_empty() {
        return Err(WalletError::InvalidParameter {
            parameter: "isSendWith".to_string(),
            must_be: "match whether sendWith contains transaction IDs".to_string(),
        });
    }
    if args.is_new_tx {
        if send_with.len() >= MAX_POST_BEEF_TXIDS {
            return Err(WalletError::InvalidParameter {
                parameter: "sendWith".to_string(),
                must_be: format!(
                    "at most {} transaction IDs when the new transaction joins the broadcast set",
                    MAX_POST_BEEF_TXIDS - 1
                ),
            });
        }
        if let Some(txid) = &args.txid {
            if send_with.contains(&txid.to_ascii_lowercase()) {
                return Err(WalletError::InvalidParameter {
                    parameter: "sendWith".to_string(),
                    must_be: "exclude the new transaction ID that storage appends".to_string(),
                });
            }
        }
    }

    if !args.is_new_tx {
        // A sendWith-only call releases durable noSend requests without
        // creating a new transaction. Immediate (`acceptDelayedBroadcast: false`)
        // sendWith-only broadcast is not yet supported in Rust storage, so fail
        // closed with `InvalidParameter` instead of silently queueing for the
        // monitor and leaving `not_delayed_results` empty.
        if !args.is_delayed {
            return Err(WalletError::InvalidParameter {
                parameter: "acceptDelayedBroadcast".to_string(),
                must_be: "true for sendWith-only actions (immediate broadcast of sendWith-only batches is not yet supported)".to_string(),
            });
        }
        r.send_with_results = Some(schedule_send_with(storage, &send_with).await?);
        return Ok(r);
    }

    let reference = args
        .reference
        .as_ref()
        .ok_or_else(|| WalletError::InvalidOperation("reference is required".to_string()))?;
    let txid = args
        .txid
        .as_ref()
        .ok_or_else(|| WalletError::InvalidOperation("txid is required".to_string()))?;
    let raw_tx = args
        .raw_tx
        .as_ref()
        .ok_or_else(|| WalletError::InvalidOperation("rawTx is required".to_string()))?;

    // Find the existing transaction by user and reference
    let find_tx_args = FindTransactionsArgs {
        partial: TransactionPartial {
            user_id: Some(user_id),
            reference: Some(reference.clone()),
            ..Default::default()
        },
        ..Default::default()
    };
    let transaction = verify_one(storage.find_transactions(&find_tx_args, _trx).await?)?;

    // Transaction must be outgoing
    if !transaction.is_outgoing {
        return Err(WalletError::InvalidOperation(
            "isOutgoing is not true".to_string(),
        ));
    }

    // Transaction must have unsigned or unprocessed status
    if transaction.status != TransactionStatus::Unsigned
        && transaction.status != TransactionStatus::Unprocessed
    {
        return Err(WalletError::InvalidOperation(format!(
            "invalid transaction status {}",
            transaction.status
        )));
    }

    let transaction_id = transaction.transaction_id;

    // Determine status based on nosend, isDelayed, isSendWith flags
    // Following TS exactly from processAction.ts:
    //   isNoSend && !isSendWith -> req: nosend, tx: nosend
    //   !isNoSend && isDelayed  -> req: unsent, tx: unprocessed
    //   !isNoSend && !isDelayed -> req: unprocessed, tx: unprocessed
    let status = if args.is_no_send && !args.is_send_with {
        ReqTxStatus {
            req: ProvenTxReqStatus::Nosend,
            tx: TransactionStatus::Nosend,
        }
    } else if !args.is_no_send && args.is_delayed {
        ReqTxStatus {
            req: ProvenTxReqStatus::Unsent,
            tx: TransactionStatus::Unprocessed,
        }
    } else if !args.is_no_send && !args.is_delayed {
        ReqTxStatus {
            req: ProvenTxReqStatus::Unprocessed,
            tx: TransactionStatus::Unprocessed,
        }
    } else {
        return Err(WalletError::Internal(
            "logic error in status determination".to_string(),
        ));
    };

    // Begin a database transaction for atomicity
    let db_trx = storage.begin_transaction().await?;

    // Create the ProvenTxReq record
    let now = Utc::now().naive_utc();
    let notify = serde_json::json!({
        "transactionIds": [transaction_id]
    });
    let new_req = ProvenTxReq {
        created_at: now,
        updated_at: now,
        proven_tx_req_id: 0,
        proven_tx_id: None,
        status: status.req,
        attempts: 0,
        notified: false,
        txid: txid.clone(),
        batch: None,
        history: "[]".to_string(),
        notify: serde_json::to_string(&notify).unwrap_or_default(),
        raw_tx: raw_tx.clone(),
        input_beef: transaction.input_beef.clone(),
    };
    let _req_id = storage
        .insert_proven_tx_req(&new_req, Some(&db_trx))
        .await?;

    // Update Transaction record: set txid, status, and store rawTx
    // (rawTx is also stored in ProvenTxReq; keeping it on the Transaction
    // record enables get_valid_beef_for_txid to build BEEF for later
    // createAction calls that spend this transaction's outputs)
    let tx_update = crate::storage::find_args::TransactionPartial {
        txid: Some(txid.clone()),
        status: Some(status.tx),
        raw_tx: Some(raw_tx.clone()),
        ..Default::default()
    };
    storage
        .update_transaction(transaction_id, &tx_update, Some(&db_trx))
        .await?;

    // Update Output records: set txid on all outputs belonging to this transaction
    let find_outputs_args = FindOutputsArgs {
        partial: OutputPartial {
            user_id: Some(user_id),
            transaction_id: Some(transaction_id),
            ..Default::default()
        },
        ..Default::default()
    };
    let outputs = storage
        .find_outputs(&find_outputs_args, Some(&db_trx))
        .await?;
    for output in &outputs {
        let output_update = crate::storage::find_args::OutputPartial {
            txid: Some(txid.clone()),
            spendable: Some(true),
            ..Default::default()
        };
        storage
            .update_output(output.output_id, &output_update, Some(&db_trx))
            .await?;
    }

    // Commit the database transaction
    storage.commit_transaction(db_trx).await?;

    // TS processAction always shares the newly committed request unless it is
    // a standalone noSend action. The delayed path is deliberately durable:
    // queued requests become `unsent` and TaskSendWaiting owns retries after
    // this function returns or the process restarts.
    let mut txids_to_schedule = send_with.clone();
    if !(args.is_no_send && !args.is_send_with) {
        txids_to_schedule.push(txid.clone());
    }
    // A standalone delayed transaction is already persisted as `unsent` by
    // the initial status selection above. Run the batch classifier only when
    // sendWith was explicitly requested, so ordinary delayed actions retain
    // their established result contract.
    if !send_with.is_empty() {
        r.send_with_results = Some(schedule_send_with(storage, &txids_to_schedule).await?);
    }

    Ok(r)
}

/// Lifecycle classification for a single txid in `schedule_send_with`
/// (mirrors TS `classifyReqStatus` / `getReqDetailsForDelayedShare`, `index.client.mjs:7036-7050, 7511-7540`).
enum ReqDetailStatus {
    /// Already proven or already broadcast (`ProvenTx` exists or req is `unmined`/`callback`/`unconfirmed`/`completed`).
    AlreadySent,
    /// Ready to release (`sending`/`unsent`/`nosend`/`unprocessed` with non-empty `raw_tx`).
    ReadyToSend(Box<ProvenTxReq>),
    /// Missing, invalid status, or missing `raw_tx`.
    Error,
}

struct ReqDetail {
    txid: String,
    status: ReqDetailStatus,
}

/// Normalize and validate `sendWith` txids per TS `normalizePostTxids` (`index.client.mjs:7168-7172`).
///
/// Rejects batches over `MAX_POST_BEEF_TXIDS`, non-64-hex txids, and duplicate txids
/// with `WalletError::InvalidParameter`.
pub(crate) fn normalize_post_txids(txids: &[String]) -> WalletResult<Vec<String>> {
    if txids.len() > MAX_POST_BEEF_TXIDS {
        return Err(WalletError::InvalidParameter {
            parameter: "sendWith".to_string(),
            must_be: format!("0 through {MAX_POST_BEEF_TXIDS} unique transaction IDs"),
        });
    }
    let mut seen = HashSet::with_capacity(txids.len());
    let mut normalized = Vec::with_capacity(txids.len());
    for (index, txid) in txids.iter().enumerate() {
        if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(WalletError::InvalidParameter {
                parameter: format!("sendWith[{index}]"),
                must_be: "exactly 32 hexadecimal bytes".to_string(),
            });
        }
        let lower = txid.to_ascii_lowercase();
        if !seen.insert(lower.clone()) {
            return Err(WalletError::InvalidParameter {
                parameter: "sendWith".to_string(),
                must_be: format!("0 through {MAX_POST_BEEF_TXIDS} unique transaction IDs"),
            });
        }
        normalized.push(lower);
    }
    Ok(normalized)
}

/// Parse `notify.transactionIds` from a `ProvenTxReq`'s JSON `notify` field.
///
/// Returns `None` when `notify` is not JSON. TS `JSON.parse` throws there,
/// which fails that txid, so `schedule_send_with` classifies it as `Error`.
fn extract_notify_transaction_ids(notify: &str) -> Option<Vec<i64>> {
    let value = serde_json::from_str::<serde_json::Value>(notify).ok()?;
    Some(
        value
            .get("transactionIds")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_i64()).collect())
            .unwrap_or_default(),
    )
}

/// Classify all txids in a `sendWith` batch and durably schedule them all-or-nothing
/// for delayed broadcast.
///
/// Ports TS `shareReqsWithWorld` (`index.client.mjs:7541-7571`) for delayed batches:
/// 1. Normalizes txids and rejects duplicates / malformed entries with `InvalidParameter`
///    (TS `normalizePostTxids`).
/// 2. Classifies every txid **before any write** (checking `ProvenTx` first, then
///    `ProvenTxReq` status plus non-empty `raw_tx` and a `notify` that parses as
///    JSON, per TS `getReqDetailsForDelayedShare` and `classifyReqStatus`; unlike TS, Rust
///    `storage_create_action` does not persist merged `input_beef` on wallet-funded
///    transactions and `attempt_to_post_reqs_to_network` rebuilds BEEF on demand
///    from storage, so `input_beef` may legitimately be `None`).
/// 3. If any txid is neither `AlreadySent` nor `ReadyToSend`, performs **no updates**
///    and reports `Unproven` for already-sent txids and `Failed` for all others
///    (TS `classifyReqDetails`).
/// 4. Otherwise, atomically updates all ready `ProvenTxReq` rows to `Unsent` (with a
///    shared batch ID when `txids.len() > 1`) and updates the transactions listed in
///    their `notify.transactionIds` to `Sending`.
///
/// A storage error while looking up any txid aborts the whole call and rolls back,
/// with no `sendWithResults`. TS instead fails only that txid and returns per-txid
/// results. Both refuse the batch; only the error's shape differs.
///
/// `storage_process_action` has already normalized the list, so on the new-tx path
/// the normalization here cannot fail after the new transaction is committed.
///
/// Immediate (`acceptDelayedBroadcast: false`) broadcast on the `!is_new_tx` path is
/// not supported here and is refused with `InvalidParameter` in `storage_process_action`.
async fn schedule_send_with<S: StorageReaderWriter + ?Sized>(
    storage: &S,
    txids: &[String],
) -> WalletResult<Vec<SendWithResult>> {
    let normalized_txids = normalize_post_txids(txids)?;
    if normalized_txids.is_empty() {
        return Ok(vec![]);
    }

    let trx = storage.begin_transaction().await?;

    // Phase 1: Classify every txid before performing any database writes.
    let mut details = Vec::with_capacity(normalized_txids.len());
    for txid in &normalized_txids {
        let proven = verify_one_or_none(
            storage
                .find_proven_txs(
                    &FindProvenTxsArgs {
                        partial: ProvenTxPartial {
                            txid: Some(txid.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    Some(&trx),
                )
                .await?,
        )?;
        if proven.is_some() {
            details.push(ReqDetail {
                txid: txid.clone(),
                status: ReqDetailStatus::AlreadySent,
            });
            continue;
        }

        let req = verify_one_or_none(
            storage
                .find_proven_tx_reqs(
                    &FindProvenTxReqsArgs {
                        partial: ProvenTxReqPartial {
                            txid: Some(txid.clone()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    Some(&trx),
                )
                .await?,
        )?;
        let status = match req {
            None => ReqDetailStatus::Error,
            Some(req) => match req.status {
                ProvenTxReqStatus::Unmined
                | ProvenTxReqStatus::Callback
                | ProvenTxReqStatus::Unconfirmed
                | ProvenTxReqStatus::Completed => ReqDetailStatus::AlreadySent,
                ProvenTxReqStatus::Sending
                | ProvenTxReqStatus::Unsent
                | ProvenTxReqStatus::Nosend
                | ProvenTxReqStatus::Unprocessed => {
                    // Unlike TS (where `storage.createAction` persists `inputBEEF` onto
                    // `transactions`), Rust `storage_create_action` leaves `transactions.input_beef`
                    // as `None` for wallet-funded actions without external caller inputs, and
                    // `monitor::helpers::attempt_to_post_reqs_to_network` rebuilds BEEF on demand
                    // from storage. Only `raw_tx` is required here.
                    if !req.raw_tx.is_empty()
                        && extract_notify_transaction_ids(&req.notify).is_some()
                    {
                        ReqDetailStatus::ReadyToSend(Box::new(req))
                    } else {
                        ReqDetailStatus::Error
                    }
                }
                ProvenTxReqStatus::Unknown
                | ProvenTxReqStatus::Nonfinal
                | ProvenTxReqStatus::Invalid
                | ProvenTxReqStatus::DoubleSpend
                | ProvenTxReqStatus::Unfail => ReqDetailStatus::Error,
            },
        };
        details.push(ReqDetail {
            txid: txid.clone(),
            status,
        });
    }

    // Phase 2: All-or-nothing gate (TS `classifyReqDetails`, index.client.mjs:7487-7502).
    let complete = details.iter().all(|d| {
        matches!(
            d.status,
            ReqDetailStatus::AlreadySent | ReqDetailStatus::ReadyToSend(_)
        )
    });
    let mut results = Vec::with_capacity(details.len());
    let mut ready_to_send_reqs = Vec::new();
    for detail in details {
        let status = match detail.status {
            ReqDetailStatus::AlreadySent => ActionResultStatus::Unproven,
            ReqDetailStatus::ReadyToSend(req) if complete => {
                ready_to_send_reqs.push(*req);
                ActionResultStatus::Sending
            }
            ReqDetailStatus::ReadyToSend(_) | ReqDetailStatus::Error => ActionResultStatus::Failed,
        };
        results.push(SendWithResult {
            txid: detail.txid,
            status,
        });
    }

    if !complete || ready_to_send_reqs.is_empty() {
        storage.commit_transaction(trx).await?;
        return Ok(results);
    }

    // Phase 3: Atomically schedule every ready req and its notify.transactionIds.
    let mut random = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut random);
    let batch = (normalized_txids.len() > 1)
        .then(|| base64::engine::general_purpose::STANDARD.encode(random));

    let mut transaction_ids = Vec::new();
    for req in &ready_to_send_reqs {
        storage
            .update_proven_tx_req(
                req.proven_tx_req_id,
                &ProvenTxReqPartial {
                    status: Some(ProvenTxReqStatus::Unsent),
                    batch: batch.clone(),
                    ..Default::default()
                },
                Some(&trx),
            )
            .await?;
        transaction_ids.extend(extract_notify_transaction_ids(&req.notify).unwrap_or_default());
    }

    for transaction_id in transaction_ids {
        storage
            .update_transaction(
                transaction_id,
                &TransactionPartial {
                    status: Some(TransactionStatus::Sending),
                    ..Default::default()
                },
                Some(&trx),
            )
            .await?;
    }

    storage.commit_transaction(trx).await?;
    Ok(results)
}

#[cfg(test)]
#[cfg(feature = "sqlite")]
mod tests {
    use super::*;
    use crate::status::{ProvenTxReqStatus, TransactionStatus};
    use crate::storage::action_types::StorageProcessActionArgs;
    use crate::storage::find_args::{
        FindOutputsArgs, FindProvenTxReqsArgs, FindTransactionsArgs, OutputPartial,
        ProvenTxReqPartial, TransactionPartial,
    };
    use crate::storage::sqlx_impl::SqliteStorage;
    use crate::storage::traits::provider::StorageProvider;
    use crate::storage::traits::reader::StorageReader;
    use crate::storage::traits::reader_writer::StorageReaderWriter;
    use crate::storage::StorageConfig;
    use crate::tables::{Output, Transaction};
    use crate::types::Chain;
    use chrono::Utc;

    /// Helper to set up a test storage with a user, transaction, and outputs.
    async fn setup_test_storage() -> (SqliteStorage, i64, i64, String) {
        let config = StorageConfig {
            url: "sqlite::memory:".to_string(),
            ..Default::default()
        };
        let storage = SqliteStorage::new_sqlite(config, Chain::Test)
            .await
            .expect("create storage");
        storage.migrate_database().await.expect("migrate");
        storage.make_available().await.expect("make available");

        // Create a user
        let (user, _) = storage
            .find_or_insert_user("test_identity_key", None)
            .await
            .expect("create user");
        let user_id = user.user_id;

        // Create a default basket
        let _basket = storage
            .find_or_insert_output_basket(user_id, "default", None)
            .await
            .expect("create basket");

        // Create a transaction in unsigned state
        let now = Utc::now().naive_utc();
        let reference = "test_ref_001".to_string();
        let tx = Transaction {
            created_at: now,
            updated_at: now,
            transaction_id: 0,
            user_id,
            proven_tx_id: None,
            status: TransactionStatus::Unsigned,
            reference: reference.clone(),
            is_outgoing: true,
            satoshis: -1000,
            description: "test transaction".to_string(),
            version: Some(1),
            lock_time: Some(0),
            txid: None,
            input_beef: Some(vec![0xDE, 0xAD]),
            raw_tx: None,
        };
        let tx_id = storage
            .insert_transaction(&tx, None)
            .await
            .expect("insert transaction");

        // Create some outputs for this transaction
        let output = Output {
            created_at: now,
            updated_at: now,
            output_id: 0,
            user_id,
            transaction_id: tx_id,
            basket_id: Some(_basket.basket_id),
            spendable: false,
            change: true,
            output_description: Some("test output".to_string()),
            vout: 0,
            satoshis: 500,
            provided_by: crate::types::StorageProvidedBy::Storage,
            purpose: "change".to_string(),
            output_type: "P2PKH".to_string(),
            txid: None,
            sender_identity_key: None,
            derivation_prefix: None,
            derivation_suffix: None,
            custom_instructions: None,
            spent_by: None,
            sequence_number: None,
            spending_description: None,
            script_length: None,
            script_offset: None,
            locking_script: Some(vec![0x76, 0xa9]),
        };
        storage
            .insert_output(&output, None)
            .await
            .expect("insert output");

        (storage, user_id, tx_id, reference)
    }

    #[tokio::test]
    async fn test_process_action_creates_proven_tx_req() {
        let (storage, user_id, _tx_id, reference) = setup_test_storage().await;

        let fake_txid =
            "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234".to_string();
        let fake_raw_tx = vec![0x01, 0x00, 0x00, 0x00, 0x00];

        let args = StorageProcessActionArgs {
            is_new_tx: true,
            is_send_with: false,
            is_no_send: false,
            is_delayed: false,
            reference: Some(reference),
            txid: Some(fake_txid.clone()),
            raw_tx: Some(fake_raw_tx),
            send_with: vec![],
        };

        let result = storage_process_action(&storage, user_id, &args, None)
            .await
            .expect("process_action should succeed");
        assert!(result.send_with_results.is_none());

        // Verify ProvenTxReq was created
        let req_args = FindProvenTxReqsArgs {
            partial: ProvenTxReqPartial {
                txid: Some(fake_txid.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let reqs = storage
            .find_proven_tx_reqs(&req_args, None)
            .await
            .expect("find reqs");
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].status, ProvenTxReqStatus::Unprocessed);
        assert_eq!(reqs[0].txid, fake_txid);

        // Verify Transaction was updated with txid and unprocessed status
        let tx_args = FindTransactionsArgs {
            partial: TransactionPartial {
                transaction_id: Some(_tx_id),
                ..Default::default()
            },
            ..Default::default()
        };
        let txs = storage
            .find_transactions(&tx_args, None)
            .await
            .expect("find txs");
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].txid, Some(fake_txid));
        assert_eq!(txs[0].status, TransactionStatus::Unprocessed);
    }

    /// A bad sendWith on a new transaction is refused before anything is
    /// written. Refused after the commit, the transaction would be queued for
    /// broadcast while the caller saw a failure, and a retry would pay twice.
    #[tokio::test]
    async fn test_bad_send_with_on_a_new_tx_writes_nothing() {
        let (storage, user_id, tx_id, reference) = setup_test_storage().await;
        let new_txid = "cd".repeat(32);
        let held = "aa".repeat(32);

        let args = StorageProcessActionArgs {
            is_new_tx: true,
            is_send_with: true,
            is_no_send: false,
            is_delayed: true,
            reference: Some(reference),
            txid: Some(new_txid.clone()),
            raw_tx: Some(vec![0x01, 0x00, 0x00, 0x00, 0x00]),
            send_with: vec![held.clone(), held],
        };
        let err = storage_process_action(&storage, user_id, &args, None)
            .await
            .expect_err("a duplicate sendWith txid is refused");
        assert!(
            matches!(err, WalletError::InvalidParameter { .. }),
            "{err:?}"
        );

        let reqs = storage
            .find_proven_tx_reqs(
                &FindProvenTxReqsArgs {
                    partial: ProvenTxReqPartial {
                        txid: Some(new_txid),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find reqs");
        assert!(reqs.is_empty(), "no req may be committed for the new tx");
        let txs = storage
            .find_transactions(
                &FindTransactionsArgs {
                    partial: TransactionPartial {
                        transaction_id: Some(tx_id),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find txs");
        assert_eq!(txs[0].status, TransactionStatus::Unsigned);
    }

    #[tokio::test]
    async fn test_process_action_nosend_status() {
        let (storage, user_id, _tx_id, reference) = setup_test_storage().await;

        let fake_txid =
            "1111222233334444111122223333444411112222333344441111222233334444".to_string();
        let fake_raw_tx = vec![0x01, 0x00, 0x00, 0x00, 0x00];

        let args = StorageProcessActionArgs {
            is_new_tx: true,
            is_send_with: false,
            is_no_send: true,
            is_delayed: false,
            reference: Some(reference),
            txid: Some(fake_txid.clone()),
            raw_tx: Some(fake_raw_tx),
            send_with: vec![],
        };

        storage_process_action(&storage, user_id, &args, None)
            .await
            .expect("process_action nosend should succeed");

        // Verify ProvenTxReq has nosend status
        let req_args = FindProvenTxReqsArgs {
            partial: ProvenTxReqPartial {
                txid: Some(fake_txid.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let reqs = storage
            .find_proven_tx_reqs(&req_args, None)
            .await
            .expect("find reqs");
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].status, ProvenTxReqStatus::Nosend);

        // Verify Transaction has nosend status
        let tx_args = FindTransactionsArgs {
            partial: TransactionPartial {
                transaction_id: Some(_tx_id),
                ..Default::default()
            },
            ..Default::default()
        };
        let txs = storage
            .find_transactions(&tx_args, None)
            .await
            .expect("find txs");
        assert_eq!(txs[0].status, TransactionStatus::Nosend);
    }

    #[tokio::test]
    async fn test_process_action_delayed_status() {
        let (storage, user_id, _tx_id, reference) = setup_test_storage().await;

        let fake_txid =
            "5555666677778888555566667777888855556666777788885555666677778888".to_string();
        let fake_raw_tx = vec![0x01, 0x00, 0x00, 0x00, 0x00];

        let args = StorageProcessActionArgs {
            is_new_tx: true,
            is_send_with: false,
            is_no_send: false,
            is_delayed: true,
            reference: Some(reference),
            txid: Some(fake_txid.clone()),
            raw_tx: Some(fake_raw_tx),
            send_with: vec![],
        };

        storage_process_action(&storage, user_id, &args, None)
            .await
            .expect("process_action delayed should succeed");

        // Verify ProvenTxReq has unsent status
        let req_args = FindProvenTxReqsArgs {
            partial: ProvenTxReqPartial {
                txid: Some(fake_txid.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let reqs = storage
            .find_proven_tx_reqs(&req_args, None)
            .await
            .expect("find reqs");
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].status, ProvenTxReqStatus::Unsent);

        // A standalone delayed action keeps its initial unprocessed status.
        // sendWith batches move their owning transactions to sending below.
        let tx_args = FindTransactionsArgs {
            partial: TransactionPartial {
                transaction_id: Some(_tx_id),
                ..Default::default()
            },
            ..Default::default()
        };
        let txs = storage
            .find_transactions(&tx_args, None)
            .await
            .expect("find txs");
        assert_eq!(txs[0].status, TransactionStatus::Unprocessed);
    }

    #[tokio::test]
    async fn test_process_action_updates_output_txid() {
        let (storage, user_id, _tx_id, reference) = setup_test_storage().await;

        let fake_txid =
            "aaaa1111bbbb2222aaaa1111bbbb2222aaaa1111bbbb2222aaaa1111bbbb2222".to_string();
        let fake_raw_tx = vec![0x01, 0x00, 0x00, 0x00, 0x00];

        let args = StorageProcessActionArgs {
            is_new_tx: true,
            is_send_with: false,
            is_no_send: false,
            is_delayed: false,
            reference: Some(reference),
            txid: Some(fake_txid.clone()),
            raw_tx: Some(fake_raw_tx),
            send_with: vec![],
        };

        storage_process_action(&storage, user_id, &args, None)
            .await
            .expect("process_action should succeed");

        // Verify outputs were updated with txid
        let output_args = FindOutputsArgs {
            partial: OutputPartial {
                user_id: Some(user_id),
                transaction_id: Some(_tx_id),
                ..Default::default()
            },
            ..Default::default()
        };
        let outputs = storage
            .find_outputs(&output_args, None)
            .await
            .expect("find outputs");
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].txid, Some(fake_txid));
        assert!(outputs[0].spendable);
    }

    #[tokio::test]
    async fn test_send_with_releases_nosend_requests_as_a_durable_batch() {
        let (storage, _user_id, _tx_id, _reference) = setup_test_storage().await;
        let now = Utc::now().naive_utc();
        let txids = vec![
            "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            "2222222222222222222222222222222222222222222222222222222222222222".to_string(),
        ];
        for txid in &txids {
            storage
                .insert_proven_tx_req(
                    &ProvenTxReq {
                        created_at: now,
                        updated_at: now,
                        proven_tx_req_id: 0,
                        proven_tx_id: None,
                        status: ProvenTxReqStatus::Nosend,
                        attempts: 0,
                        notified: false,
                        txid: txid.clone(),
                        batch: None,
                        history: "[]".to_string(),
                        notify: "{\"transactionIds\":[]}".to_string(),
                        raw_tx: vec![1, 2, 3],
                        input_beef: Some(vec![4, 5, 6]),
                    },
                    None,
                )
                .await
                .expect("insert noSend request");
        }

        let results = schedule_send_with(&storage, &txids)
            .await
            .expect("schedule batch");
        assert!(results
            .iter()
            .all(|result| result.status == ActionResultStatus::Sending));

        let reqs = storage
            .find_proven_tx_reqs(
                &FindProvenTxReqsArgs {
                    partial: ProvenTxReqPartial::default(),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find batch requests");
        let batch = reqs[0].batch.clone().expect("batch identifier");
        assert!(reqs.iter().all(|req| {
            req.status == ProvenTxReqStatus::Unsent && req.batch.as_deref() == Some(&batch)
        }));
    }

    #[tokio::test]
    async fn test_send_with_only_is_all_or_nothing_when_any_txid_is_unknown() {
        let (storage, user_id, _tx_id, _reference) = setup_test_storage().await;
        let now = Utc::now().naive_utc();
        let ready_txid =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let unknown_txid =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();

        let nosend_tx_id = storage
            .insert_transaction(
                &Transaction {
                    created_at: now,
                    updated_at: now,
                    transaction_id: 0,
                    user_id,
                    proven_tx_id: None,
                    status: TransactionStatus::Nosend,
                    reference: "nosend-tx-a".to_string(),
                    is_outgoing: true,
                    satoshis: -100,
                    description: "held noSend tx A".to_string(),
                    version: Some(1),
                    lock_time: Some(0),
                    txid: Some(ready_txid.clone()),
                    input_beef: Some(vec![4, 5, 6]),
                    raw_tx: Some(vec![1, 2, 3]),
                },
                None,
            )
            .await
            .expect("insert noSend tx A");

        storage
            .insert_proven_tx_req(
                &ProvenTxReq {
                    created_at: now,
                    updated_at: now,
                    proven_tx_req_id: 0,
                    proven_tx_id: None,
                    status: ProvenTxReqStatus::Nosend,
                    attempts: 0,
                    notified: false,
                    txid: ready_txid.clone(),
                    batch: None,
                    history: "[]".to_string(),
                    notify: format!("{{\"transactionIds\":[{nosend_tx_id}]}}"),
                    raw_tx: vec![1, 2, 3],
                    input_beef: Some(vec![4, 5, 6]),
                },
                None,
            )
            .await
            .expect("insert noSend req A");

        let args = StorageProcessActionArgs {
            is_new_tx: false,
            is_send_with: true,
            is_no_send: false,
            is_delayed: true,
            reference: None,
            txid: None,
            raw_tx: None,
            send_with: vec![ready_txid.clone(), unknown_txid.clone()],
        };

        let result = storage_process_action(&storage, user_id, &args, None)
            .await
            .expect("sendWith-only process_action returns per-txid failure results");

        let reqs = storage
            .find_proven_tx_reqs(
                &FindProvenTxReqsArgs {
                    partial: ProvenTxReqPartial {
                        txid: Some(ready_txid.clone()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find req A");
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].status,
            ProvenTxReqStatus::Nosend,
            "ready noSend req A must remain Nosend when batch contains unknown txid B"
        );
        assert!(reqs[0].batch.is_none());

        let txs = storage
            .find_transactions(
                &FindTransactionsArgs {
                    partial: TransactionPartial {
                        transaction_id: Some(nosend_tx_id),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find tx A");
        assert_eq!(txs.len(), 1);
        assert_eq!(
            txs[0].status,
            TransactionStatus::Nosend,
            "held noSend tx A must remain Nosend when batch contains unknown txid B"
        );

        let swr = result.send_with_results.expect("send_with_results present");
        assert_eq!(swr.len(), 2);
        assert_eq!(swr[0].txid, ready_txid);
        assert_eq!(swr[0].status, ActionResultStatus::Failed);
        assert_eq!(swr[1].txid, unknown_txid);
        assert_eq!(swr[1].status, ActionResultStatus::Failed);
    }
}

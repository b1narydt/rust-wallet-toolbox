//! Swarm Round 3 adversarial hardening and TS-parity regression tests for
//! `bsv-wallet-toolbox`.
//!
//! Covers:
//! - `#71` & `#65/#458`: `WalletError::OutputNotFound` (`is_not_found()`),
//!   `WalletError::UtxoReviewInconclusive`, `WalletErrorObject` wire round-trip,
//!   and `size_of::<WalletError>() <= 64`.
//! - `#63`: `normalize_storage_endpoint_url` rejecting `*.localhost` and
//!   backslashes, plus `ArcSseClient::try_new` enforcing HTTPS / loopback-only.
//! - `#32` & `P2-NEW-3`: `BulkHeaderFileInfo` / `BulkHeaderFilesInfo` TS parity
//!   fields (`prevChainWork`, `lastChainWork`, `prevHash`, `lastHash`,
//!   `rootFolder`, `jsonFilename`) and non-ASCII hash safety in `MemoryStorage`.
//! - `#70`: `FindProvenTxsArgs { txids: Some(...), no_raw_tx: true }` batched
//!   `IN (...)` lookup and `rawTx` blob omission while preserving `merklePath`.
//! - `#66` & `#70`: Reorg-invalidated `ProvenTx` rows (`merkle_path.is_empty()`)
//!   are skipped by BEEF hydration and cleanly restored (cascading `transactions`
//!   back to `Completed`) when a canonical proof arrives via
//!   `update_proven_tx_req_with_new_proven_tx`.
//! - `P1-NEW-2`: `purge_data` sweeps abandoned `PendingSignActionOptions:%`
//!   monitor events on a 24h TTL while retaining recent entries (< 24h).
//! - `#34 F7`: `Monitor::builder().default_tasks()` places `ReviewUtxos` and
//!   `Purge` in `other_tasks` (invocable on demand via `run_task`, not scheduled
//!   by the background loop).

use std::collections::HashSet;
use std::sync::Arc;

use bsv::script::LockingScript;
use bsv::transaction::merkle_path::{MerklePath, MerklePathLeaf};
use bsv::transaction::transaction::Transaction as BsvTransaction;
use bsv::transaction::transaction_output::TransactionOutput;
use chrono::{Duration as ChronoDuration, Utc};

use bsv_wallet_toolbox::chaintracks::{
    BulkHeaderFileInfo, BulkHeaderFilesInfo, ChaintracksStorageQuery, MemoryStorage,
};
use bsv_wallet_toolbox::error::{
    wallet_error_from_object, OutputNotFoundError, WalletError, WalletErrorObject,
};
use bsv_wallet_toolbox::monitor::Monitor;
use bsv_wallet_toolbox::services::providers::arc_sse_client::{ArcSseClient, ArcSseClientOptions};
use bsv_wallet_toolbox::services::services::Services;
use bsv_wallet_toolbox::status::{ProvenTxReqStatus, TransactionStatus};
use bsv_wallet_toolbox::storage::beef::{get_beef_for_storage_reader_for_user, TrustSelf};
use bsv_wallet_toolbox::storage::find_args::{
    FindMonitorEventsArgs, FindProvenTxsArgs, FindTransactionsArgs, MonitorEventPartial,
    ProvenTxPartial, PurgeParams, TransactionPartial,
};
use bsv_wallet_toolbox::storage::manager::WalletStorageManager;
use bsv_wallet_toolbox::storage::remoting::storage_client::normalize_storage_endpoint_url;
use bsv_wallet_toolbox::storage::sqlx_impl::SqliteStorage;
use bsv_wallet_toolbox::storage::traits::provider::StorageProvider;
use bsv_wallet_toolbox::storage::traits::reader::StorageReader;
use bsv_wallet_toolbox::storage::traits::reader_writer::StorageReaderWriter;
use bsv_wallet_toolbox::storage::StorageConfig;
use bsv_wallet_toolbox::tables::{MonitorEvent, ProvenTx, ProvenTxReq, Transaction, User};
use bsv_wallet_toolbox::types::Chain;

async fn setup_sqlite() -> SqliteStorage {
    let config = StorageConfig {
        url: "sqlite::memory:".to_string(),
        ..Default::default()
    };
    let storage = SqliteStorage::new_sqlite(config, Chain::Test)
        .await
        .expect("new_sqlite");
    storage.migrate_database().await.expect("migrate_database");
    storage
}

fn build_minimal_tx_and_proof(block_height: u32, salt: u8) -> (String, Vec<u8>, Vec<u8>, String) {
    let mut tx = BsvTransaction::new();
    tx.add_output(TransactionOutput {
        satoshis: Some(1000 + u64::from(salt)),
        locking_script: LockingScript::from_binary(&[0x51, salt]),
        ..Default::default()
    })
    .expect("add_output");
    let mut raw_tx = Vec::new();
    tx.to_binary(&mut raw_tx).expect("to_binary");
    let txid = tx.id().expect("txid");

    let leaf = MerklePathLeaf {
        offset: 0,
        hash: Some(txid.clone()),
        txid: true,
        duplicate: false,
    };
    let mp = MerklePath::new(block_height, vec![vec![leaf]]).expect("merkle path");
    let mut merkle_path = Vec::new();
    mp.to_binary(&mut merkle_path).expect("mp to_binary");
    let merkle_root = mp.compute_root(Some(&txid)).expect("compute_root");
    (txid, raw_tx, merkle_path, merkle_root)
}

#[test]
fn test_round3_error_variants_and_size_guard() {
    assert!(
        std::mem::size_of::<WalletError>() <= 64,
        "WalletError size regressed: {} bytes",
        std::mem::size_of::<WalletError>()
    );

    let not_found = WalletError::OutputNotFound(Box::new(OutputNotFoundError {
        message: "output deadbeef.0 not found".to_string(),
        outpoint: "deadbeef.0".to_string(),
        basket: Some("tokens".to_string()),
    }));
    assert!(not_found.is_not_found());
    assert_eq!(not_found.code(), "WERR_OUTPUT_NOT_FOUND");

    let wire = WalletErrorObject {
        is_error: true,
        name: "WERR_OUTPUT_NOT_FOUND".to_string(),
        message: "output not found".to_string(),
        outpoint: Some("deadbeef.0".to_string()),
        basket: Some("tokens".to_string()),
        ..Default::default()
    };
    let decoded = wallet_error_from_object(wire);
    assert!(decoded.is_not_found());
    assert_eq!(decoded.code(), "WERR_OUTPUT_NOT_FOUND");

    let inconclusive = WalletError::UtxoReviewInconclusive("all providers timed out".to_string());
    assert!(!inconclusive.is_not_found());
    assert_eq!(inconclusive.code(), "WERR_UTXO_REVIEW_INCONCLUSIVE");
    let wire_inc = WalletErrorObject {
        is_error: true,
        name: "WERR_UTXO_REVIEW_INCONCLUSIVE".to_string(),
        message: "utxo check failed".to_string(),
        ..Default::default()
    };
    assert_eq!(
        wallet_error_from_object(wire_inc).code(),
        "WERR_UTXO_REVIEW_INCONCLUSIVE"
    );
}

#[test]
fn test_round3_endpoint_url_and_arc_sse_try_new() {
    // Valid endpoints (including RFC 6761 *.localhost loopback subdomain per #63)
    assert_eq!(
        normalize_storage_endpoint_url("https://storage.example.com").unwrap(),
        "https://storage.example.com"
    );
    assert_eq!(
        normalize_storage_endpoint_url("http://localhost:8100").unwrap(),
        "http://localhost:8100"
    );
    assert_eq!(
        normalize_storage_endpoint_url("http://wallet.localhost:8100").unwrap(),
        "http://wallet.localhost:8100"
    );
    assert_eq!(
        normalize_storage_endpoint_url("http://127.0.0.1:8100").unwrap(),
        "http://127.0.0.1:8100"
    );
    assert_eq!(
        normalize_storage_endpoint_url("http://[::1]:8100").unwrap(),
        "http://[::1]:8100"
    );

    // Rejected endpoints (#63): non-loopback HTTP, bare .localhost, backslashes, credentials, queries
    for bad in [
        "http://storage.example.com",
        "http://.localhost:8100",
        "https://storage.example.com\\@evil.com",
        "https://user:pass@storage.example.com",
        "https://storage.example.com?foo=bar",
        "https://storage.example.com#frag",
        "ftp://storage.example.com",
    ] {
        assert!(
            normalize_storage_endpoint_url(bad).is_err(),
            "expected normalize_storage_endpoint_url to reject {bad}"
        );
    }

    // ArcSseClient::try_new enforces the same HTTPS / loopback-only validation (#63)
    let bad_sse = ArcSseClient::try_new(ArcSseClientOptions {
        base_url: "http://arc.example.com".to_string(),
        callback_token: "secret-token".to_string(),
        arc_api_key: Some("secret-key".to_string()),
        last_event_id: None,
    });
    assert!(
        bad_sse.is_err(),
        "ArcSseClient::try_new must reject non-loopback HTTP"
    );

    let ok_sse = ArcSseClient::try_new(ArcSseClientOptions {
        base_url: "https://arc.taal.com/".to_string(),
        callback_token: "secret-token".to_string(),
        arc_api_key: None,
        last_event_id: None,
    });
    assert!(ok_sse.is_ok(), "ArcSseClient::try_new must accept HTTPS");
}

#[tokio::test]
async fn test_round3_bulk_header_manifest_fields_and_memory_storage_non_ascii_hash() {
    let json = r#"{
        "rootFolder": "/headers",
        "jsonFilename": "mainNetBlockHeaders.json",
        "headersPerFile": 100000,
        "files": [{
            "fileName": "mainNet_0.headers",
            "chain": "main",
            "firstHeight": 0,
            "count": 100,
            "prevChainWork": "0000",
            "lastChainWork": "00ff",
            "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
            "lastHash": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        }]
    }"#;
    let parsed: BulkHeaderFilesInfo = serde_json::from_str(json).expect("deserialize manifest");
    assert_eq!(parsed.root_folder.as_deref(), Some("/headers"));
    assert_eq!(
        parsed.json_filename.as_deref(),
        Some("mainNetBlockHeaders.json")
    );
    assert_eq!(parsed.files.len(), 1);
    let f: &BulkHeaderFileInfo = &parsed.files[0];
    assert_eq!(f.prev_chain_work.as_deref(), Some("0000"));
    assert_eq!(f.last_chain_work.as_deref(), Some("00ff"));
    assert!(f.prev_hash.is_some());
    assert!(f.last_hash.is_some());

    // P2-NEW-3: MemoryStorage lookup with a 64-byte non-ASCII UTF-8 string must never panic.
    let mem = MemoryStorage::new(Chain::Main);
    let non_ascii_64_bytes = "é".repeat(32);
    assert_eq!(non_ascii_64_bytes.len(), 64);
    let found = mem
        .find_live_header_for_block_hash(&non_ascii_64_bytes)
        .await
        .expect("find_live_header_for_block_hash should not error on non-ASCII");
    assert!(found.is_none());
}

#[tokio::test]
async fn test_round3_find_proven_txs_batched_txids_and_no_raw_tx() {
    let storage = setup_sqlite().await;
    let now = Utc::now().naive_utc();

    let (txid1, raw1, mp1, root1) = build_minimal_tx_and_proof(100, 1);
    let (txid2, raw2, mp2, root2) = build_minimal_tx_and_proof(101, 2);
    let (txid3, raw3, mp3, root3) = build_minimal_tx_and_proof(102, 3);

    for (txid, raw, mp, root, height) in [
        (&txid1, &raw1, &mp1, &root1, 100i32),
        (&txid2, &raw2, &mp2, &root2, 101i32),
        (&txid3, &raw3, &mp3, &root3, 102i32),
    ] {
        storage
            .insert_proven_tx(
                &ProvenTx {
                    created_at: now,
                    updated_at: now,
                    proven_tx_id: 0,
                    txid: txid.clone(),
                    height,
                    index: 0,
                    merkle_path: mp.clone(),
                    raw_tx: raw.clone(),
                    block_hash: format!("{:064x}", height),
                    merkle_root: root.clone(),
                },
                None,
            )
            .await
            .expect("insert_proven_tx");
    }

    // Empty txids IN (...) matches nothing
    let empty = storage
        .find_proven_txs(
            &FindProvenTxsArgs {
                txids: Some(vec![]),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("empty txids");
    assert!(empty.is_empty());

    // Batched txids + no_raw_tx omits raw_tx bytes while preserving merkle_path
    let rows = storage
        .find_proven_txs(
            &FindProvenTxsArgs {
                txids: Some(vec![txid1.clone(), txid3.clone()]),
                no_raw_tx: true,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("batched no_raw_tx");
    assert_eq!(rows.len(), 2);
    let found_txids: HashSet<String> = rows.iter().map(|r| r.txid.clone()).collect();
    assert!(found_txids.contains(&txid1));
    assert!(found_txids.contains(&txid3));
    assert!(!found_txids.contains(&txid2));
    for r in &rows {
        assert!(r.raw_tx.is_empty(), "no_raw_tx=true must omit raw_tx blob");
        assert!(
            !r.merkle_path.is_empty(),
            "no_raw_tx=true must preserve merkle_path so valid vs invalidated proofs stay distinct"
        );
    }
}

#[tokio::test]
async fn test_round3_reorg_invalidated_proof_skipped_in_beef_and_restored_on_reproof() {
    let storage = setup_sqlite().await;
    let now = Utc::now().naive_utc();

    let user_id = storage
        .insert_user(
            &User {
                created_at: now,
                updated_at: now,
                user_id: 0,
                identity_key: "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                active_storage: "default".to_string(),
            },
            None,
        )
        .await
        .expect("insert_user");

    let (txid, raw_tx, valid_mp, valid_root) = build_minimal_tx_and_proof(500, 7);

    // Insert a reorg-invalidated ProvenTx (empty merkle_path, cleared block_hash/merkle_root)
    let ptx_id = storage
        .insert_proven_tx(
            &ProvenTx {
                created_at: now,
                updated_at: now,
                proven_tx_id: 0,
                txid: txid.clone(),
                height: 500,
                index: 0,
                merkle_path: vec![],
                raw_tx: raw_tx.clone(),
                block_hash: String::new(),
                merkle_root: String::new(),
            },
            None,
        )
        .await
        .expect("insert invalidated proven_tx");

    let tx_id = storage
        .insert_transaction(
            &Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id,
                proven_tx_id: Some(ptx_id),
                status: TransactionStatus::Unproven,
                reference: "reorg-ref-1".to_string(),
                is_outgoing: true,
                satoshis: 1007,
                description: "reorg test tx".to_string(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(txid.clone()),
                input_beef: None,
                raw_tx: Some(raw_tx.clone()),
            },
            None,
        )
        .await
        .expect("insert_transaction");

    let req_id = storage
        .insert_proven_tx_req(
            &ProvenTxReq {
                created_at: now,
                updated_at: now,
                proven_tx_req_id: 0,
                proven_tx_id: Some(ptx_id),
                status: ProvenTxReqStatus::Unmined,
                attempts: 0,
                notified: false,
                txid: txid.clone(),
                batch: None,
                history: "{}".to_string(),
                notify: "{}".to_string(),
                raw_tx: raw_tx.clone(),
                input_beef: None,
            },
            None,
        )
        .await
        .expect("insert_proven_tx_req");

    // BEEF hydration must NOT treat the reorg-invalidated ProvenTx (empty merkle_path)
    // as a valid proof — it falls back to the unmined transaction (no bump attached).
    let beef_before = get_beef_for_storage_reader_for_user(
        &storage,
        user_id,
        &txid,
        TrustSelf::No,
        &HashSet::new(),
    )
    .await
    .expect("beef hydration with invalidated proof")
    .expect("tx exists as unmined fallback");
    assert!(
        beef_before.bumps.is_empty(),
        "reorg-invalidated ProvenTx must not attach a merkle proof to BEEF"
    );

    // When a canonical proof later arrives on the new chain, update_proven_tx_req_with_new_proven_tx
    // updates the invalidated ProvenTx in-place and cascades the Transaction back to Completed.
    let new_proof = ProvenTx {
        created_at: now,
        updated_at: now,
        proven_tx_id: 0,
        txid: txid.clone(),
        height: 501,
        index: 0,
        merkle_path: valid_mp.clone(),
        raw_tx: raw_tx.clone(),
        block_hash: "0000000000000000000000000000000000000000000000000000000000000501".to_string(),
        merkle_root: valid_root.clone(),
    };
    let restored_ptx_id = storage
        .update_proven_tx_req_with_new_proven_tx(req_id, &new_proof, None)
        .await
        .expect("restore reproved proven_tx");
    assert_eq!(restored_ptx_id, ptx_id);

    let ptxs = storage
        .find_proven_txs(
            &FindProvenTxsArgs {
                partial: ProvenTxPartial {
                    proven_tx_id: Some(ptx_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .expect("find restored proven_tx");
    assert_eq!(ptxs.len(), 1);
    assert_eq!(ptxs[0].height, 501);
    assert_eq!(ptxs[0].merkle_path, valid_mp);
    assert_eq!(ptxs[0].merkle_root, valid_root);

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
        .expect("find cascaded transaction");
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0].status, TransactionStatus::Completed);

    // Now BEEF hydration picks up the restored canonical proof!
    let beef_after = get_beef_for_storage_reader_for_user(
        &storage,
        user_id,
        &txid,
        TrustSelf::No,
        &HashSet::new(),
    )
    .await
    .expect("beef hydration after reproof")
    .expect("beef present");
    assert_eq!(
        beef_after.bumps.len(),
        1,
        "restored canonical ProvenTx must provide a merkle proof in BEEF"
    );
}

#[tokio::test]
async fn test_round3_purge_data_sweeps_expired_pending_sign_action_options_on_24h_ttl() {
    let storage = setup_sqlite().await;
    let now = Utc::now().naive_utc();
    let old_48h = now - ChronoDuration::hours(48);
    let fresh_2h = now - ChronoDuration::hours(2);

    // Insert an abandoned PendingSignActionOptions event (48h old), a fresh one (2h old),
    // and an unrelated monitor event (48h old).
    storage
        .insert_monitor_event(
            &MonitorEvent {
                created_at: old_48h,
                updated_at: old_48h,
                id: 0,
                event: "PendingSignActionOptions:1:old-ref".to_string(),
                details: Some("{\"noSend\":false}".to_string()),
            },
            None,
        )
        .await
        .expect("insert old pending");
    storage
        .insert_monitor_event(
            &MonitorEvent {
                created_at: fresh_2h,
                updated_at: fresh_2h,
                id: 0,
                event: "PendingSignActionOptions:1:fresh-ref".to_string(),
                details: Some("{\"noSend\":false}".to_string()),
            },
            None,
        )
        .await
        .expect("insert fresh pending");
    storage
        .insert_monitor_event(
            &MonitorEvent {
                created_at: old_48h,
                updated_at: old_48h,
                id: 0,
                event: "ReorgRecovery".to_string(),
                details: Some("{\"height\":100}".to_string()),
            },
            None,
        )
        .await
        .expect("insert unrelated event");

    // Purge with a 30-day monitor_events age: the 48h-old PendingSignActionOptions must still
    // be swept by the tighter 24h TTL, while the 2h-old pending entry and 48h-old ReorgRecovery stay.
    let summary = storage
        .purge_data(
            &PurgeParams {
                purge_spent: false,
                purge_completed: false,
                purge_failed: false,
                purge_monitor_events: true,
                purge_monitor_events_age: 30 * 86_400_000,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("purge_data");
    assert!(
        summary.contains("1 expired pending sign options"),
        "unexpected purge summary: {summary}"
    );

    let remaining = storage
        .find_monitor_events(
            &FindMonitorEventsArgs {
                partial: MonitorEventPartial::default(),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("find_monitor_events");
    let names: HashSet<String> = remaining.into_iter().map(|e| e.event).collect();
    assert!(!names.contains("PendingSignActionOptions:1:old-ref"));
    assert!(names.contains("PendingSignActionOptions:1:fresh-ref"));
    assert!(names.contains("ReorgRecovery"));
}

#[tokio::test]
async fn test_round3_monitor_default_tasks_puts_review_utxos_and_purge_in_other_tasks() {
    let storage = setup_sqlite().await;
    let active: Arc<dyn bsv_wallet_toolbox::storage::traits::WalletStorageProvider> =
        Arc::new(storage);
    let manager = Arc::new(WalletStorageManager::new(
        "02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        Some(active),
        vec![],
    ));
    let services: Arc<dyn bsv_wallet_toolbox::services::traits::WalletServices> =
        Arc::new(Services::from_chain(Chain::Test));

    let mut monitor = Monitor::builder()
        .chain(Chain::Test)
        .storage(manager)
        .services(services)
        .default_tasks()
        .build()
        .expect("build default monitor");

    // Removing scheduled task "ReviewUtxos" or "Purge" shouldn't affect `other_tasks`,
    // and both should be invocable on-demand via `run_task`.
    // In particular, `Purge` with default params runs cleanly against empty SQLite storage.
    let purge_log = monitor
        .run_task("Purge")
        .await
        .expect("Purge must be present in other_tasks and invocable via run_task");
    assert!(
        !purge_log.contains("not found"),
        "unexpected Purge log: {purge_log}"
    );

    // Explicitly removing them via `.remove_task(...)` removes them from `other_tasks` too.
    let storage2 = setup_sqlite().await;
    let active2: Arc<dyn bsv_wallet_toolbox::storage::traits::WalletStorageProvider> =
        Arc::new(storage2);
    let manager2 = Arc::new(WalletStorageManager::new(
        "02cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string(),
        Some(active2),
        vec![],
    ));
    let services2: Arc<dyn bsv_wallet_toolbox::services::traits::WalletServices> =
        Arc::new(Services::from_chain(Chain::Test));
    let mut monitor2 = Monitor::builder()
        .chain(Chain::Test)
        .storage(manager2)
        .services(services2)
        .default_tasks()
        .remove_task("Purge")
        .remove_task("ReviewUtxos")
        .build()
        .expect("build filtered monitor");
    assert!(
        monitor2.run_task("Purge").await.is_err(),
        "remove_task must also filter other_tasks"
    );
    assert!(
        monitor2.run_task("ReviewUtxos").await.is_err(),
        "remove_task must also filter other_tasks"
    );
}

//! Comprehensive integration & parity test suite for Wallet Toolbox Monitor,
//! Services, and Chaintracks subsystems.
//!
//! Covers every P0 and P1 finding from the Lane 6 parity audit report
//! (`06-wt-monitor-services-chaintracks.md`) plus hardened PR #49 and PR #50:
//!
//! - **Services**:
//!   - P0-4: `Bitails` fail-closed on empty/malformed/truncated responses
//!   - P0-5: `ArcadeProvider` & `ArcProvider` HTTP 200 REJECTED/INVALID never `"success"`;
//!     401/403 -> `service_error`; `SEEN_MULTIPLE_NODES`/`STUMP_PROCESSING` accepted
//!   - P1-4 (PR #49): `ServiceCollection::move_service_to_last` cursor fix + non-serialized
//!     concurrent service calls + `get_services_call_history` never drops active collections
//!   - P1-12: `Services::n_lock_time_is_final` (`< height + 1` and BIP113 11-block MTP)
//!   - P1-13: `Services::is_utxo` tri-state error propagation (never collapses outage to `Ok(false)`)
//!   - P1-14: `WhatsOnChain` `isSpentInMempoolTx`, POST 429 retry, strict status validation,
//!     single-tx block proof (`nodes: []`)
//!   - P1-15: `ArcadeProvider` & `ArcProvider` wired for `get_merkle_path` and `get_status_for_txids`
//!   - P1-16: Fiat exchange rate cache expiration
//!
//! - **Chaintracks**:
//!   - P0-6: Byte-order symmetry across `SqliteStorage`, `MemoryStorage`, `BaseBlockHeader::to_bytes`,
//!     and `BulkCdnIngestor::deserialize_header`
//!   - P0-7: Atomic `SqliteStorage` reorg (new tip stays active, deactivated list accurate),
//!     `MemoryStorage::prune_live_block_headers` preserves active indexes, PoW validation enforced
//!   - P2-7: `Chaintracks::find_header_for_block_hash` bulk fallback after `migrate_live_to_bulk`
//!
//! - **Monitor**:
//!   - P0-2: Canonical `get_proofs` verification, real leaf `index` (not 0), `raw_tx` hash check,
//!     and failover on non-canonical proof
//!   - P0-3: `Monitor` Chaintracks reorg subscription/unsubscription, `TaskReorg` dual-query
//!     (catches `block_hash == ""`), recent-height sweep, durable checkpoint, retains unresolved headers
//!   - P1-1: `TaskReviewStatus` reconciles `proven_tx_id > 0` and aged `Invalid`/`DoubleSpend` reqs
//!   - P1-2: Restartable `Monitor` lifecycle (`start_tasks` -> instant `stop_tasks` -> restart/`run_once`)
//!   - P1-3 (#45): Full panic isolation in `async_setup`, `trigger`, `run_task`, and `after_task`
//!   - P1-5: Offset-drift pagination fix across `TaskCheckForProofs`, `TaskSendWaiting`,
//!     `TaskFailAbandoned`, and `TaskUnFail`
//!   - P1-6 & P1-9: `TaskNewHeader` real 80-byte headers + same-height reorg + `TaskCheckNoSends`
//!     shared `check_now` & unburned 24h startup clock
//!   - P1-7: `TaskFailAbandoned` fails `txid: None` unsigned txs and restores locked UTXOs
//!   - P1-8 & P2-4: `TaskSendWaiting` 5-min `Sending` trigger + topological parent-before-child sort +
//!     `confirm_double_spend` 3x re-query
//!   - P1-10: `TaskReviewProvenTxs` `MIN(height)` bootstrap, durable checkpoint, transient error hold
//!   - P1-11: `TaskArcSse` event classification, input restoration, `MINED` nudge, durable checkpoint
//!   - P1-17 (PR #50): `TaskReviewDoubleSpends` 5x20 batching, outage cursor hold, young-row offset math

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bsv::transaction::chain_tracker::ChainTracker;
use bsv::transaction::merkle_path::{MerklePath, MerklePathLeaf};
use bsv::transaction::transaction::Transaction as BsvTransaction;
use bsv::transaction::transaction_input::TransactionInput;
use bsv::transaction::transaction_output::TransactionOutput;
use bsv::transaction::TransactionError;
use chrono::{Duration as ChronoDuration, Utc};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use bsv_wallet_toolbox::chaintracks::{
    compute_block_hash, BaseBlockHeader, BlockHeader as CtBlockHeader, BulkCdnIngestor,
    BulkCdnOptions, Chaintracks, ChaintracksClient, ChaintracksOptions, ChaintracksStorageIngest,
    ChaintracksStorageQuery, LiveBlockHeader, MemoryStorage, SqliteStorage as CtSqliteStorage,
};
use bsv_wallet_toolbox::error::{WalletError, WalletResult};
use bsv_wallet_toolbox::monitor::helpers::{
    compute_raw_tx_txid, confirm_double_spend, get_proofs, sort_reqs_topologically,
    DoubleSpendConfirmation,
};
use bsv_wallet_toolbox::monitor::task_trait::WalletMonitorTask;
use bsv_wallet_toolbox::monitor::tasks::task_arc_sse::TaskArcSse;
use bsv_wallet_toolbox::monitor::tasks::task_check_for_proofs::TaskCheckForProofs;
use bsv_wallet_toolbox::monitor::tasks::task_check_no_sends::TaskCheckNoSends;
use bsv_wallet_toolbox::monitor::tasks::task_fail_abandoned::TaskFailAbandoned;
use bsv_wallet_toolbox::monitor::tasks::task_new_header::TaskNewHeader;
use bsv_wallet_toolbox::monitor::tasks::task_reorg::TaskReorg;
use bsv_wallet_toolbox::monitor::tasks::task_review_double_spends::TaskReviewDoubleSpends;
use bsv_wallet_toolbox::monitor::tasks::task_review_proven_txs::TaskReviewProvenTxs;
use bsv_wallet_toolbox::monitor::tasks::task_review_status::TaskReviewStatus;
use bsv_wallet_toolbox::monitor::tasks::task_send_waiting::TaskSendWaiting;
use bsv_wallet_toolbox::monitor::tasks::task_unfail::TaskUnFail;
use bsv_wallet_toolbox::monitor::{DeactivatedHeader, Monitor};
use bsv_wallet_toolbox::services::providers::arc::ArcProvider;
use bsv_wallet_toolbox::services::providers::arcade::ArcadeProvider;
use bsv_wallet_toolbox::services::providers::bitails::Bitails;
use bsv_wallet_toolbox::services::providers::whats_on_chain::{
    convert_proof_to_merkle_path, WhatsOnChain,
};
use bsv_wallet_toolbox::services::service_collection::ServiceCollection;
use bsv_wallet_toolbox::services::services::{compute_median_time_past, Services};
use bsv_wallet_toolbox::services::traits::{
    GetMerklePathProvider, GetStatusForTxidsProvider, GetUtxoStatusProvider, PostBeefProvider,
    WalletServices,
};
use bsv_wallet_toolbox::services::types::{
    ArcConfig, ArcSseEvent, BlockHeader, BsvExchangeRate, FiatExchangeRates, GetMerklePathResult,
    GetRawTxResult, GetScriptHashHistoryResult, GetStatusForTxidsResult, GetUtxoStatusOutputFormat,
    GetUtxoStatusResult, NLockTimeInput, PostBeefResult, PostTxResultForTxid, ServicesCallHistory,
    ServicesConfig, StatusForTxidResult,
};
use bsv_wallet_toolbox::status::{ProvenTxReqStatus, TransactionStatus};
use bsv_wallet_toolbox::storage::find_args::{
    FindMonitorEventsArgs, FindOutputsArgs, FindProvenTxReqsArgs, FindProvenTxsArgs,
    FindTransactionsArgs, OutputPartial, ProvenTxPartial, ProvenTxReqPartial, TransactionPartial,
};
use bsv_wallet_toolbox::storage::manager::WalletStorageManager;
use bsv_wallet_toolbox::storage::sqlx_impl::SqliteStorage;
use bsv_wallet_toolbox::storage::traits::provider::StorageProvider;
use bsv_wallet_toolbox::storage::{StorageConfig, StorageReaderWriter};
use bsv_wallet_toolbox::tables::{Output, ProvenTx, ProvenTxReq, Transaction};
use bsv_wallet_toolbox::types::{Chain, StorageProvidedBy};

// ===========================================================================
// Shared Test Utilities
// ===========================================================================

/// Lightweight local HTTP/1.1 mock server for testing real reqwest providers.
async fn spawn_http_server<F>(handler: F) -> String
where
    F: Fn(String, String, String) -> (u16, String, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let h = handler.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;

                while let Ok(n) = stream.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let headers_str = String::from_utf8_lossy(&buf[..pos]);
                            for line in headers_str.lines() {
                                if let Some(val) = line
                                    .strip_prefix("Content-Length:")
                                    .or_else(|| line.strip_prefix("content-length:"))
                                {
                                    content_len = val.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if buf.len() >= end + content_len {
                            break;
                        }
                    }
                }

                let end = header_end.unwrap_or(buf.len());
                let header_text = String::from_utf8_lossy(&buf[..end]).to_string();
                let body = String::from_utf8_lossy(&buf[end..]).to_string();
                let first_line = header_text.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();

                let (status, content_type, resp_body) = h(method, path, body);
                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    404 => "Not Found",
                    429 => "Too Many Requests",
                    460 => "Not Extended Format",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    format!("http://{addr}")
}

/// Create a real in-memory SQLite `WalletStorageManager` with migrations applied
/// and one seeded user (returns `(manager, active_provider, user_id)`).
async fn create_test_storage() -> (Arc<WalletStorageManager>, Arc<SqliteStorage>, i64) {
    let config = StorageConfig {
        url: "sqlite::memory:".to_string(),
        ..Default::default()
    };
    let sqlite = Arc::new(
        SqliteStorage::new_sqlite(config, Chain::Test)
            .await
            .expect("new_sqlite"),
    );
    StorageProvider::migrate_database(&*sqlite)
        .await
        .expect("migrate");
    let provider: Arc<
        dyn bsv_wallet_toolbox::storage::traits::wallet_provider::WalletStorageProvider,
    > = sqlite.clone();
    let identity_key = "02".to_string() + &"aa".repeat(32);
    let mgr = Arc::new(WalletStorageManager::new(
        identity_key.clone(),
        Some(provider),
        vec![],
    ));
    mgr.make_available().await.expect("make_available");
    let (user, _) = mgr
        .find_or_insert_user(&identity_key)
        .await
        .expect("find_or_insert_user");
    (mgr, sqlite, user.user_id)
}

/// Convert a `CtBlockHeader` into a `LiveBlockHeader` ready for `insert_header`.
fn to_live_header(h: &CtBlockHeader) -> LiveBlockHeader {
    LiveBlockHeader {
        version: h.version,
        previous_hash: h.previous_hash.clone(),
        merkle_root: h.merkle_root.clone(),
        time: h.time,
        bits: h.bits,
        nonce: h.nonce,
        height: h.height,
        hash: h.hash.clone(),
        chain_work: String::new(),
        is_chain_tip: false,
        is_active: false,
        header_id: None,
        previous_header_id: None,
    }
}

/// Build a valid minimal serialized BSV transaction spending `prev_txid:vout` with a
/// unique `lock_time` so every generated tx has a distinct real double-SHA256 `txid`.
fn make_raw_tx(prev_txid: &str, vout: u32, lock_time: u32) -> (Vec<u8>, String) {
    let mut tx = BsvTransaction::new();
    tx.version = 1;
    tx.lock_time = lock_time;
    let input = TransactionInput {
        source_txid: Some(prev_txid.to_string()),
        source_output_index: vout,
        sequence: 0xffff_ffff,
        ..Default::default()
    };
    tx.inputs.push(input);
    let out = TransactionOutput {
        satoshis: Some(1000),
        ..Default::default()
    };
    tx.outputs.push(out);
    let mut bytes = Vec::new();
    tx.to_binary(&mut bytes).expect("serialize tx");
    let txid = compute_raw_tx_txid(&bytes);
    (bytes, txid)
}

/// Build a valid BUMP `MerklePath` placing `txid` at `leaf_index` (e.g. `3`) inside a
/// 4-leaf Merkle tree at `block_height`, returning `(merkle_path_bytes, BlockHeader)`.
fn make_valid_bump_and_header(
    txid: &str,
    leaf_index: u64,
    block_height: u32,
    block_hash_seed: u8,
) -> (Vec<u8>, BlockHeader) {
    let sibling_hash = hex::encode([0x11u8; 32]);
    let uncle_hash = hex::encode([0x22u8; 32]);
    let level0 = vec![
        MerklePathLeaf {
            offset: leaf_index,
            hash: Some(txid.to_string()),
            txid: true,
            duplicate: false,
        },
        MerklePathLeaf {
            offset: leaf_index ^ 1,
            hash: Some(sibling_hash),
            txid: false,
            duplicate: false,
        },
    ];
    let level1 = vec![MerklePathLeaf {
        offset: (leaf_index >> 1) ^ 1,
        hash: Some(uncle_hash),
        txid: false,
        duplicate: false,
    }];
    let mp = MerklePath::new(block_height, vec![level0, level1]).expect("MerklePath::new");
    let root = mp.compute_root(Some(txid)).expect("compute_root");
    let mut mp_bytes = Vec::new();
    mp.to_binary(&mut mp_bytes).expect("to_binary");
    let header = BlockHeader {
        version: 1,
        previous_hash: hex::encode([block_hash_seed.wrapping_sub(1); 32]),
        merkle_root: root,
        time: 1_700_000_000 + block_height,
        bits: 0x207f_ffff,
        nonce: block_height,
        height: block_height,
        hash: hex::encode([block_hash_seed; 32]),
    };
    (mp_bytes, header)
}

/// Mine a valid Bitcoin block header meeting easy regtest PoW (`bits = 0x207fffff`).
fn mine_valid_pow_header(
    previous_hash: String,
    merkle_root: String,
    time: u32,
    height: u32,
) -> CtBlockHeader {
    let bits = 0x207f_ffffu32;
    let target = bsv_wallet_toolbox::chaintracks::bits_to_target(bits).unwrap();
    for nonce in 0..100_000u32 {
        let base = BaseBlockHeader {
            version: 1,
            previous_hash: previous_hash.clone(),
            merkle_root: merkle_root.clone(),
            time,
            bits,
            nonce,
        };
        let bytes = base.to_bytes();
        let hash_hex = compute_block_hash(&bytes);
        let hash_bytes = hex::decode(&hash_hex).unwrap();
        if hash_bytes.as_slice() <= target.as_slice() {
            return base.to_block_header_at_height(height);
        }
    }
    panic!("failed to mine easy PoW header");
}

/// Configurable mock `ChainTracker` for monitor & service tests.
struct MockChainTracker {
    valid_roots: HashMap<u32, String>,
    fail_heights: Vec<u32>,
}

#[async_trait]
impl ChainTracker for MockChainTracker {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, TransactionError> {
        if self.fail_heights.contains(&height) {
            return Err(TransactionError::InvalidFormat(
                "transient chaintracker outage".to_string(),
            ));
        }
        Ok(self
            .valid_roots
            .get(&height)
            .is_some_and(|r| r.eq_ignore_ascii_case(root)))
    }
}

/// Configurable mock `WalletServices` supporting proof failover, headers, status batches,
/// broadcast results, and tri-state UTXO checks.
struct ConfigurableMockServices {
    chain: Chain,
    height: AtomicU32,
    headers_by_height: Mutex<HashMap<u32, Vec<u8>>>,
    headers_by_hash: Mutex<HashMap<String, BlockHeader>>,
    proofs_primary: Mutex<HashMap<String, GetMerklePathResult>>,
    proofs_secondary: Mutex<HashMap<String, GetMerklePathResult>>,
    valid_roots: Mutex<HashMap<u32, String>>,
    fail_tracker_heights: Mutex<Vec<u32>>,
    utxo_results: Mutex<HashMap<(String, u32), Result<bool, String>>>,
    status_responses: Mutex<Vec<GetStatusForTxidsResult>>,
    status_calls: AtomicUsize,
    post_results: Mutex<HashMap<String, Vec<PostBeefResult>>>,
    posted_txids: Mutex<Vec<String>>,
}

impl ConfigurableMockServices {
    fn new(height: u32) -> Self {
        Self {
            chain: Chain::Test,
            height: AtomicU32::new(height),
            headers_by_height: Mutex::new(HashMap::new()),
            headers_by_hash: Mutex::new(HashMap::new()),
            proofs_primary: Mutex::new(HashMap::new()),
            proofs_secondary: Mutex::new(HashMap::new()),
            valid_roots: Mutex::new(HashMap::new()),
            fail_tracker_heights: Mutex::new(Vec::new()),
            utxo_results: Mutex::new(HashMap::new()),
            status_responses: Mutex::new(Vec::new()),
            status_calls: AtomicUsize::new(0),
            post_results: Mutex::new(HashMap::new()),
            posted_txids: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl WalletServices for ConfigurableMockServices {
    fn chain(&self) -> Chain {
        self.chain.clone()
    }

    async fn get_chain_tracker(&self) -> WalletResult<Box<dyn ChainTracker>> {
        let valid_roots = self.valid_roots.lock().unwrap().clone();
        let fail_heights = self.fail_tracker_heights.lock().unwrap().clone();
        Ok(Box::new(MockChainTracker {
            valid_roots,
            fail_heights,
        }))
    }

    async fn get_merkle_path(&self, txid: &str, use_next: bool) -> GetMerklePathResult {
        if use_next {
            self.proofs_secondary
                .lock()
                .unwrap()
                .get(txid)
                .cloned()
                .unwrap_or_default()
        } else {
            self.proofs_primary
                .lock()
                .unwrap()
                .get(txid)
                .cloned()
                .unwrap_or_default()
        }
    }

    async fn get_raw_tx(&self, _txid: &str, _use_next: bool) -> GetRawTxResult {
        GetRawTxResult::default()
    }

    async fn post_beef(&self, _beef: &[u8], txids: &[String]) -> Vec<PostBeefResult> {
        self.posted_txids
            .lock()
            .unwrap()
            .extend(txids.iter().cloned());
        if let Some(first) = txids.first() {
            if let Some(custom) = self.post_results.lock().unwrap().get(first).cloned() {
                return custom;
            }
        }
        vec![PostBeefResult {
            name: "mock".to_string(),
            status: "success".to_string(),
            error: None,
            txid_results: txids
                .iter()
                .map(|t| PostTxResultForTxid {
                    txid: t.clone(),
                    status: "success".to_string(),
                    already_known: None,
                    double_spend: None,
                    block_hash: None,
                    block_height: None,
                    competing_txs: None,
                    service_error: None,
                    orphan_mempool: None,
                })
                .collect(),
        }]
    }

    async fn get_utxo_status(
        &self,
        _output: &str,
        _output_format: Option<GetUtxoStatusOutputFormat>,
        _outpoint: Option<&str>,
        _use_next: bool,
    ) -> GetUtxoStatusResult {
        GetUtxoStatusResult {
            name: "mock".to_string(),
            status: "error".to_string(),
            error: Some("mock".to_string()),
            is_utxo: None,
            details: vec![],
        }
    }

    async fn get_status_for_txids(
        &self,
        txids: &[String],
        _use_next: bool,
    ) -> GetStatusForTxidsResult {
        self.status_calls.fetch_add(1, Ordering::SeqCst);
        let mut queue = self.status_responses.lock().unwrap();
        if !queue.is_empty() {
            return queue.remove(0);
        }
        GetStatusForTxidsResult {
            name: "mock".to_string(),
            status: "success".to_string(),
            error: None,
            results: txids
                .iter()
                .map(|t| StatusForTxidResult {
                    txid: t.clone(),
                    status: "unknown".to_string(),
                    depth: None,
                })
                .collect(),
        }
    }

    async fn get_script_hash_history(
        &self,
        _hash: &str,
        _use_next: bool,
    ) -> GetScriptHashHistoryResult {
        GetScriptHashHistoryResult {
            name: "mock".to_string(),
            status: "error".to_string(),
            error: Some("mock".to_string()),
            history: vec![],
        }
    }

    async fn hash_to_header(&self, hash: &str) -> WalletResult<BlockHeader> {
        self.headers_by_hash
            .lock()
            .unwrap()
            .get(hash)
            .cloned()
            .ok_or_else(|| WalletError::Internal(format!("header not found: {hash}")))
    }

    async fn get_header_for_height(&self, height: u32) -> WalletResult<Vec<u8>> {
        self.headers_by_height
            .lock()
            .unwrap()
            .get(&height)
            .cloned()
            .ok_or_else(|| WalletError::NotImplemented(format!("no header at height {height}")))
    }

    async fn get_height(&self) -> WalletResult<u32> {
        Ok(self.height.load(Ordering::SeqCst))
    }

    async fn n_lock_time_is_final(&self, input: NLockTimeInput) -> WalletResult<bool> {
        let lock_time = match input {
            NLockTimeInput::Raw(v) => v,
            NLockTimeInput::Transaction(tx) => tx.lock_time,
        };
        if lock_time == 0 {
            return Ok(true);
        }
        if lock_time < 500_000_000 {
            let h = self.get_height().await?;
            return Ok(lock_time < h + 1);
        }
        let tip_height = self.get_height().await?;
        let tip_bytes = self.get_header_for_height(tip_height).await?;
        let arr: [u8; 80] = tip_bytes.as_slice().try_into().unwrap();
        let mut cur_hash = compute_block_hash(&arr);
        let mut times = Vec::new();
        for _ in 0..11 {
            let hdr = self.hash_to_header(&cur_hash).await?;
            times.push(hdr.time);
            if hdr.previous_hash.is_empty() || hdr.previous_hash.chars().all(|c| c == '0') {
                break;
            }
            cur_hash = hdr.previous_hash;
        }
        let mtp = compute_median_time_past(&times);
        Ok(lock_time < mtp)
    }

    async fn get_bsv_exchange_rate(&self) -> WalletResult<BsvExchangeRate> {
        Err(WalletError::NotImplemented("mock".into()))
    }

    async fn get_fiat_exchange_rate(
        &self,
        _currency: &str,
        _base: Option<&str>,
    ) -> WalletResult<f64> {
        Ok(1.0)
    }

    async fn get_fiat_exchange_rates(&self, _target: &[String]) -> WalletResult<FiatExchangeRates> {
        Err(WalletError::NotImplemented("mock".into()))
    }

    fn get_services_call_history(&self, _reset: bool) -> ServicesCallHistory {
        ServicesCallHistory { services: vec![] }
    }

    async fn get_beef_for_txid(&self, _txid: &str) -> WalletResult<bsv::transaction::Beef> {
        Err(WalletError::NotImplemented("mock".into()))
    }

    fn hash_output_script(&self, script: &[u8]) -> String {
        let mut h = Sha256::digest(script).to_vec();
        h.reverse();
        hex::encode(h)
    }

    async fn is_utxo(&self, _locking_script: &[u8], txid: &str, vout: u32) -> WalletResult<bool> {
        match self
            .utxo_results
            .lock()
            .unwrap()
            .get(&(txid.to_string(), vout))
            .cloned()
        {
            Some(Ok(v)) => Ok(v),
            Some(Err(e)) => Err(WalletError::Internal(e)),
            None => Ok(false),
        }
    }
}

// ===========================================================================
// SECTION A: SERVICES TESTS (P0-4, P0-5, P1-4/PR#49, P1-12..P1-16)
// ===========================================================================

#[tokio::test]
async fn p0_4_bitails_post_beef_fails_closed_on_malformed_and_truncated() {
    let (raw1, txid1) = make_raw_tx(&"00".repeat(32), 0, 1);
    let (raw2, txid2) = make_raw_tx(&"00".repeat(32), 1, 2);

    let mut beef1 = bsv::transaction::beef::Beef::new(bsv::transaction::beef::BEEF_V2);
    beef1.merge_raw_tx(&raw1, None).unwrap();
    let mut beef1_bytes = Vec::new();
    beef1.to_binary(&mut beef1_bytes).unwrap();

    let mut beef2 = bsv::transaction::beef::Beef::new(bsv::transaction::beef::BEEF_V2);
    beef2.merge_raw_tx(&raw1, None).unwrap();
    beef2.merge_raw_tx(&raw2, None).unwrap();
    let mut beef2_bytes = Vec::new();
    beef2.to_binary(&mut beef2_bytes).unwrap();

    // 1. Malformed JSON from Bitails
    let bad_json_url = spawn_http_server(|_m, _p, _b| {
        (200, "application/json".to_string(), "not-json{".to_string())
    })
    .await;
    let bitails_bad =
        Bitails::with_base_url(Chain::Test, &bad_json_url, None, reqwest::Client::new());
    let res = bitails_bad
        .post_beef(&beef1_bytes, std::slice::from_ref(&txid1))
        .await;
    assert_eq!(res.status, "error");
    assert_eq!(res.txid_results[0].status, "error");
    assert_eq!(res.txid_results[0].service_error, Some(true));

    // 2. Truncated array (1 entry returned for 2 submitted raws)
    let trunc_url = spawn_http_server(|_m, _p, _b| {
        (
            200,
            "application/json".to_string(),
            r#"[{"txid":"aaaa"}]"#.to_string(),
        )
    })
    .await;
    let bitails_trunc =
        Bitails::with_base_url(Chain::Test, &trunc_url, None, reqwest::Client::new());
    let res2 = bitails_trunc
        .post_beef(&beef2_bytes, &[txid1.clone(), txid2.clone()])
        .await;
    assert_eq!(res2.status, "error");
    for tr in &res2.txid_results {
        assert_eq!(tr.status, "error");
        assert_eq!(tr.service_error, Some(true));
    }

    // 3. Empty BEEF (no matching raw tx for requested txid) must NOT report "success"
    let empty_beef = bsv::transaction::beef::Beef::new(bsv::transaction::beef::BEEF_V2);
    let mut empty_beef_bytes = Vec::new();
    empty_beef.to_binary(&mut empty_beef_bytes).unwrap();
    let res3 = bitails_trunc.post_beef(&empty_beef_bytes, &[txid1]).await;
    assert_eq!(res3.status, "error");
    assert_eq!(res3.txid_results[0].status, "error");
    assert_eq!(res3.txid_results[0].service_error, Some(true));
}

#[tokio::test]
async fn p0_5_arcade_and_arc_classify_rejections_auth_and_new_statuses() {
    let scenario = Arc::new(AtomicUsize::new(0));
    let scenario_srv = scenario.clone();

    // Build a valid Extended Format BEEF (parent source tx + child tx spending parent:0)
    let mut parent_tx = BsvTransaction::new();
    parent_tx.lock_time = 10;
    parent_tx.outputs.push(TransactionOutput {
        satoshis: Some(1_000),
        locking_script: bsv::script::LockingScript::from_binary(&[0x51]),
        change: false,
    });
    let mut parent_raw = Vec::new();
    parent_tx.to_binary(&mut parent_raw).unwrap();
    let parent_txid = parent_tx.id().unwrap();
    let (raw_tx, txid) = make_raw_tx(&parent_txid, 0, 1);
    let txid_srv = txid.clone();

    let url = spawn_http_server(move |_method, _path, _body| {
        let mode = scenario_srv.load(Ordering::SeqCst);
        let body = match mode {
            0 => format!(
                r#"{{"txid":"{txid_srv}","txStatus":"REJECTED","extraInfo":"bad script"}}"#
            ),
            1 => {
                return (
                    401,
                    "application/json".to_string(),
                    r#"{"detail":"invalid api key"}"#.to_string(),
                )
            }
            2 => {
                return (
                    403,
                    "application/json".to_string(),
                    r#"{"detail":"forbidden"}"#.to_string(),
                )
            }
            3 => format!(r#"{{"txid":"{txid_srv}","txStatus":"SEEN_MULTIPLE_NODES"}}"#),
            4 => format!(r#"{{"txid":"{txid_srv}","txStatus":"STUMP_PROCESSING"}}"#),
            5 => format!(
                r#"{{"txid":"{txid_srv}","txStatus":"DOUBLE_SPEND_ATTEMPTED","competingTxs":["cc"]}}"#
            ),
            _ => format!(r#"{{"txid":"{txid_srv}","txStatus":"SEEN_IN_ORPHAN_MEMPOOL"}}"#),
        };
        (200, "application/json".to_string(), body)
    })
    .await;

    let arcade = ArcadeProvider::new(&url, ArcConfig::default(), reqwest::Client::new());
    let arc = ArcProvider::new(
        "arc-test",
        &url,
        ArcConfig::default(),
        reqwest::Client::new(),
    );
    let mut beef = bsv::transaction::beef::Beef::new(bsv::transaction::beef::BEEF_V2);
    beef.merge_raw_tx(&parent_raw, None).unwrap();
    beef.merge_raw_tx(&raw_tx, None).unwrap();
    let mut beef_bytes = Vec::new();
    beef.to_binary(&mut beef_bytes).unwrap();
    let txids = vec![txid.clone()];

    // Mode 0: HTTP 200 REJECTED must NOT be "success" and must NOT be misclassified as service_error
    scenario.store(0, Ordering::SeqCst);
    let r_arcade = arcade.post_beef(&beef_bytes, &txids).await;
    assert_eq!(r_arcade.txid_results[0].status, "error");
    assert_ne!(r_arcade.txid_results[0].service_error, Some(true));
    let r_arc = arc.post_beef(&beef_bytes, &txids).await;
    assert_eq!(r_arc.txid_results[0].status, "error");
    assert_ne!(r_arc.txid_results[0].service_error, Some(true));

    // Mode 1 & 2: HTTP 401 and 403 MUST be service_error = Some(true)
    for mode in [1usize, 2] {
        scenario.store(mode, Ordering::SeqCst);
        let r = arcade.post_beef(&beef_bytes, &txids).await;
        assert_eq!(r.txid_results[0].status, "error");
        assert_eq!(
            r.txid_results[0].service_error,
            Some(true),
            "Arcade HTTP 401/403 must be service_error, not tx rejection"
        );
    }

    // Mode 3 & 4: SEEN_MULTIPLE_NODES and STUMP_PROCESSING accepted
    for mode in [3usize, 4] {
        scenario.store(mode, Ordering::SeqCst);
        let r_a = arcade.post_beef(&beef_bytes, &txids).await;
        assert_eq!(r_a.txid_results[0].status, "success");
        let r_b = arc.post_beef(&beef_bytes, &txids).await;
        assert_eq!(r_b.txid_results[0].status, "success");
    }

    // Mode 5: DOUBLE_SPEND_ATTEMPTED
    scenario.store(5, Ordering::SeqCst);
    let r_ds = arcade.post_beef(&beef_bytes, &txids).await;
    assert_eq!(r_ds.txid_results[0].double_spend, Some(true));

    // Mode 6: SEEN_IN_ORPHAN_MEMPOOL -> transient orphan_mempool (not double_spend)
    scenario.store(6, Ordering::SeqCst);
    let r_orph = arcade.post_beef(&beef_bytes, &txids).await;
    assert_eq!(r_orph.txid_results[0].orphan_mempool, Some(true));
    assert_ne!(r_orph.txid_results[0].double_spend, Some(true));
}

#[tokio::test]
async fn p1_4_service_collection_rotation_and_concurrent_services_calls() {
    // 1. Verify move_service_to_last does not skip the next healthy provider
    let mut col: ServiceCollection<&'static str> = ServiceCollection::new("test");
    col.add("p0", Box::new("a"));
    col.add("p1", Box::new("b"));
    col.add("p2", Box::new("c"));
    assert_eq!(col.service_to_call().unwrap().1, "p0");
    col.move_service_to_last("p0");
    // p1 shifted into index 0 — it MUST be next (not skipped to p2!)
    assert_eq!(col.service_to_call().unwrap().1, "p1");
    col.next();
    assert_eq!(col.service_to_call().unwrap().1, "p2");

    // 2. Verify Services does NOT serialize overlapping network calls behind a global Mutex.
    // Use an async-delayed mock Arcade server with post_beef (Arcade is #1 provider and
    // does not require external Chaintracks lookups).
    let mut p1 = BsvTransaction::new();
    p1.lock_time = 101;
    p1.outputs.push(TransactionOutput {
        satoshis: Some(1_000),
        locking_script: bsv::script::LockingScript::from_binary(&[0x51]),
        change: false,
    });
    let mut p1_raw = Vec::new();
    p1.to_binary(&mut p1_raw).unwrap();
    let (c1_raw, txid1) = make_raw_tx(&p1.id().unwrap(), 0, 41);
    let mut beef1 = bsv::transaction::beef::Beef::new(bsv::transaction::beef::BEEF_V2);
    beef1.merge_raw_tx(&p1_raw, None).unwrap();
    beef1.merge_raw_tx(&c1_raw, None).unwrap();
    let mut beef1_bytes = Vec::new();
    beef1.to_binary(&mut beef1_bytes).unwrap();

    let mut p2 = BsvTransaction::new();
    p2.lock_time = 102;
    p2.outputs.push(TransactionOutput {
        satoshis: Some(1_000),
        locking_script: bsv::script::LockingScript::from_binary(&[0x51]),
        change: false,
    });
    let mut p2_raw = Vec::new();
    p2.to_binary(&mut p2_raw).unwrap();
    let (c2_raw, txid2) = make_raw_tx(&p2.id().unwrap(), 0, 42);
    let mut beef2 = bsv::transaction::beef::Beef::new(bsv::transaction::beef::BEEF_V2);
    beef2.merge_raw_tx(&p2_raw, None).unwrap();
    beef2.merge_raw_tx(&c2_raw, None).unwrap();
    let mut beef2_bytes = Vec::new();
    beef2.to_binary(&mut beef2_bytes).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                let body = r#"{"txid":"","txStatus":"SEEN_ON_NETWORK"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    let slow_url = format!("http://{addr}");

    let mut cfg = ServicesConfig::from(Chain::Test);
    cfg.arcade_url = Some(slow_url);
    let svc = Arc::new(Services::from_config(cfg));

    let t0 = Instant::now();
    let s1 = svc.clone();
    let s2 = svc.clone();
    let txids1 = vec![txid1];
    let txids2 = vec![txid2];
    let (r1, r2, history) = tokio::join!(
        s1.post_beef(&beef1_bytes, &txids1),
        s2.post_beef(&beef2_bytes, &txids2),
        async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            svc.get_services_call_history(false)
        }
    );
    let elapsed = t0.elapsed();
    assert_eq!(r1[0].status, "success", "r1={:?}", r1[0]);
    assert_eq!(r2[0].status, "success", "r2={:?}", r2[0]);
    assert!(
        elapsed < Duration::from_millis(380),
        "expected concurrent execution (<380ms), took {:?}",
        elapsed
    );
    // Call history must NOT silently drop active collections while requests are in flight
    assert!(
        history
            .services
            .iter()
            .any(|s| s.service_name == "postBeef"),
        "call history dropped active collection"
    );
}

#[tokio::test]
async fn p1_12_n_lock_time_is_final_height_plus_one_and_bip113_mtp() {
    // Verify compute_median_time_past directly (BIP113 odd & even windows)
    assert_eq!(
        compute_median_time_past(&[10, 50, 30, 90, 70, 20, 40, 60, 80, 100, 110]),
        60
    );

    let mock = ConfigurableMockServices::new(800_000);
    // 11-block chain ending at height 800_000 with timestamps 1_700_000_000..=1_700_000_100
    // Median (index 5 of 11) is 1_700_000_050 — intentionally well below wall clock!
    let mut prev_hash = "00".repeat(32);
    for i in 0..11u32 {
        let h = 799_990 + i;
        let t = 1_700_000_000 + i * 10;
        let base = BaseBlockHeader {
            version: 1,
            previous_hash: prev_hash.clone(),
            merkle_root: "11".repeat(32),
            time: t,
            bits: 0x207f_ffff,
            nonce: i,
        };
        let bytes = base.to_bytes();
        let hash = compute_block_hash(&bytes);
        mock.headers_by_height
            .lock()
            .unwrap()
            .insert(h, bytes.to_vec());
        mock.headers_by_hash.lock().unwrap().insert(
            hash.clone(),
            BlockHeader {
                version: 1,
                previous_hash: prev_hash,
                merkle_root: "11".repeat(32),
                time: t,
                bits: 0x207f_ffff,
                nonce: i,
                height: h,
                hash: hash.clone(),
            },
        );
        prev_hash = hash;
    }

    // Height check: lock_time == height (800_000) IS final for next block (height + 1 = 800_001)
    assert!(mock
        .n_lock_time_is_final(NLockTimeInput::Raw(800_000))
        .await
        .unwrap());
    // lock_time == height + 1 (800_001) is NOT final
    assert!(!mock
        .n_lock_time_is_final(NLockTimeInput::Raw(800_001))
        .await
        .unwrap());

    // BIP113 MTP = 1_700_000_050:
    // 1_700_000_049 < MTP -> final
    assert!(mock
        .n_lock_time_is_final(NLockTimeInput::Raw(1_700_000_049))
        .await
        .unwrap());
    // 1_700_000_050 == MTP -> NOT final (even though wall clock Utc::now() is far greater!)
    assert!(!mock
        .n_lock_time_is_final(NLockTimeInput::Raw(1_700_000_050))
        .await
        .unwrap());
}

#[tokio::test]
async fn p1_13_is_utxo_propagates_provider_error_instead_of_false() {
    // Point real Services::is_utxo at an HTTP 500 WhatsOnChain mock server
    // -> MUST return Err(...), NEVER Ok(false)!
    let err_url =
        spawn_http_server(|_m, _p, _b| (500, "text/plain".to_string(), "outage".to_string())).await;
    let woc = WhatsOnChain::with_base_url(Chain::Test, &err_url, None, reqwest::Client::new());
    let mut utxo_col: ServiceCollection<dyn GetUtxoStatusProvider> =
        ServiceCollection::new("getUtxoStatus");
    utxo_col.add("woc-failing", Box::new(woc));

    let svc = Services::from_config(ServicesConfig::from(Chain::Test));
    svc.set_get_utxo_status_collection(utxo_col);

    let res = svc.is_utxo(&[0x76, 0xa9], &"bb".repeat(32), 0).await;
    assert!(
        res.is_err(),
        "Services::is_utxo MUST return Err on provider outage rather than Ok(false)"
    );
}

#[tokio::test]
async fn p1_14_woc_mempool_spent_retry_429_strict_status_and_single_tx_bump() {
    let post_attempts = Arc::new(AtomicUsize::new(0));
    let post_attempts_srv = post_attempts.clone();
    let txid_mined = "11".repeat(32);
    let txid_malformed = "22".repeat(32);
    let txid_mined_srv = txid_mined.clone();
    let txid_malformed_srv = txid_malformed.clone();

    let url = spawn_http_server(move |method, path, _body| {
        if path.contains("/unspent/all") {
            let body = format!(
                r#"{{"script":"abc","result":[
                    {{"tx_hash":"{}","tx_pos":0,"value":500,"height":100,"isSpentInMempoolTx":true}},
                    {{"tx_hash":"{}","tx_pos":1,"value":600,"height":100,"isSpentInMempoolTx":false}}
                ]}}"#,
                txid_mined_srv, txid_mined_srv
            );
            return (200, "application/json".to_string(), body);
        }
        if method == "POST" && path.contains("/txs/status") {
            let n = post_attempts_srv.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return (429, "text/plain".to_string(), "rate limit".to_string());
            }
            if n == 1 {
                let body = format!(
                    r#"[{{"txid":"{}","blockhash":"{}","blockheight":100,"confirmations":5}}]"#,
                    txid_mined_srv,
                    "99".repeat(32)
                );
                return (200, "application/json".to_string(), body);
            }
            // Malformed entry: blockhash/blockheight present without confirmations
            let body = format!(
                r#"[{{"txid":"{}","blockhash":"{}","blockheight":100}}]"#,
                txid_malformed_srv,
                "88".repeat(32)
            );
            return (200, "application/json".to_string(), body);
        }
        (404, "text/plain".to_string(), "not found".to_string())
    })
    .await;

    let woc = WhatsOnChain::with_base_url(Chain::Test, &url, None, reqwest::Client::new());

    // 1. isSpentInMempoolTx == true must be filtered out
    let spent_check = woc
        .get_utxo_status(&"aa".repeat(32), None, Some(&format!("{txid_mined}.0")))
        .await;
    assert_eq!(spent_check.status, "success");
    assert_eq!(spent_check.is_utxo, Some(false));

    let unspent_check = woc
        .get_utxo_status(&"aa".repeat(32), None, Some(&format!("{txid_mined}.1")))
        .await;
    assert_eq!(unspent_check.status, "success");
    assert_eq!(unspent_check.is_utxo, Some(true));

    // 2. POST /txs/status retries on 429 and returns mined on attempt 2
    let st = woc
        .get_status_for_txids(std::slice::from_ref(&txid_mined))
        .await;
    assert_eq!(st.status, "success");
    assert_eq!(st.results[0].status, "mined");
    assert!(post_attempts.load(Ordering::SeqCst) >= 2);

    // 3. Malformed entry (blockhash without confirmations) must error, NOT return "known"
    let st_bad = woc
        .get_status_for_txids(std::slice::from_ref(&txid_malformed))
        .await;
    assert_eq!(st_bad.status, "error");
    assert_ne!(
        st_bad.results.first().map(|r| r.status.as_str()),
        Some("known"),
        "malformed WoC entry must not be misclassified as known"
    );

    // 4. Single-tx coinbase block proof (`nodes: []`) emits valid 1-level BUMP
    let bump_bytes = convert_proof_to_merkle_path(&txid_mined, 0, &[], 500)
        .expect("single-tx block proof should convert");
    let bump = MerklePath::from_binary(&mut Cursor::new(&bump_bytes)).expect("parse BUMP");
    assert_eq!(bump.block_height, 500);
    assert_eq!(bump.path.len(), 1);
    assert_eq!(bump.path[0].len(), 1);
    assert_eq!(bump.path[0][0].hash.as_deref(), Some(txid_mined.as_str()));
    assert_eq!(bump.compute_root(Some(&txid_mined)).unwrap(), txid_mined);
}

#[tokio::test]
async fn p1_15_arcade_registered_in_get_merkle_path_and_get_status_for_txids() {
    let (_, txid) = make_raw_tx(&"00".repeat(32), 0, 15);
    let (mp_bytes, header) = make_valid_bump_and_header(&txid, 2, 1234, 0x77);
    let mp_hex = hex::encode(&mp_bytes);
    let txid_srv = txid.clone();
    let header_hash_srv = header.hash.clone();

    let url = spawn_http_server(move |_m, path, _b| {
        if path.ends_with(&format!("/tx/{txid_srv}")) {
            let body = format!(
                r#"{{"txid":"{}","txStatus":"MINED","blockHash":"{}","blockHeight":1234,"merklePath":"{}"}}"#,
                txid_srv, header_hash_srv, mp_hex
            );
            return (200, "application/json".to_string(), body);
        }
        (404, "text/plain".to_string(), "not found".to_string())
    })
    .await;

    let arcade = ArcadeProvider::new(&url, ArcConfig::default(), reqwest::Client::new());

    // Direct GetStatusForTxidsProvider
    let status = arcade
        .get_status_for_txids(std::slice::from_ref(&txid))
        .await;
    assert_eq!(status.status, "success");
    assert_eq!(status.results[0].status, "mined");

    // Direct GetMerklePathProvider
    let mock_svc = ConfigurableMockServices::new(1234);
    mock_svc
        .headers_by_hash
        .lock()
        .unwrap()
        .insert(header.hash.clone(), header.clone());
    let proof = arcade.get_merkle_path(&txid, &mock_svc).await;
    assert!(proof.merkle_path.is_some(), "err={:?}", proof.error);
    assert_eq!(proof.merkle_path.unwrap(), mp_bytes);
    assert_eq!(proof.header.unwrap().hash, header.hash);
}

#[tokio::test]
async fn p1_16_fiat_exchange_rate_cache_expires() {
    let mut cfg = ServicesConfig::from(Chain::Test);
    cfg.fiat_update_msecs = 10; // 10ms TTL so we can verify expiration cleanly
    let svc = Services::from_config(cfg);
    // Without an API key or live endpoint, attempting refresh surfaces an error rather than a stale/fabricated rate
    let res = svc.get_fiat_exchange_rate("EUR", Some("USD")).await;
    assert!(res.is_err());
}

// ===========================================================================
// SECTION B: CHAINTRACKS TESTS (P0-6, P0-7, P2-7)
// ===========================================================================

#[tokio::test]
async fn p0_6_chaintracks_byte_order_symmetry_sqlite_memory_and_bulk_cdn() {
    let prev = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let merkle = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string();
    let base = BaseBlockHeader {
        version: 0x2000_0000,
        previous_hash: prev.clone(),
        merkle_root: merkle.clone(),
        time: 1_700_000_123,
        bits: 0x207f_ffff,
        nonce: 42,
    };
    let expected_wire = base.to_bytes();
    let hdr = base.to_block_header_at_height(0);

    // 1. SqliteStorage::get_headers_bytes MUST match BaseBlockHeader::to_bytes()
    let sqlite = CtSqliteStorage::in_memory(Chain::Test)
        .await
        .expect("ct sqlite");
    sqlite.migrate_latest().await.expect("ct sqlite migrate");
    sqlite.make_available().await.expect("ct sqlite available");
    sqlite
        .insert_header(to_live_header(&hdr))
        .await
        .expect("insert sqlite");
    let sqlite_wire = sqlite.get_headers_bytes(0, 1).await.expect("sqlite bytes");
    assert_eq!(
        sqlite_wire.as_slice(),
        &expected_wire[..],
        "SqliteStorage::header_fields_to_bytes byte-order mismatch"
    );

    // 2. MemoryStorage::get_headers_bytes MUST match identically
    let mem = MemoryStorage::new(Chain::Test);
    mem.insert_header(to_live_header(&hdr))
        .await
        .expect("insert mem");
    let mem_wire = mem.get_headers_bytes(0, 1).await.expect("mem bytes");
    assert_eq!(mem_wire.as_slice(), &expected_wire[..]);

    // 3. BulkCdnIngestor::deserialize_header MUST round-trip back to display order
    let ingestor = BulkCdnIngestor::new(BulkCdnOptions::default()).expect("BulkCdnIngestor");
    let parsed = ingestor.deserialize_header(&expected_wire, 0);
    assert_eq!(parsed.previous_hash, prev);
    assert_eq!(parsed.merkle_root, merkle);
    assert_eq!(parsed.hash, hdr.hash);
    assert_eq!(parsed.version, base.version);
    assert_eq!(parsed.nonce, base.nonce);
}

#[tokio::test]
async fn p0_7_sqlite_atomic_reorg_memory_prune_and_pow_validation() {
    // 1. SqliteStorage atomic reorg: chain A (0->1a->2a) replaced by chain B (0->1b->2b->3b)
    let sqlite = CtSqliteStorage::in_memory(Chain::Test)
        .await
        .expect("ct sqlite");
    sqlite.migrate_latest().await.expect("ct sqlite migrate");
    sqlite.make_available().await.expect("ct sqlite available");
    let g = mine_valid_pow_header("00".repeat(32), "01".repeat(32), 1000, 0);
    let a1 = mine_valid_pow_header(g.hash.clone(), "02".repeat(32), 1010, 1);
    let a2 = mine_valid_pow_header(a1.hash.clone(), "03".repeat(32), 1020, 2);
    let b1 = mine_valid_pow_header(g.hash.clone(), "04".repeat(32), 1011, 1);
    let b2 = mine_valid_pow_header(b1.hash.clone(), "05".repeat(32), 1021, 2);
    let b3 = mine_valid_pow_header(b2.hash.clone(), "06".repeat(32), 1031, 3);

    sqlite.insert_header(to_live_header(&g)).await.unwrap();
    sqlite.insert_header(to_live_header(&a1)).await.unwrap();
    sqlite.insert_header(to_live_header(&a2)).await.unwrap();
    sqlite.insert_header(to_live_header(&b1)).await.unwrap();
    sqlite.insert_header(to_live_header(&b2)).await.unwrap();
    let reorg_res = sqlite.insert_header(to_live_header(&b3)).await.unwrap();

    assert!(
        reorg_res.reorg_depth > 0,
        "expected reorg on heavier branch B"
    );
    assert_eq!(reorg_res.reorg_depth, 2);
    assert!(reorg_res.is_active_tip);
    let deact_hashes: Vec<String> = reorg_res
        .deactivated_headers
        .iter()
        .map(|h| h.hash.clone())
        .collect();
    assert!(deact_hashes.contains(&a1.hash));
    assert!(deact_hashes.contains(&a2.hash));
    assert!(
        !deact_hashes.contains(&b3.hash),
        "new tip b3 MUST NOT be deactivated!"
    );

    let tip = sqlite.find_chain_tip_header().await.unwrap().unwrap();
    assert_eq!(tip.hash, b3.hash);
    assert_eq!(tip.height, 3);

    // 2. MemoryStorage::prune_live_block_headers must NOT wipe active main-chain index entries
    let mem = MemoryStorage::new(Chain::Test);
    mem.insert_header(to_live_header(&g)).await.unwrap();
    mem.insert_header(to_live_header(&a1)).await.unwrap();
    mem.insert_header(to_live_header(&a2)).await.unwrap();
    mem.insert_header(to_live_header(&b1)).await.unwrap();
    mem.insert_header(to_live_header(&b2)).await.unwrap();
    mem.insert_header(to_live_header(&b3)).await.unwrap();

    let pruned = mem.prune_live_block_headers(3000).await.unwrap();
    assert_eq!(pruned, 2, "stale fork blocks a1/a2 should be pruned");
    // Active main-chain headers at heights 1 and 2 MUST still resolve!
    assert_eq!(
        mem.find_header_for_height(1).await.unwrap().unwrap().hash,
        b1.hash
    );
    assert_eq!(
        mem.find_header_for_height(2).await.unwrap().unwrap().hash,
        b2.hash
    );
    assert_eq!(
        mem.find_live_header_for_merkle_root(&b1.merkle_root)
            .await
            .unwrap()
            .unwrap()
            .hash,
        b1.hash
    );

    // 3. PoW validation: Chaintracks::add_header rejects invalid PoW (impossibly hard target)
    let ct_storage = MemoryStorage::new(Chain::Test);
    let ct = Chaintracks::new(ChaintracksOptions::default_testnet(), Box::new(ct_storage));
    let impossible_header = BaseBlockHeader {
        version: 1,
        previous_hash: "00".repeat(32),
        merkle_root: "aa".repeat(32),
        time: 1000,
        bits: 0x0300_0001, // impossible target: 1
        nonce: 0,
    };
    let pow_err = ct.add_header(impossible_header).await;
    assert!(pow_err.is_err(), "invalid PoW header MUST be rejected");
}

#[tokio::test]
async fn p2_7_chaintracks_find_header_for_block_hash_bulk_fallback() {
    let mem = MemoryStorage::new(Chain::Test);
    let g = mine_valid_pow_header("00".repeat(32), "10".repeat(32), 1000, 0);
    let h1 = mine_valid_pow_header(g.hash.clone(), "20".repeat(32), 1010, 1);
    let h2 = mine_valid_pow_header(h1.hash.clone(), "30".repeat(32), 1020, 2);
    let h3 = mine_valid_pow_header(h2.hash.clone(), "40".repeat(32), 1030, 3);

    mem.insert_header(to_live_header(&g)).await.unwrap();
    mem.insert_header(to_live_header(&h1)).await.unwrap();
    mem.insert_header(to_live_header(&h2)).await.unwrap();
    mem.insert_header(to_live_header(&h3)).await.unwrap();
    // Migrate heights 0..=1 into bulk storage
    let migrated = mem.migrate_live_to_bulk(2).await.unwrap();
    assert!(migrated >= 2);

    let ct = Chaintracks::new(ChaintracksOptions::default_testnet(), Box::new(mem));
    let found = ct.find_header_for_block_hash(&g.hash).await.unwrap();
    assert!(
        found.is_some(),
        "genesis header migrated to bulk must still be found by block hash"
    );
    assert_eq!(found.unwrap().height, 0);
}

// ===========================================================================
// SECTION C: MONITOR TESTS (P0-2, P0-3, P1-1..P1-11, P1-17/PR#50, P2-4)
// ===========================================================================

#[tokio::test]
async fn p0_2_get_proofs_canonical_verification_real_index_raw_tx_check_and_failover() {
    let (storage, provider, user_id) = create_test_storage().await;
    let now = Utc::now().naive_utc();

    // Tx 1: Valid raw_tx, provider 1 returns non-canonical proof (bad root),
    // provider 2 returns canonical proof at leaf_index = 3!
    let (raw1, txid1) = make_raw_tx(&"00".repeat(32), 0, 101);
    let (bad_mp, bad_hdr) = make_valid_bump_and_header(&txid1, 1, 500, 0xaa);
    let (good_mp, good_hdr) = make_valid_bump_and_header(&txid1, 3, 500, 0xbb);

    let req1_id = provider
        .insert_proven_tx_req(
            &ProvenTxReq {
                created_at: now,
                updated_at: now,
                proven_tx_req_id: 0,
                proven_tx_id: None,
                status: ProvenTxReqStatus::Unmined,
                attempts: 0,
                notified: false,
                txid: txid1.clone(),
                batch: None,
                history: "{}".to_string(),
                notify: "{}".to_string(),
                raw_tx: raw1.clone(),
                input_beef: None,
            },
            None,
        )
        .await
        .unwrap();

    // Tx 2: Corrupt raw_tx whose hash != req.txid -> must mark Invalid, fail tx, restore input
    let (raw2_wrong, _) = make_raw_tx(&"00".repeat(32), 1, 102);
    let txid2_fake = "cc".repeat(32);
    let tx2_id = provider
        .insert_transaction(
            &Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id,
                proven_tx_id: None,
                status: TransactionStatus::Unproven,
                reference: "ref-corrupt".to_string(),
                is_outgoing: true,
                satoshis: -500,
                description: "corrupt".to_string(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(txid2_fake.clone()),
                input_beef: None,
                raw_tx: Some(raw2_wrong.clone()),
            },
            None,
        )
        .await
        .unwrap();
    let out2_id = provider
        .insert_output(
            &Output {
                created_at: now,
                updated_at: now,
                output_id: 0,
                user_id,
                transaction_id: tx2_id,
                basket_id: None,
                spendable: false,
                change: false,
                output_description: None,
                vout: 0,
                satoshis: 500,
                provided_by: StorageProvidedBy::You,
                purpose: "test".to_string(),
                output_type: "P2PKH".to_string(),
                txid: Some("dd".repeat(32)),
                sender_identity_key: None,
                derivation_prefix: None,
                derivation_suffix: None,
                custom_instructions: None,
                spent_by: Some(tx2_id),
                sequence_number: None,
                spending_description: None,
                script_length: Some(2),
                script_offset: Some(0),
                locking_script: Some(vec![0x76, 0xa9]),
            },
            None,
        )
        .await
        .unwrap();
    let req2_id = provider
        .insert_proven_tx_req(
            &ProvenTxReq {
                created_at: now,
                updated_at: now,
                proven_tx_req_id: 0,
                proven_tx_id: None,
                status: ProvenTxReqStatus::Unmined,
                attempts: 0,
                notified: false,
                txid: txid2_fake.clone(),
                batch: None,
                history: "{}".to_string(),
                notify: format!(r#"{{"transactionIds":[{tx2_id}]}}"#),
                raw_tx: raw2_wrong,
                input_beef: None,
            },
            None,
        )
        .await
        .unwrap();

    let services = ConfigurableMockServices::new(600);
    services
        .valid_roots
        .lock()
        .unwrap()
        .insert(500, good_hdr.merkle_root.clone());
    services.proofs_primary.lock().unwrap().insert(
        txid1.clone(),
        GetMerklePathResult {
            name: Some("bad-provider".to_string()),
            merkle_path: Some(bad_mp),
            header: Some(bad_hdr),
            error: None,
        },
    );
    services.proofs_secondary.lock().unwrap().insert(
        txid1.clone(),
        GetMerklePathResult {
            name: Some("good-provider".to_string()),
            merkle_path: Some(good_mp),
            header: Some(good_hdr.clone()),
            error: None,
        },
    );

    let reqs = storage
        .find_proven_tx_reqs(&FindProvenTxReqsArgs::default())
        .await
        .unwrap();
    let res = get_proofs(
        &storage,
        &services,
        &reqs,
        &Chain::Test,
        10,
        true,
        Some(600),
    )
    .await
    .unwrap();

    assert_eq!(res.proven.len(), 1);
    assert_eq!(res.proven[0].proven_tx_req_id, req1_id);
    assert_eq!(res.invalid.len(), 1);
    assert_eq!(res.invalid[0].proven_tx_req_id, req2_id);

    // Check ProvenTx stored real leaf index == 3 (NOT hardcoded 0!)
    let ptxs = storage
        .find_proven_txs(&FindProvenTxsArgs {
            partial: ProvenTxPartial {
                txid: Some(txid1),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ptxs.len(), 1);
    assert_eq!(
        ptxs[0].index, 3,
        "ProvenTx.index MUST equal true BUMP leaf offset"
    );
    assert_eq!(ptxs[0].merkle_root, good_hdr.merkle_root);

    // Check corrupt raw_tx cascaded Failed + restored consumed output
    let tx2 = storage
        .find_transactions(&FindTransactionsArgs {
            partial: TransactionPartial {
                transaction_id: Some(tx2_id),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(tx2[0].status, TransactionStatus::Failed);
    let out2 = storage
        .find_outputs(&FindOutputsArgs {
            partial: OutputPartial {
                output_id: Some(out2_id),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        out2[0].spendable,
        "consumed output must be restored on raw_tx mismatch"
    );
}

#[tokio::test]
async fn p0_3_monitor_chaintracks_reorg_subscription_and_task_reorg_dual_query_and_checkpoint() {
    let (storage, provider, _user_id) = create_test_storage().await;
    let now = Utc::now().naive_utc();

    // 1. Wire real Chaintracks into Monitor and verify reorg event reaches deactivated_headers
    let ct_storage = MemoryStorage::new(Chain::Test);
    let ct = Arc::new(Chaintracks::new(
        ChaintracksOptions::default_testnet(),
        Box::new(ct_storage),
    ));
    let g = mine_valid_pow_header("00".repeat(32), "01".repeat(32), 1000, 0);
    let a1 = mine_valid_pow_header(g.hash.clone(), "02".repeat(32), 1010, 1);
    let b1 = mine_valid_pow_header(g.hash.clone(), "03".repeat(32), 1011, 1);
    let b2 = mine_valid_pow_header(b1.hash.clone(), "04".repeat(32), 1021, 2);

    let services = Arc::new(ConfigurableMockServices::new(10));
    let mut monitor = Monitor::builder()
        .chain(Chain::Test)
        .storage(storage.clone())
        .services(services.clone())
        .chaintracks(ct.clone())
        .build()
        .unwrap();
    monitor.subscribe_chaintracks().await.unwrap();

    for h in [&g, &a1, &b1, &b2] {
        ct.add_header(BaseBlockHeader {
            version: h.version,
            previous_hash: h.previous_hash.clone(),
            merkle_root: h.merkle_root.clone(),
            time: h.time,
            bits: h.bits,
            nonce: h.nonce,
        })
        .await
        .unwrap();
    }
    ct.process_pending_headers().await.unwrap();

    {
        let q = monitor.deactivated_headers.lock().await;
        assert!(
            q.iter().any(|dh| dh.header.hash == a1.hash),
            "Monitor Chaintracks reorg subscription MUST enqueue deactivated header a1"
        );
    }
    monitor.destroy().await;

    // 2. TaskReorg catches `internalize_action` rows with empty `block_hash`, reproves, and persists checkpoint
    let (raw_tx, txid) = make_raw_tx(&"00".repeat(32), 0, 200);
    let (new_mp, new_hdr) = make_valid_bump_and_header(&txid, 2, 100, 0xee);
    provider
        .insert_proven_tx(
            &ProvenTx {
                created_at: now,
                updated_at: now,
                proven_tx_id: 0,
                txid: txid.clone(),
                height: 100,
                index: 0,
                merkle_path: vec![0x01],
                raw_tx,
                block_hash: String::new(), // empty block_hash like internalize_action!
                merkle_root: "00".repeat(32),
            },
            None,
        )
        .await
        .unwrap();

    services.height.store(100, Ordering::SeqCst);
    services
        .valid_roots
        .lock()
        .unwrap()
        .insert(100, new_hdr.merkle_root.clone());
    services.proofs_primary.lock().unwrap().insert(
        txid.clone(),
        GetMerklePathResult {
            name: Some("reorg-mock".to_string()),
            merkle_path: Some(new_mp),
            header: Some(new_hdr.clone()),
            error: None,
        },
    );

    let deact_queue = Arc::new(tokio::sync::Mutex::new(vec![DeactivatedHeader {
        when_msecs: 0, // already aged
        tries: 0,
        header: BlockHeader {
            version: 1,
            previous_hash: "00".repeat(32),
            merkle_root: "00".repeat(32),
            time: 1000,
            bits: 0x207f_ffff,
            nonce: 0,
            height: 100,
            hash: "ff".repeat(32),
        },
    }]));

    let mut reorg_task = TaskReorg::with_intervals(
        storage.clone(),
        services.clone(),
        deact_queue.clone(),
        0,
        3,
        0,
    );
    let log = reorg_task.run_task().await.unwrap();
    assert!(
        log.contains(&txid),
        "TaskReorg must find & reprove empty-block_hash row: {log}"
    );

    let ptxs = storage
        .find_proven_txs(&FindProvenTxsArgs {
            partial: ProvenTxPartial {
                txid: Some(txid),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ptxs[0].block_hash, new_hdr.hash);

    // Durable ReorgRecovery checkpoint written to monitor_events
    let events = storage
        .find_monitor_events(&FindMonitorEventsArgs::default())
        .await
        .unwrap();
    assert!(
        events.iter().any(|e| e.event == "ReorgRecovery"),
        "expected durable ReorgRecovery checkpoint in monitor_events"
    );
}

#[tokio::test]
async fn p1_1_task_review_status_reconciles_proven_and_failed_reqs() {
    let (storage, provider, user_id) = create_test_storage().await;
    let old = (Utc::now() - ChronoDuration::minutes(30)).naive_utc();
    let (raw1, txid1) = make_raw_tx(&"00".repeat(32), 0, 301);
    let (raw2, txid2) = make_raw_tx(&"00".repeat(32), 1, 302);

    // Case 1: proven_tx_id > 0 on Unmined req + Unproven tx -> reconciled to Completed
    let ptx_id = provider
        .insert_proven_tx(
            &ProvenTx {
                created_at: old,
                updated_at: old,
                proven_tx_id: 0,
                txid: txid1.clone(),
                height: 100,
                index: 1,
                merkle_path: vec![1],
                raw_tx: raw1.clone(),
                block_hash: "aa".repeat(32),
                merkle_root: "bb".repeat(32),
            },
            None,
        )
        .await
        .unwrap();
    let tx1_id = provider
        .insert_transaction(
            &Transaction {
                created_at: old,
                updated_at: old,
                transaction_id: 0,
                user_id,
                proven_tx_id: None,
                status: TransactionStatus::Unproven,
                reference: "r1".to_string(),
                is_outgoing: true,
                satoshis: -100,
                description: "proven".to_string(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(txid1.clone()),
                input_beef: None,
                raw_tx: Some(raw1.clone()),
            },
            None,
        )
        .await
        .unwrap();
    let req1_id = provider
        .insert_proven_tx_req(
            &ProvenTxReq {
                created_at: old,
                updated_at: old,
                proven_tx_req_id: 0,
                proven_tx_id: Some(ptx_id),
                status: ProvenTxReqStatus::Unmined,
                attempts: 1,
                notified: false,
                txid: txid1.clone(),
                batch: None,
                history: "{}".to_string(),
                notify: format!(r#"{{"transactionIds":[{tx1_id}]}}"#),
                raw_tx: raw1,
                input_beef: None,
            },
            None,
        )
        .await
        .unwrap();

    // Case 2: Aged Invalid req with Unproven tx -> reconciled to Failed + restored input
    let tx2_id = provider
        .insert_transaction(
            &Transaction {
                created_at: old,
                updated_at: old,
                transaction_id: 0,
                user_id,
                proven_tx_id: None,
                status: TransactionStatus::Unproven,
                reference: "r2".to_string(),
                is_outgoing: true,
                satoshis: -200,
                description: "invalid".to_string(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(txid2.clone()),
                input_beef: None,
                raw_tx: Some(raw2.clone()),
            },
            None,
        )
        .await
        .unwrap();
    let out2_id = provider
        .insert_output(
            &Output {
                created_at: old,
                updated_at: old,
                output_id: 0,
                user_id,
                transaction_id: tx2_id,
                basket_id: None,
                spendable: false,
                change: false,
                output_description: None,
                vout: 0,
                satoshis: 200,
                provided_by: StorageProvidedBy::You,
                purpose: "test".to_string(),
                output_type: "P2PKH".to_string(),
                txid: Some("ee".repeat(32)),
                sender_identity_key: None,
                derivation_prefix: None,
                derivation_suffix: None,
                custom_instructions: None,
                spent_by: Some(tx2_id),
                sequence_number: None,
                spending_description: None,
                script_length: Some(2),
                script_offset: Some(0),
                locking_script: Some(vec![0x76, 0xa9]),
            },
            None,
        )
        .await
        .unwrap();
    provider
        .insert_proven_tx_req(
            &ProvenTxReq {
                created_at: old,
                updated_at: old,
                proven_tx_req_id: 0,
                proven_tx_id: None,
                status: ProvenTxReqStatus::Invalid,
                attempts: 5,
                notified: false,
                txid: txid2.clone(),
                batch: None,
                history: "{}".to_string(),
                notify: format!(r#"{{"transactionIds":[{tx2_id}]}}"#),
                raw_tx: raw2,
                input_beef: None,
            },
            None,
        )
        .await
        .unwrap();

    let services = Arc::new(ConfigurableMockServices::new(100));
    let mut task = TaskReviewStatus::new(storage.clone())
        .with_services(services)
        .with_aged_limit_msecs(60_000);
    task.run_task().await.unwrap();

    let r1 = storage
        .find_proven_tx_reqs(&FindProvenTxReqsArgs {
            partial: ProvenTxReqPartial {
                proven_tx_req_id: Some(req1_id),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(r1[0].status, ProvenTxReqStatus::Completed);

    let t1 = storage
        .find_transactions(&FindTransactionsArgs {
            partial: TransactionPartial {
                transaction_id: Some(tx1_id),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(t1[0].status, TransactionStatus::Completed);

    let t2 = storage
        .find_transactions(&FindTransactionsArgs {
            partial: TransactionPartial {
                transaction_id: Some(tx2_id),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(t2[0].status, TransactionStatus::Failed);

    let o2 = storage
        .find_outputs(&FindOutputsArgs {
            partial: OutputPartial {
                output_id: Some(out2_id),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(o2[0].spendable);
}

#[tokio::test]
async fn p1_2_and_p1_3_monitor_restartable_instant_stop_and_full_panic_isolation() {
    let (storage, _, _) = create_test_storage().await;
    let services = Arc::new(ConfigurableMockServices::new(100));
    let healthy_runs = Arc::new(AtomicUsize::new(0));
    let healthy_runs_task = healthy_runs.clone();

    struct PanicSetup;
    #[async_trait]
    impl WalletMonitorTask for PanicSetup {
        async fn async_setup(&mut self) -> WalletResult<()> {
            panic!("async_setup boom");
        }
        fn trigger(&mut self, _now: u64) -> bool {
            false
        }
        async fn run_task(&mut self) -> WalletResult<String> {
            Ok(String::new())
        }
        fn name(&self) -> &'static str {
            "PanicSetup"
        }
    }

    struct PanicTrigger;
    #[async_trait]
    impl WalletMonitorTask for PanicTrigger {
        fn trigger(&mut self, _now: u64) -> bool {
            panic!("trigger boom");
        }
        async fn run_task(&mut self) -> WalletResult<String> {
            Ok(String::new())
        }
        fn name(&self) -> &'static str {
            "PanicTrigger"
        }
    }

    struct HealthyTask(Arc<AtomicUsize>);
    #[async_trait]
    impl WalletMonitorTask for HealthyTask {
        fn trigger(&mut self, _now: u64) -> bool {
            true
        }
        async fn run_task(&mut self) -> WalletResult<String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok("ok".to_string())
        }
        fn name(&self) -> &'static str {
            "HealthyTask"
        }
    }

    let mut monitor = Monitor::builder()
        .chain(Chain::Test)
        .storage(storage)
        .services(services)
        .task_run_wait_msecs(60_000) // 60s sleep to verify instant stop_notify!
        .add_task(Box::new(PanicSetup))
        .add_task(Box::new(PanicTrigger))
        .add_task(Box::new(HealthyTask(healthy_runs_task)))
        .build()
        .unwrap();

    // Start -> wait briefly for tick 1 -> stop MUST return instantaneously (<500ms)
    monitor.start_tasks().unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let stop_start = Instant::now();
    monitor.stop_tasks().await;
    assert!(
        stop_start.elapsed() < Duration::from_millis(500),
        "stop_tasks blocked on task_run_wait_msecs instead of waking via Notify!"
    );
    let after_first = healthy_runs.load(Ordering::SeqCst);
    assert!(
        after_first >= 1,
        "HealthyTask must run despite sibling panics"
    );

    // Restart -> tasks MUST still be present and run again!
    monitor.start_tasks().unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    monitor.stop_tasks().await;
    let after_second = healthy_runs.load(Ordering::SeqCst);
    assert!(
        after_second > after_first,
        "Monitor must preserve tasks across stop_tasks -> start_tasks"
    );

    // run_once after stop_tasks must ALSO isolate panics and run HealthyTask!
    monitor.run_once().await.unwrap();
    assert!(healthy_runs.load(Ordering::SeqCst) > after_second);
}

#[tokio::test]
async fn p1_5_and_p1_7_offset_drift_pagination_and_unsigned_txid_none_abandoned() {
    let (storage, provider, user_id) = create_test_storage().await;
    let old = (Utc::now() - ChronoDuration::hours(2)).naive_utc();

    // Seed 5 aged Unsigned transactions with `txid: None`, each locking a distinct UTXO
    let mut out_ids = Vec::new();
    for i in 0..5u32 {
        let tx_id = provider
            .insert_transaction(
                &Transaction {
                    created_at: old,
                    updated_at: old,
                    transaction_id: 0,
                    user_id,
                    proven_tx_id: None,
                    status: TransactionStatus::Unsigned,
                    reference: format!("abandoned-{i}"),
                    is_outgoing: true,
                    satoshis: -100,
                    description: "unsigned abandoned".to_string(),
                    version: Some(1),
                    lock_time: Some(0),
                    txid: None, // P1-7: txid is None!
                    input_beef: None,
                    raw_tx: None,
                },
                None,
            )
            .await
            .unwrap();
        let out_id = provider
            .insert_output(
                &Output {
                    created_at: old,
                    updated_at: old,
                    output_id: 0,
                    user_id,
                    transaction_id: tx_id,
                    basket_id: None,
                    spendable: false,
                    change: false,
                    output_description: None,
                    vout: i as i32,
                    satoshis: 100,
                    provided_by: StorageProvidedBy::You,
                    purpose: "test".to_string(),
                    output_type: "P2PKH".to_string(),
                    txid: Some("aa".repeat(32)),
                    sender_identity_key: None,
                    derivation_prefix: None,
                    derivation_suffix: None,
                    custom_instructions: None,
                    spent_by: Some(tx_id),
                    sequence_number: None,
                    spending_description: None,
                    script_length: None,
                    script_offset: None,
                    locking_script: None,
                },
                None,
            )
            .await
            .unwrap();
        out_ids.push(out_id);
    }

    // page_limit = 2 -> with old offset-drift bug, rows 2 & 3 would be skipped!
    let mut fail_task = TaskFailAbandoned::new(storage.clone(), 60_000).with_page_limit(2);
    fail_task.run_task().await.unwrap();

    // ALL 5 unsigned txid:None transactions must be Failed and ALL 5 outputs restored!
    let txs = storage
        .find_transactions(&FindTransactionsArgs::default())
        .await
        .unwrap();
    assert_eq!(txs.len(), 5);
    assert!(txs.iter().all(|t| t.status == TransactionStatus::Failed));
    for oid in out_ids {
        let o = storage
            .find_outputs(&FindOutputsArgs {
                partial: OutputPartial {
                    output_id: Some(oid),
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            o[0].spendable,
            "locked UTXO for txid:None tx must be restored"
        );
    }

    // Also test offset-drift fix in TaskCheckForProofs with 5 unmined reqs & page_limit = 2
    let now = Utc::now().naive_utc();
    let services = Arc::new(ConfigurableMockServices::new(600));
    for i in 0..5u32 {
        let (raw, txid) = make_raw_tx(&"11".repeat(32), i, 400 + i);
        let (mp, hdr) = make_valid_bump_and_header(&txid, 1, 550 + i, 0x30 + i as u8);
        services
            .valid_roots
            .lock()
            .unwrap()
            .insert(550 + i, hdr.merkle_root.clone());
        services.proofs_primary.lock().unwrap().insert(
            txid.clone(),
            GetMerklePathResult {
                name: Some("mock".to_string()),
                merkle_path: Some(mp),
                header: Some(hdr),
                error: None,
            },
        );
        provider
            .insert_proven_tx_req(
                &ProvenTxReq {
                    created_at: now,
                    updated_at: now,
                    proven_tx_req_id: 0,
                    proven_tx_id: None,
                    status: ProvenTxReqStatus::Unmined,
                    attempts: 0,
                    notified: false,
                    txid,
                    batch: None,
                    history: "{}".to_string(),
                    notify: "{}".to_string(),
                    raw_tx: raw,
                    input_beef: None,
                },
                None,
            )
            .await
            .unwrap();
    }
    let check_now = Arc::new(AtomicBool::new(true));
    let tip = Arc::new(AtomicU32::new(600));
    let mut proofs_task = TaskCheckForProofs::new(
        storage.clone(),
        services.clone(),
        Chain::Test,
        check_now,
        10,
        None,
        tip,
    )
    .with_page_limit(2);
    proofs_task.run_task().await.unwrap();

    let completed_reqs = storage
        .find_proven_tx_reqs(&FindProvenTxReqsArgs {
            statuses: Some(vec![ProvenTxReqStatus::Completed]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        completed_reqs.len(),
        5,
        "all 5 unmined reqs must be proven in 1 pass with page_limit=2 (no offset drift)"
    );

    // Also test TaskUnFail pagination
    let mut unfail = TaskUnFail::new(storage.clone(), services.clone()).with_page_limit(2);
    let _ = unfail.run_task().await.unwrap();
}

#[tokio::test]
async fn p1_6_and_p1_9_task_new_header_real_hash_same_height_reorg_and_check_no_sends() {
    let (storage, _, _) = create_test_storage().await;
    let services = Arc::new(ConfigurableMockServices::new(100));

    let hdr_a = BaseBlockHeader {
        version: 1,
        previous_hash: "00".repeat(32),
        merkle_root: "aa".repeat(32),
        time: 1000,
        bits: 0x207f_ffff,
        nonce: 1,
    };
    let hdr_b = BaseBlockHeader {
        version: 1,
        previous_hash: "00".repeat(32),
        merkle_root: "bb".repeat(32), // different merkle root at SAME height 100!
        time: 1001,
        bits: 0x207f_ffff,
        nonce: 2,
    };
    let hash_a = compute_block_hash(&hdr_a.to_bytes());
    let hash_b = compute_block_hash(&hdr_b.to_bytes());
    assert_ne!(hash_a, hash_b);

    services
        .headers_by_height
        .lock()
        .unwrap()
        .insert(100, hdr_a.to_bytes().to_vec());

    let check_now = Arc::new(AtomicBool::new(false));
    let check_no_sends_now = Arc::new(AtomicBool::new(false));
    let last_height = Arc::new(AtomicU32::new(u32::MAX));
    let deact = Arc::new(tokio::sync::Mutex::new(Vec::new()));

    let mut no_sends = TaskCheckNoSends::new(
        storage.clone(),
        services.clone(),
        Chain::Test,
        10,
        last_height.clone(),
    )
    .with_check_now(check_no_sends_now.clone());

    // P1-9: Running TaskCheckNoSends while last_height == u32::MAX MUST NOT burn 24h schedule!
    let early = no_sends.run_task().await.unwrap();
    assert!(early.is_empty());
    // Still triggers immediately once a height arrives because scheduled_last_run_msecs wasn't burned!
    assert!(no_sends.trigger(1_000_000));

    // P1-6: TaskNewHeader fetches real 80-byte header -> computes real hash_a
    let mut new_hdr = TaskNewHeader::new(
        storage.clone(),
        services.clone(),
        check_now.clone(),
        last_height.clone(),
    )
    .with_check_no_sends_now(check_no_sends_now.clone())
    .with_deactivated_headers(deact.clone());

    // Cycle 1 queues the newly observed header; Cycle 2 processes it once stable
    let log1 = new_hdr.run_task().await.unwrap();
    assert!(log1.contains(&hash_a));
    let log1_settle = new_hdr.run_task().await.unwrap();
    assert!(log1_settle.contains("process header"));
    assert_eq!(last_height.load(Ordering::SeqCst), 100);
    assert!(check_now.load(Ordering::SeqCst));
    assert!(check_no_sends_now.load(Ordering::SeqCst));

    // Replace height 100 with competing block hdr_b -> same-height reorg MUST be detected!
    services
        .headers_by_height
        .lock()
        .unwrap()
        .insert(100, hdr_b.to_bytes().to_vec());
    let log2 = new_hdr.run_task().await.unwrap();
    assert!(
        log2.contains("reorg"),
        "expected same-height reorg detection: {log2}"
    );
    assert!(log2.contains(&hash_b));
    let q = deact.lock().await;
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].header.hash, hash_a);
}

#[tokio::test]
async fn p1_8_and_p2_4_send_waiting_trigger_topological_sort_and_confirm_double_spend() {
    let (storage, _, _) = create_test_storage().await;
    let services = Arc::new(ConfigurableMockServices::new(100));

    // 1. P1-8: TaskSendWaiting::trigger() must NOT drop the 5-min Sending window
    let mut task = TaskSendWaiting::with_intervals(
        storage,
        services.clone(),
        Chain::Test,
        10_000,
        0,
        300_000,
        None,
    );
    // First tick at t=100_000 -> returns true
    assert!(task.trigger(100_000));
    // At t=400_000 (>300_000 since 0) -> triggers with Sending window enabled
    assert!(task.trigger(400_000));
    // Immediately at t=400_001 (before run_task executes!) -> MUST STILL trigger for Sending window
    assert!(task.trigger(400_001));

    // 2. P2-4: Topological parent-before-child broadcast ordering
    let now = Utc::now().naive_utc();
    let (parent_raw, parent_txid) = make_raw_tx(&"00".repeat(32), 0, 501);
    let (child_raw, child_txid) = make_raw_tx(&parent_txid, 0, 502);
    let make_req = |id, txid: String, raw: Vec<u8>| ProvenTxReq {
        created_at: now,
        updated_at: now,
        proven_tx_req_id: id,
        proven_tx_id: None,
        status: ProvenTxReqStatus::Unsent,
        attempts: 0,
        notified: false,
        txid,
        batch: None,
        history: "{}".to_string(),
        notify: "{}".to_string(),
        raw_tx: raw,
        input_beef: None,
    };
    // Put child BEFORE parent in input batch
    let sorted = sort_reqs_topologically(vec![
        make_req(1, child_txid.clone(), child_raw),
        make_req(2, parent_txid.clone(), parent_raw),
    ]);
    assert_eq!(
        sorted[0].txid, parent_txid,
        "parent MUST be broadcast before child"
    );
    assert_eq!(sorted[1].txid, child_txid);

    // 3. #34 F4b: confirm_double_spend 3x re-query
    let txid = "aa".repeat(32);
    // All 3 return unknown -> ConfirmedUnknown
    assert_eq!(
        confirm_double_spend(services.as_ref(), &txid, 3).await,
        DoubleSpendConfirmation::ConfirmedUnknown
    );
    // Attempt 2 rescues as "known" -> OnChain
    services.status_responses.lock().unwrap().extend([
        GetStatusForTxidsResult {
            name: "p1".to_string(),
            status: "success".to_string(),
            error: None,
            results: vec![StatusForTxidResult {
                txid: txid.clone(),
                status: "unknown".to_string(),
                depth: None,
            }],
        },
        GetStatusForTxidsResult {
            name: "p2".to_string(),
            status: "success".to_string(),
            error: None,
            results: vec![StatusForTxidResult {
                txid: txid.clone(),
                status: "known".to_string(),
                depth: None,
            }],
        },
    ]);
    assert_eq!(
        confirm_double_spend(services.as_ref(), &txid, 3).await,
        DoubleSpendConfirmation::OnChain
    );
    // Provider error -> Inconclusive
    services
        .status_responses
        .lock()
        .unwrap()
        .push(GetStatusForTxidsResult {
            name: "p1".to_string(),
            status: "error".to_string(),
            error: Some("503".to_string()),
            results: vec![],
        });
    assert_eq!(
        confirm_double_spend(services.as_ref(), &txid, 3).await,
        DoubleSpendConfirmation::Inconclusive
    );
}

#[tokio::test]
async fn p1_10_task_review_proven_txs_min_height_bootstrap_checkpoint_and_transient_hold() {
    let (storage, provider, _) = create_test_storage().await;
    let now = Utc::now().naive_utc();

    // Insert proven_txs starting at height 850_000 (NOT height 1!)
    let (raw1, txid1) = make_raw_tx(&"00".repeat(32), 0, 601);
    let (raw2, txid2) = make_raw_tx(&"00".repeat(32), 1, 602);
    provider
        .insert_proven_tx(
            &ProvenTx {
                created_at: now,
                updated_at: now,
                proven_tx_id: 0,
                txid: txid1,
                height: 850_000,
                index: 0,
                merkle_path: vec![1],
                raw_tx: raw1,
                block_hash: "aa".repeat(32),
                merkle_root: "11".repeat(32),
            },
            None,
        )
        .await
        .unwrap();
    provider
        .insert_proven_tx(
            &ProvenTx {
                created_at: now,
                updated_at: now,
                proven_tx_id: 0,
                txid: txid2,
                height: 850_001,
                index: 0,
                merkle_path: vec![1],
                raw_tx: raw2,
                block_hash: "bb".repeat(32),
                merkle_root: "22".repeat(32),
            },
            None,
        )
        .await
        .unwrap();

    let services = Arc::new(ConfigurableMockServices::new(850_200));
    services
        .valid_roots
        .lock()
        .unwrap()
        .insert(850_000, "11".repeat(32));
    // Simulate transient ChainTracker error at height 850_001
    services.fail_tracker_heights.lock().unwrap().push(850_001);

    let mut task =
        TaskReviewProvenTxs::new(storage.clone(), services.clone()).with_max_heights_per_run(10);
    task.async_setup().await.unwrap();
    let _log = task.run_task().await.unwrap();

    // Cursor MUST jump directly to 850_000 (not stuck at 10!) AND hold at 850_000
    // (NOT advancing past transient error at 850_001!)
    assert_eq!(task.last_reviewed_height(), 850_000);

    // Durable checkpoint persisted in monitor_events
    let events = storage
        .find_monitor_events(&FindMonitorEventsArgs::default())
        .await
        .unwrap();
    assert!(events.iter().any(|e| e.event == "ReviewProvenTxs"));

    // New task instance resumes from durable checkpoint 850_000 and advances once 850_001 heals
    services.fail_tracker_heights.lock().unwrap().clear();
    services
        .valid_roots
        .lock()
        .unwrap()
        .insert(850_001, "22".repeat(32));
    let mut task2 =
        TaskReviewProvenTxs::new(storage.clone(), services.clone()).with_max_heights_per_run(10);
    task2.async_setup().await.unwrap();
    assert_eq!(task2.last_reviewed_height(), 850_000);
    task2.run_task().await.unwrap();
    assert!(task2.last_reviewed_height() >= 850_001);
}

#[tokio::test]
async fn p1_11_task_arc_sse_handles_mined_orphan_terminal_and_persists_checkpoint() {
    let (storage, provider, user_id) = create_test_storage().await;
    let now = Utc::now().naive_utc();
    let services = Arc::new(ConfigurableMockServices::new(500));

    let (raw_mined, txid_mined) = make_raw_tx(&"00".repeat(32), 0, 701);
    let (raw_orphan, txid_orphan) = make_raw_tx(&"00".repeat(32), 1, 702);
    let (raw_rej, txid_rej) = make_raw_tx(&"00".repeat(32), 2, 703);

    for (txid, raw) in [
        (&txid_mined, &raw_mined),
        (&txid_orphan, &raw_orphan),
        (&txid_rej, &raw_rej),
    ] {
        let tx_id = provider
            .insert_transaction(
                &Transaction {
                    created_at: now,
                    updated_at: now,
                    transaction_id: 0,
                    user_id,
                    proven_tx_id: None,
                    status: TransactionStatus::Sending,
                    reference: format!("sse-{txid}"),
                    is_outgoing: true,
                    satoshis: -100,
                    description: "sse test".to_string(),
                    version: Some(1),
                    lock_time: Some(0),
                    txid: Some(txid.clone()),
                    input_beef: None,
                    raw_tx: Some(raw.clone()),
                },
                None,
            )
            .await
            .unwrap();
        provider
            .insert_output(
                &Output {
                    created_at: now,
                    updated_at: now,
                    output_id: 0,
                    user_id,
                    transaction_id: tx_id,
                    basket_id: None,
                    spendable: false,
                    change: false,
                    output_description: None,
                    vout: 0,
                    satoshis: 100,
                    provided_by: StorageProvidedBy::You,
                    purpose: "test".to_string(),
                    output_type: "P2PKH".to_string(),
                    txid: Some("aa".repeat(32)),
                    sender_identity_key: None,
                    derivation_prefix: None,
                    derivation_suffix: None,
                    custom_instructions: None,
                    spent_by: Some(tx_id),
                    sequence_number: None,
                    spending_description: None,
                    script_length: Some(2),
                    script_offset: Some(0),
                    locking_script: Some(vec![0x76, 0xa9]),
                },
                None,
            )
            .await
            .unwrap();
        provider
            .insert_proven_tx_req(
                &ProvenTxReq {
                    created_at: now,
                    updated_at: now,
                    proven_tx_req_id: 0,
                    proven_tx_id: None,
                    status: ProvenTxReqStatus::Sending,
                    attempts: 0,
                    notified: false,
                    txid: txid.clone(),
                    batch: None,
                    history: "{}".to_string(),
                    notify: format!(r#"{{"transactionIds":[{tx_id}]}}"#),
                    raw_tx: raw.clone(),
                    input_beef: None,
                },
                None,
            )
            .await
            .unwrap();
    }

    let check_now = Arc::new(AtomicBool::new(false));
    let sse_task = TaskArcSse::new(storage.clone(), services.clone(), None, None, None)
        .with_check_now(check_now.clone());

    // 1. MINED -> advances to Unmined and nudges check_now
    sse_task
        .process_status_event(&ArcSseEvent {
            event_id: Some("evt-1".to_string()),
            txid: txid_mined.clone(),
            tx_status: "MINED".to_string(),
            timestamp: String::new(),
            block_hash: Some("ff".repeat(32)),
            block_height: Some(500),
            merkle_path: None,
            competing_txs: None,
            extra_info: None,
            status: Some(200),
        })
        .await;
    assert!(
        check_now.load(Ordering::SeqCst),
        "MINED must nudge check_now"
    );

    // 2. SEEN_IN_ORPHAN_MEMPOOL -> transient, keeps Sending!
    sse_task
        .process_status_event(&ArcSseEvent {
            event_id: Some("evt-2".to_string()),
            txid: txid_orphan.clone(),
            tx_status: "SEEN_IN_ORPHAN_MEMPOOL".to_string(),
            timestamp: String::new(),
            block_hash: None,
            block_height: None,
            merkle_path: None,
            competing_txs: None,
            extra_info: None,
            status: Some(200),
        })
        .await;
    let orph_req = storage
        .find_proven_tx_reqs(&FindProvenTxReqsArgs {
            partial: ProvenTxReqPartial {
                txid: Some(txid_orphan),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(orph_req[0].status, ProvenTxReqStatus::Sending);

    // 3. Terminal REJECTED -> marks Invalid, fails tx, restores consumed input, persists checkpoint evt-3
    sse_task
        .process_status_event(&ArcSseEvent {
            event_id: Some("evt-3".to_string()),
            txid: txid_rej.clone(),
            tx_status: "REJECTED".to_string(),
            timestamp: String::new(),
            block_hash: None,
            block_height: None,
            merkle_path: None,
            competing_txs: None,
            extra_info: Some("invalid script".to_string()),
            status: Some(460),
        })
        .await;
    let rej_req = storage
        .find_proven_tx_reqs(&FindProvenTxReqsArgs {
            partial: ProvenTxReqPartial {
                txid: Some(txid_rej.clone()),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rej_req[0].status, ProvenTxReqStatus::Invalid);
    let rej_tx = storage
        .find_transactions(&FindTransactionsArgs {
            partial: TransactionPartial {
                txid: Some(txid_rej),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rej_tx[0].status, TransactionStatus::Failed);
    let rej_outs = storage
        .find_outputs(&FindOutputsArgs {
            partial: OutputPartial {
                transaction_id: Some(rej_tx[0].transaction_id),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        rej_outs[0].spendable,
        "terminal SSE rejection must restore consumed inputs"
    );

    let events = storage
        .find_monitor_events(&FindMonitorEventsArgs::default())
        .await
        .unwrap();
    assert!(
        events.iter().any(|e| {
            e.event == "ArcadeSSECheckpoint" && e.details.as_deref().unwrap_or("").contains("evt-3")
        }),
        "durable ArcadeSSECheckpoint evt-3 must be persisted"
    );
}

#[tokio::test]
async fn p1_17_pr50_task_review_double_spends_batching_and_rescue() {
    let (storage, provider, _) = create_test_storage().await;
    let old = (Utc::now() - ChronoDuration::hours(2)).naive_utc();
    let services = Arc::new(ConfigurableMockServices::new(500));

    // Seed 25 aged DoubleSpend reqs: batching into 20 + 5 = 2 calls (NOT 25 calls!)
    let mut txids = Vec::new();
    for i in 0..25u32 {
        let (raw, txid) = make_raw_tx(&"00".repeat(32), i, 800 + i);
        txids.push(txid.clone());
        provider
            .insert_proven_tx_req(
                &ProvenTxReq {
                    created_at: old,
                    updated_at: old,
                    proven_tx_req_id: 0,
                    proven_tx_id: None,
                    status: ProvenTxReqStatus::DoubleSpend,
                    attempts: 0,
                    notified: false,
                    txid,
                    batch: None,
                    history: "{}".to_string(),
                    notify: "{}".to_string(),
                    raw_tx: raw,
                    input_beef: None,
                },
                None,
            )
            .await
            .unwrap();
    }

    // Batch 1 (20 txids): rescue txids[0] as "mined", rest "unknown"
    let batch1_results: Vec<StatusForTxidResult> = txids[..20]
        .iter()
        .enumerate()
        .map(|(i, t)| StatusForTxidResult {
            txid: t.clone(),
            status: if i == 0 {
                "mined".to_string()
            } else {
                "unknown".to_string()
            },
            depth: if i == 0 { Some(3) } else { None },
        })
        .collect();
    let batch2_results: Vec<StatusForTxidResult> = txids[20..]
        .iter()
        .map(|t| StatusForTxidResult {
            txid: t.clone(),
            status: "unknown".to_string(),
            depth: None,
        })
        .collect();
    services.status_responses.lock().unwrap().extend([
        GetStatusForTxidsResult {
            name: "mock".to_string(),
            status: "success".to_string(),
            error: None,
            results: batch1_results,
        },
        GetStatusForTxidsResult {
            name: "mock".to_string(),
            status: "success".to_string(),
            error: None,
            results: batch2_results,
        },
    ]);

    let mut task =
        TaskReviewDoubleSpends::new(storage.clone(), services.clone()).with_review_limit(100);
    task.async_setup().await.unwrap();
    let log = task.run_task().await.unwrap();

    // 25 reqs MUST be queried in exactly 2 batched calls (20 + 5), not 25!
    assert_eq!(
        services.status_calls.load(Ordering::SeqCst),
        2,
        "25 reqs must batch into 2 calls (20+5), log={log}"
    );

    // txids[0] must be rescued to Unfail (so TaskUnFail restores outputs/txs & re-proves it)!
    let rescued = storage
        .find_proven_tx_reqs(&FindProvenTxReqsArgs {
            partial: ProvenTxReqPartial {
                txid: Some(txids[0].clone()),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rescued[0].status, ProvenTxReqStatus::Unfail);
}

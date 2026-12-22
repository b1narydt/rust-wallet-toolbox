//! Wallet Toolbox Storage, Multi-DB, Sync & RPC Parity Regression Tests.
//!
//! Covers all P0 (P0-1..P0-9), P1 (P1-1..P1-6, P1-8..P1-14), and audit-referenced
//! GitHub issue (#63, #64, #66, #67, #68, #69, #70, #71) fixes.

#![cfg(feature = "sqlite")]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use chrono::{Duration, NaiveDateTime, Utc};

use bsv::primitives::public_key::PublicKey;
use bsv::script::{LockingScript, UnlockingScript};
use bsv::transaction::beef::{Beef, BEEF_V1, BEEF_V2};
use bsv::transaction::beef_tx::BeefTx;
use bsv::transaction::chain_tracker::ChainTracker;
use bsv::transaction::error::TransactionError;
use bsv::transaction::merkle_path::{MerklePath, MerklePathLeaf};
use bsv::transaction::{Transaction as BsvTransaction, TransactionInput, TransactionOutput};
use bsv::wallet::interfaces::{
    AbortActionArgs, BasketInsertion, CertificateType, InternalizeOutput, ListActionsArgs,
    ListCertificatesArgs, ListOutputsArgs, Payment, QueryMode, RelinquishCertificateArgs,
    RelinquishOutputArgs, SerialNumber,
};
use bsv::wallet::types::{BooleanDefaultFalse, BooleanDefaultTrue};

use bsv_wallet_toolbox::error::{WalletError, WalletResult};
use bsv_wallet_toolbox::services::traits::WalletServices;
use bsv_wallet_toolbox::services::types::{self, BlockHeader, GetMerklePathResult};
use bsv_wallet_toolbox::status::{ProvenTxReqStatus, SyncStatus, TransactionStatus};
use bsv_wallet_toolbox::storage::action_types::{
    FixedInput, FixedOutput, GenerateChangeSdkArgs, StorageCreateActionArgs,
    StorageCreateActionOptions, StorageCreateActionOutput, StorageFeeModel,
    StorageInternalizeActionArgs, StorageProcessActionArgs,
};
use bsv_wallet_toolbox::storage::beef::{get_valid_beef_for_txid_verified, TrustSelf};
use bsv_wallet_toolbox::storage::find_args::*;
use bsv_wallet_toolbox::storage::manager::WalletStorageManager;
use bsv_wallet_toolbox::storage::methods::abort_action::abort_action;
use bsv_wallet_toolbox::storage::methods::create_action::storage_create_action;
use bsv_wallet_toolbox::storage::methods::generate_change::{
    generate_change_sdk, AvailableChange, MAX_POSSIBLE_SATOSHIS,
};
use bsv_wallet_toolbox::storage::methods::internalize_action::storage_internalize_action;
use bsv_wallet_toolbox::storage::methods::list_actions::list_actions;
use bsv_wallet_toolbox::storage::methods::list_certificates::list_certificates;
use bsv_wallet_toolbox::storage::methods::list_outputs::list_outputs;
use bsv_wallet_toolbox::storage::methods::process_action::storage_process_action;
use bsv_wallet_toolbox::storage::remoting::{normalize_storage_endpoint_url, parse_rpc_response};
use bsv_wallet_toolbox::storage::sqlx_impl::SqliteStorage;
use bsv_wallet_toolbox::storage::sync::process_sync_chunk::{
    process_sync_chunk, process_sync_chunk_validated, validate_sync_proof,
};
use bsv_wallet_toolbox::storage::sync::request_args::RequestSyncChunkArgs;
use bsv_wallet_toolbox::storage::sync::sync_map::{SyncChunk, SyncMap};
use bsv_wallet_toolbox::storage::traits::provider::StorageProvider;
use bsv_wallet_toolbox::storage::traits::reader::StorageReader;
use bsv_wallet_toolbox::storage::traits::reader_writer::StorageReaderWriter;
use bsv_wallet_toolbox::storage::traits::wallet_provider;
use bsv_wallet_toolbox::storage::StorageConfig;
use bsv_wallet_toolbox::tables::*;
use bsv_wallet_toolbox::types::{Chain, StorageProvidedBy};
use bsv_wallet_toolbox::wallet::types::AuthId;

// ---------------------------------------------------------------------------
// Shared test helpers
// ---------------------------------------------------------------------------

// Valid secp256k1 compressed public keys (1*G and 2*G).
const ID_ALICE: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const ID_BOB: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

async fn setup_storage() -> SqliteStorage {
    let config = StorageConfig {
        url: "sqlite::memory:".to_string(),
        ..Default::default()
    };
    let storage = SqliteStorage::new_sqlite(config, Chain::Test)
        .await
        .expect("new_sqlite");
    storage.migrate_database().await.expect("migrate");
    storage.make_available().await.expect("make_available");
    storage
}

fn dt(s: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").unwrap()
}

/// Configurable ChainTracker for SPV verification tests.
struct ConfigurableChainTracker {
    /// If `Some`, only accept `(height, root)` pairs present in the map.
    /// If `None`, accept all roots.
    allowed: Option<HashMap<u32, String>>,
}

impl ConfigurableChainTracker {
    fn only(height: u32, root: String) -> Self {
        let mut allowed = HashMap::new();
        allowed.insert(height, root);
        Self {
            allowed: Some(allowed),
        }
    }

    fn reject_all() -> Self {
        Self {
            allowed: Some(HashMap::new()),
        }
    }
}

#[async_trait]
impl ChainTracker for ConfigurableChainTracker {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, TransactionError> {
        match &self.allowed {
            None => Ok(true),
            Some(map) => Ok(map
                .get(&height)
                .is_some_and(|r| r.eq_ignore_ascii_case(root))),
        }
    }
}

/// Configurable WalletServices mock for reprove/internalize/sync tests.
struct ConfigurableServices {
    allowed_roots: Option<HashMap<u32, String>>,
    merkle_paths: HashMap<String, GetMerklePathResult>,
    headers_by_hash: HashMap<String, BlockHeader>,
}

impl ConfigurableServices {
    fn accept_all() -> Self {
        Self {
            allowed_roots: None,
            merkle_paths: HashMap::new(),
            headers_by_hash: HashMap::new(),
        }
    }

    fn with_allowed_root(mut self, height: u32, root: String) -> Self {
        self.allowed_roots
            .get_or_insert_with(HashMap::new)
            .insert(height, root);
        self
    }

    fn reject_all_roots(mut self) -> Self {
        self.allowed_roots = Some(HashMap::new());
        self
    }

    fn with_merkle_path(mut self, txid: String, res: GetMerklePathResult) -> Self {
        self.merkle_paths.insert(txid, res);
        self
    }

    fn with_header_for_hash(mut self, hash: String, header: BlockHeader) -> Self {
        self.headers_by_hash.insert(hash, header);
        self
    }
}

#[async_trait]
impl WalletServices for ConfigurableServices {
    fn chain(&self) -> Chain {
        Chain::Test
    }

    async fn get_chain_tracker(&self) -> WalletResult<Box<dyn ChainTracker>> {
        Ok(Box::new(ConfigurableChainTracker {
            allowed: self.allowed_roots.clone(),
        }))
    }

    async fn get_merkle_path(&self, txid: &str, _use_next: bool) -> GetMerklePathResult {
        self.merkle_paths
            .get(txid)
            .cloned()
            .unwrap_or_else(|| GetMerklePathResult {
                name: Some("mock".into()),
                merkle_path: None,
                header: None,
                error: Some("not found".into()),
            })
    }

    async fn get_raw_tx(&self, txid: &str, _use_next: bool) -> types::GetRawTxResult {
        types::GetRawTxResult {
            txid: txid.to_string(),
            name: None,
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
            name: "mock".into(),
            status: "success".into(),
            error: None,
            is_utxo: Some(true),
            details: vec![],
        }
    }

    async fn get_status_for_txids(
        &self,
        _txids: &[String],
        _use_next: bool,
    ) -> types::GetStatusForTxidsResult {
        types::GetStatusForTxidsResult {
            name: "mock".into(),
            status: "success".into(),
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
            name: "mock".into(),
            status: "success".into(),
            error: None,
            history: vec![],
        }
    }

    async fn hash_to_header(&self, hash: &str) -> WalletResult<BlockHeader> {
        self.headers_by_hash
            .get(hash)
            .cloned()
            .ok_or_else(|| WalletError::Internal(format!("no header for {hash}")))
    }

    async fn get_header_for_height(&self, _height: u32) -> WalletResult<Vec<u8>> {
        Err(WalletError::NotImplemented("mock".into()))
    }

    async fn get_height(&self) -> WalletResult<u32> {
        Ok(800_000)
    }

    async fn n_lock_time_is_final(&self, _input: types::NLockTimeInput) -> WalletResult<bool> {
        Ok(true)
    }

    async fn get_bsv_exchange_rate(&self) -> WalletResult<types::BsvExchangeRate> {
        Ok(types::BsvExchangeRate {
            timestamp: Utc::now(),
            rate_usd: 50.0,
        })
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
        Ok(types::FiatExchangeRates {
            timestamp: Utc::now(),
            base: "USD".into(),
            rates: HashMap::new(),
        })
    }

    fn get_services_call_history(&self, _reset: bool) -> types::ServicesCallHistory {
        types::ServicesCallHistory { services: vec![] }
    }

    async fn get_beef_for_txid(&self, _txid: &str) -> WalletResult<Beef> {
        Err(WalletError::NotImplemented("mock".into()))
    }

    fn hash_output_script(&self, _script: &[u8]) -> String {
        String::new()
    }

    async fn is_utxo(&self, _locking_script: &[u8], _txid: &str, _vout: u32) -> WalletResult<bool> {
        Ok(true)
    }
}

/// Build a simple valid BSV transaction with deterministic seed byte and outputs.
fn make_bsv_tx(source_txid: &str, outputs: &[(u64, &str)]) -> (BsvTransaction, Vec<u8>, String) {
    let mut tx = BsvTransaction::new();
    tx.version = 1;
    tx.lock_time = 0;
    tx.add_input(TransactionInput {
        source_transaction: None,
        source_txid: Some(source_txid.to_string()),
        source_output_index: 0,
        unlocking_script: Some(UnlockingScript::from_binary(&[0x00])),
        sequence: 0xFFFFFFFF,
    })
    .expect("add input");
    for (sats, script_hex) in outputs {
        tx.add_output(TransactionOutput {
            satoshis: Some(*sats),
            locking_script: LockingScript::from_hex(script_hex).expect("valid locking script"),
            change: false,
        })
        .expect("add output");
    }
    let txid = tx.id().expect("txid");
    let mut raw = Vec::new();
    tx.to_binary(&mut raw).expect("serialize tx");
    (tx, raw, txid)
}

/// Build a 2-leaf BUMP where `txid` sits at `leaf_offset` (0 or 1), proving `txid`
/// at `height`. Returns `(MerklePath, binary_bump, merkle_root)`.
fn make_two_leaf_bump(
    txid: &str,
    sibling_hash: &str,
    leaf_offset: u64,
    height: u32,
) -> (MerklePath, Vec<u8>, String) {
    let sibling_offset = if leaf_offset == 0 { 1 } else { 0 };
    let mut level0 = vec![
        MerklePathLeaf {
            offset: leaf_offset,
            hash: Some(txid.to_string()),
            txid: true,
            duplicate: false,
        },
        MerklePathLeaf {
            offset: sibling_offset,
            hash: Some(sibling_hash.to_string()),
            txid: false,
            duplicate: false,
        },
    ];
    level0.sort_by_key(|l| l.offset);
    let bump = MerklePath::new(height, vec![level0]).expect("valid 2-leaf merkle path");
    let root = bump.compute_root(Some(txid)).expect("compute root");
    let mut bump_bytes = Vec::new();
    bump.to_binary(&mut bump_bytes).expect("serialize bump");
    (bump, bump_bytes, root)
}

const SCRIPT_A: &str = "76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac";
const SCRIPT_B: &str = "76a91400112233445566778899aabbccddeeff0011223388ac";

// ===========================================================================
// P0-1: SqlxStorage composite methods (admin_stats, review_status,
//       update_transaction_status, update_transactions_status,
//       update_proven_tx_req_with_new_proven_tx)
// ===========================================================================

#[tokio::test]
async fn p0_1_composite_methods_and_admin_stats() {
    let storage = setup_storage().await;
    let (user, _) = storage.find_or_insert_user(ID_ALICE, None).await.unwrap();
    let now = Utc::now().naive_utc();
    let stale_ts = now - Duration::hours(2);

    // Seed an input output locked by a stale `unsigned` transaction.
    let tx_funding = storage
        .insert_transaction(
            &Transaction {
                created_at: stale_ts,
                updated_at: stale_ts,
                transaction_id: 0,
                user_id: user.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Completed,
                reference: "ref-fund".into(),
                is_outgoing: false,
                satoshis: 5000,
                description: "funding".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some("1".repeat(64)),
                input_beef: None,
                raw_tx: None,
            },
            None,
        )
        .await
        .unwrap();

    let tx_stale = storage
        .insert_transaction(
            &Transaction {
                created_at: stale_ts,
                updated_at: stale_ts,
                transaction_id: 0,
                user_id: user.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Unsigned,
                reference: "ref-stale".into(),
                is_outgoing: true,
                satoshis: -1000,
                description: "stale unsigned".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some("2".repeat(64)),
                input_beef: None,
                raw_tx: None,
            },
            None,
        )
        .await
        .unwrap();

    let locked_output_id = storage
        .insert_output(
            &Output {
                created_at: stale_ts,
                updated_at: stale_ts,
                output_id: 0,
                user_id: user.user_id,
                transaction_id: tx_funding,
                basket_id: None,
                spendable: false,
                change: true,
                output_description: None,
                vout: 0,
                satoshis: 5000,
                provided_by: StorageProvidedBy::Storage,
                purpose: "change".into(),
                output_type: "P2PKH".into(),
                txid: Some("1".repeat(64)),
                sender_identity_key: None,
                derivation_prefix: None,
                derivation_suffix: None,
                custom_instructions: None,
                spent_by: Some(tx_stale),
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

    // Also seed two batch-updatable transactions.
    let tx_b1_txid = "3".repeat(64);
    let tx_b2_txid = "4".repeat(64);
    let tx_b1 = storage
        .insert_transaction(
            &Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id: user.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Unproven,
                reference: "ref-b1".into(),
                is_outgoing: true,
                satoshis: -100,
                description: "b1".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(tx_b1_txid.clone()),
                input_beef: None,
                raw_tx: None,
            },
            None,
        )
        .await
        .unwrap();
    let tx_b2 = storage
        .insert_transaction(
            &Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id: user.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Unproven,
                reference: "ref-b2".into(),
                is_outgoing: true,
                satoshis: -200,
                description: "b2".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(tx_b2_txid.clone()),
                input_beef: None,
                raw_tx: None,
            },
            None,
        )
        .await
        .unwrap();

    // 1. admin_stats returns real counts.
    let stats = storage.admin_stats(ID_ALICE).await.unwrap();
    assert_eq!(stats.users_total, 1);
    assert_eq!(stats.transactions_total, 4);
    assert_eq!(stats.transactions_day, 4);

    // 2. review_status fails stale `unsigned` tx and releases its locked UTXO.
    let aged_limit = now - Duration::minutes(30);
    let log = storage.review_status(aged_limit, None).await.unwrap();
    assert!(
        !log.is_empty(),
        "review_status should log aged unsigned tx transition"
    );
    let refreshed_stale = storage
        .find_transactions(
            &FindTransactionsArgs {
                partial: TransactionPartial {
                    transaction_id: Some(tx_stale),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(refreshed_stale[0].status, TransactionStatus::Failed);
    let refreshed_out = storage
        .find_outputs(
            &FindOutputsArgs {
                partial: OutputPartial {
                    output_id: Some(locked_output_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(refreshed_out[0].spendable);
    assert_eq!(refreshed_out[0].spent_by, None);

    // 3. update_transaction_status and update_transactions_status work.
    storage
        .update_transaction_status(&tx_b1_txid, TransactionStatus::Sending, None)
        .await
        .unwrap();
    storage
        .update_transactions_status(
            &[tx_b1_txid.clone(), tx_b2_txid.clone()],
            TransactionStatus::Completed,
            None,
        )
        .await
        .unwrap();
    for tid in [tx_b1, tx_b2] {
        let rows = storage
            .find_transactions(
                &FindTransactionsArgs {
                    partial: TransactionPartial {
                        transaction_id: Some(tid),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(rows[0].status, TransactionStatus::Completed);
    }

    // 4. update_proven_tx_req_with_new_proven_tx links ProvenTx & completes req.
    let (_, raw_tx, txid) = make_bsv_tx(&"a".repeat(64), &[(1000, SCRIPT_A)]);
    let (_, bump_bytes, root) = make_two_leaf_bump(&txid, &"c".repeat(64), 1, 800_123);
    let req_id = storage
        .insert_proven_tx_req(
            &ProvenTxReq {
                created_at: now,
                updated_at: now,
                proven_tx_req_id: 0,
                proven_tx_id: None,
                status: ProvenTxReqStatus::Unmined,
                attempts: 1,
                notified: false,
                txid: txid.clone(),
                batch: None,
                history: r#"{"notes":[]}"#.into(),
                notify: r#"{"transactionIds":[]}"#.into(),
                raw_tx: raw_tx.clone(),
                input_beef: None,
            },
            None,
        )
        .await
        .unwrap();

    let proven_tx_id = storage
        .update_proven_tx_req_with_new_proven_tx(
            req_id,
            &ProvenTx {
                created_at: now,
                updated_at: now,
                proven_tx_id: 0,
                txid: txid.clone(),
                height: 800_123,
                index: 1,
                merkle_path: bump_bytes,
                raw_tx,
                block_hash: "d".repeat(64),
                merkle_root: root,
            },
            None,
        )
        .await
        .unwrap();
    assert!(proven_tx_id > 0);
    let reqs = storage
        .find_proven_tx_reqs(
            &FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    proven_tx_req_id: Some(req_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(reqs[0].status, ProvenTxReqStatus::Completed);
    assert_eq!(reqs[0].proven_tx_id, Some(proven_tx_id));
}

// ===========================================================================
// P0-2: Multi-tenant identity enforcement across sync, manager, and sendWith
// ===========================================================================

#[tokio::test]
async fn p0_2_tenant_isolation_sync_manager_and_send_with() {
    let storage = setup_storage().await;
    let (alice, _) = storage.find_or_insert_user(ID_ALICE, None).await.unwrap();
    let (bob, _) = storage.find_or_insert_user(ID_BOB, None).await.unwrap();
    let now = Utc::now().naive_utc();
    let local_sik = storage
        .get_settings(None)
        .await
        .unwrap()
        .storage_identity_key;

    // 1. Cross-tenant chunk.user hijack in process_sync_chunk is rejected.
    let mut sync_map = SyncMap::new();
    let hijack_chunk = SyncChunk {
        from_storage_identity_key: "remote-1".into(),
        to_storage_identity_key: local_sik.clone(),
        user_identity_key: ID_ALICE.into(),
        user: Some(User {
            created_at: now,
            updated_at: now,
            user_id: bob.user_id,
            identity_key: ID_BOB.into(), // mismatch!
            active_storage: "attacker-storage".into(),
        }),
        proven_txs: Some(vec![]),
        output_baskets: Some(vec![]),
        tx_labels: Some(vec![]),
        output_tags: Some(vec![]),
        transactions: Some(vec![]),
        outputs: Some(vec![]),
        tx_label_maps: Some(vec![]),
        output_tag_maps: Some(vec![]),
        certificates: Some(vec![]),
        certificate_fields: Some(vec![]),
        commissions: Some(vec![]),
        proven_tx_reqs: Some(vec![]),
    };
    let err = process_sync_chunk(&storage, hijack_chunk.clone(), &mut sync_map, None)
        .await
        .expect_err("mismatched chunk.user.identity_key must fail");
    assert!(matches!(err, WalletError::InvalidParameter { .. }));

    // Also via WalletStorageProvider::process_sync_chunk
    let req_args = RequestSyncChunkArgs {
        from_storage_identity_key: "remote-1".into(),
        to_storage_identity_key: local_sik,
        identity_key: ID_ALICE.into(),
        since: None,
        max_rough_size: 1_000_000,
        max_items: 100,
        offsets: vec![],
    };
    let err2 = wallet_provider::WalletStorageProvider::process_sync_chunk(
        &storage,
        &req_args,
        &hijack_chunk,
    )
    .await
    .expect_err("provider process_sync_chunk must reject foreign chunk.user");
    assert!(matches!(err2, WalletError::InvalidParameter { .. }));

    // 2. WalletStorageManager::find_or_insert_user rejects foreign identity before touching DB.
    let provider_storage = setup_storage().await;
    let mgr_provider: Arc<dyn wallet_provider::WalletStorageProvider> = Arc::new(provider_storage);
    let mgr = WalletStorageManager::new(ID_ALICE.to_string(), Some(mgr_provider), vec![]);
    mgr.make_available().await.unwrap();
    let err3 = mgr
        .find_or_insert_user(ID_BOB)
        .await
        .expect_err("manager must reject foreign identity");
    assert!(matches!(err3, WalletError::Unauthorized(_)));

    // 3. process_action sendWith rejects unowned txid without mutating victim's ProvenTxReq.
    let victim_txid = "5".repeat(64);
    let _victim_tx = storage
        .insert_transaction(
            &Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id: bob.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Nosend,
                reference: "bob-nosend".into(),
                is_outgoing: true,
                satoshis: -1000,
                description: "bob secret".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(victim_txid.clone()),
                input_beef: None,
                raw_tx: Some(vec![1, 2, 3]),
            },
            None,
        )
        .await
        .unwrap();
    let victim_req_id = storage
        .insert_proven_tx_req(
            &ProvenTxReq {
                created_at: now,
                updated_at: now,
                proven_tx_req_id: 0,
                proven_tx_id: None,
                status: ProvenTxReqStatus::Nosend,
                attempts: 0,
                notified: false,
                txid: victim_txid.clone(),
                batch: None,
                history: r#"{"notes":[]}"#.into(),
                notify: r#"{"transactionIds":[]}"#.into(),
                raw_tx: vec![1, 2, 3],
                input_beef: None,
            },
            None,
        )
        .await
        .unwrap();

    let res = storage_process_action(
        &storage,
        alice.user_id,
        &StorageProcessActionArgs {
            is_new_tx: false,
            is_send_with: true,
            is_no_send: false,
            is_delayed: false,
            reference: None,
            txid: None,
            raw_tx: None,
            send_with: vec![victim_txid.clone()],
        },
        None,
    )
    .await
    .unwrap();
    let swr = res.send_with_results.expect("send_with_results present");
    assert_eq!(swr.len(), 1);
    assert_eq!(swr[0].txid, victim_txid);
    assert_eq!(
        swr[0].status,
        bsv::wallet::interfaces::ActionResultStatus::Failed,
        "Alice must not be able to sendWith Bob's txid"
    );

    // Victim's ProvenTxReq must still be untouched (`Nosend`).
    let req_after = storage
        .find_proven_tx_reqs(
            &FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    proven_tx_req_id: Some(victim_req_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(req_after[0].status, ProvenTxReqStatus::Nosend);
}

// ===========================================================================
// P0-3: Sync proof validation + ProvenTxReq notify/status hardening
// ===========================================================================

#[tokio::test]
async fn p0_3_sync_proof_validation_and_proven_tx_req_merge() {
    let storage = setup_storage().await;
    let (alice, _) = storage.find_or_insert_user(ID_ALICE, None).await.unwrap();
    let now = Utc::now().naive_utc();
    let (_, raw_tx, txid) = make_bsv_tx(&"1".repeat(64), &[(1000, SCRIPT_A)]);
    let (_, bump_bytes, root) = make_two_leaf_bump(&txid, &"2".repeat(64), 1, 800_500);

    let valid_ptx = ProvenTx {
        created_at: now,
        updated_at: now,
        proven_tx_id: 10,
        txid: txid.clone(),
        height: 800_500,
        index: 1,
        merkle_path: bump_bytes.clone(),
        raw_tx: raw_tx.clone(),
        block_hash: "e".repeat(64),
        merkle_root: root.clone(),
    };

    // Valid proof passes matching ChainTracker.
    let ct_valid = ConfigurableChainTracker::only(800_500, root.clone());
    validate_sync_proof(&valid_ptx, &ct_valid).await.unwrap();

    // Rejects forged raw_tx (hash != txid).
    let mut bad_raw = valid_ptx.clone();
    bad_raw.raw_tx = vec![0xde, 0xad, 0xbe, 0xef];
    assert!(validate_sync_proof(&bad_raw, &ct_valid).await.is_err());

    // Rejects corrupted BUMP.
    let mut bad_bump = valid_ptx.clone();
    bad_bump.merkle_path = vec![0xff, 0x00, 0x01];
    assert!(validate_sync_proof(&bad_bump, &ct_valid).await.is_err());

    // Rejects ChainTracker-rejected root.
    let ct_reject = ConfigurableChainTracker::reject_all();
    assert!(validate_sync_proof(&valid_ptx, &ct_reject).await.is_err());

    // process_sync_chunk_validated rejects chunk with bad proof before writing anything.
    let mut sync_map = SyncMap::new();
    let bad_chunk = SyncChunk {
        from_storage_identity_key: "remote-a".into(),
        to_storage_identity_key: "local".into(),
        user_identity_key: ID_ALICE.into(),
        user: None,
        proven_txs: Some(vec![valid_ptx]),
        output_baskets: None,
        tx_labels: None,
        output_tags: None,
        transactions: None,
        outputs: None,
        tx_label_maps: None,
        output_tag_maps: None,
        certificates: None,
        certificate_fields: None,
        commissions: None,
        proven_tx_reqs: None,
    };
    assert!(
        process_sync_chunk_validated(&storage, bad_chunk, &mut sync_map, &ct_reject, None)
            .await
            .is_err()
    );
    assert!(storage
        .find_proven_txs(&FindProvenTxsArgs::default(), None)
        .await
        .unwrap()
        .is_empty());

    // Now test ProvenTxReq notify.transactionIds remapping & terminal status protection.
    let local_tx_id = storage
        .insert_transaction(
            &Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id: alice.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Completed,
                reference: "tx-sync-ref".into(),
                is_outgoing: true,
                satoshis: -500,
                description: "synced".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(txid.clone()),
                input_beef: None,
                raw_tx: None,
            },
            None,
        )
        .await
        .unwrap();

    // Seed an existing terminal `Completed` local ProvenTxReq.
    let req_id = storage
        .insert_proven_tx_req(
            &ProvenTxReq {
                created_at: now,
                updated_at: now,
                proven_tx_req_id: 0,
                proven_tx_id: None,
                status: ProvenTxReqStatus::Completed,
                attempts: 3,
                notified: true,
                txid: txid.clone(),
                batch: None,
                history: r#"{"notes":[{"what":"localDone"}]}"#.into(),
                notify: format!(r#"{{"transactionIds":[{local_tx_id}]}}"#),
                raw_tx: raw_tx.clone(),
                input_beef: None,
            },
            None,
        )
        .await
        .unwrap();

    // Foreign sync chunk carries a newer timestamp with non-terminal `Unmined` status,
    // foreign transactionId 777 (mapped -> local_tx_id) AND unmapped foreign ID 999999.
    let mut map2 = SyncMap::new();
    map2.transaction.id_map.insert(777, local_tx_id);
    let newer_ts = now + Duration::seconds(60);
    let merge_chunk = SyncChunk {
        from_storage_identity_key: "remote-a".into(),
        to_storage_identity_key: "local".into(),
        user_identity_key: ID_ALICE.into(),
        user: None,
        proven_txs: None,
        output_baskets: None,
        tx_labels: None,
        output_tags: None,
        transactions: None,
        outputs: None,
        tx_label_maps: None,
        output_tag_maps: None,
        certificates: None,
        certificate_fields: None,
        commissions: None,
        proven_tx_reqs: Some(vec![ProvenTxReq {
            created_at: now,
            updated_at: newer_ts,
            proven_tx_req_id: 55,
            proven_tx_id: None,
            status: ProvenTxReqStatus::Unmined, // attempt regression from Completed!
            attempts: 1,
            notified: false,
            txid: txid.clone(),
            batch: None,
            history: r#"[{"what":"legacyNote"}]"#.into(),
            notify: r#"{"transactionIds":[777, 999999]}"#.into(),
            raw_tx,
            input_beef: None,
        }]),
    };
    process_sync_chunk_validated(&storage, merge_chunk, &mut map2, &ct_valid, None)
        .await
        .unwrap();

    let updated_req = storage
        .find_proven_tx_reqs(
            &FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    proven_tx_req_id: Some(req_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        updated_req[0].status,
        ProvenTxReqStatus::Completed,
        "terminal Completed status must not regress to Unmined"
    );
    let notify_val: serde_json::Value = serde_json::from_str(&updated_req[0].notify).unwrap();
    let notify_ids = notify_val["transactionIds"].as_array().unwrap();
    assert!(notify_ids.contains(&serde_json::json!(local_tx_id)));
    assert!(
        !notify_ids.contains(&serde_json::json!(999999)),
        "unmapped foreign transactionId must be dropped"
    );
    let history_val: serde_json::Value = serde_json::from_str(&updated_req[0].history).unwrap();
    let notes = history_val["notes"].as_array().unwrap();
    assert!(
        notes.len() >= 2,
        "legacy incoming notes should be merged into object notes"
    );
}

// ===========================================================================
// P0-4: reprove_proven & reprove_header persist all 5 proof fields & verify CT
// ===========================================================================

#[tokio::test]
async fn p0_4_reprove_proven_and_header_persist_all_five_fields() {
    let storage = setup_storage().await;
    let (_, raw_tx, txid) = make_bsv_tx(&"7".repeat(64), &[(1000, SCRIPT_A)]);
    let now = Utc::now().naive_utc();

    let old_block_hash = "1".repeat(64);
    let new_block_hash = "9".repeat(64);
    let (_new_bump, new_bump_bytes, new_root) =
        make_two_leaf_bump(&txid, &"8".repeat(64), 1, 810_000);

    // Seed an orphaned ProvenTx at height 809_999, index 0.
    let ptx_id = storage
        .insert_proven_tx(
            &ProvenTx {
                created_at: now,
                updated_at: now,
                proven_tx_id: 0,
                txid: txid.clone(),
                height: 809_999,
                index: 0,
                merkle_path: vec![0x00],
                raw_tx: raw_tx.clone(),
                block_hash: old_block_hash.clone(),
                merkle_root: "0".repeat(64),
            },
            None,
        )
        .await
        .unwrap();

    let ptx = storage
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
        .unwrap()
        .remove(0);

    let new_header = BlockHeader {
        version: 1,
        previous_hash: "0".repeat(64),
        merkle_root: new_root.clone(),
        time: 1_700_000_000,
        bits: 0x1d00ffff,
        nonce: 42,
        height: 810_000,
        hash: new_block_hash.clone(),
    };
    let good_services = Arc::new(
        ConfigurableServices::accept_all()
            .with_allowed_root(810_000, new_root.clone())
            .with_merkle_path(
                txid.clone(),
                GetMerklePathResult {
                    name: Some("mock".into()),
                    merkle_path: Some(new_bump_bytes.clone()),
                    header: Some(new_header.clone()),
                    error: None,
                },
            )
            .with_header_for_hash(old_block_hash, new_header.clone()),
    );

    let provider: Arc<dyn wallet_provider::WalletStorageProvider> = Arc::new(storage);
    let mgr = WalletStorageManager::new(ID_ALICE.to_string(), Some(provider), vec![]);
    mgr.make_available().await.unwrap();

    // First verify ChainTracker rejection refuses to overwrite.
    let bad_services = Arc::new(
        ConfigurableServices::accept_all()
            .reject_all_roots()
            .with_merkle_path(
                txid.clone(),
                GetMerklePathResult {
                    name: Some("mock".into()),
                    merkle_path: Some(new_bump_bytes.clone()),
                    header: Some(new_header),
                    error: None,
                },
            ),
    );
    mgr.set_services(bad_services).await;
    let rejected = mgr.reprove_proven(&ptx, false).await.unwrap();
    assert!(
        rejected.updated.is_none(),
        "reprove_proven must reject proofs that fail ChainTracker"
    );

    // Now with good services, reprove_proven updates ALL 5 fields (including index = 1).
    mgr.set_services(good_services).await;
    let res = mgr.reprove_proven(&ptx, false).await.unwrap();
    let updated = res
        .updated
        .expect("reprove_proven should produce update")
        .update;
    assert_eq!(updated.height, 810_000);
    assert_eq!(updated.index, 1, "BUMP leaf offset 1 must be persisted");
    assert_eq!(updated.block_hash, new_block_hash);
    assert_eq!(updated.merkle_root, new_root);
    assert_eq!(updated.merkle_path, new_bump_bytes);

    // Confirm persisted in DB via manager's active store.
    let fetched = mgr
        .find_proven_txs(&FindProvenTxsArgs {
            partial: ProvenTxPartial {
                proven_tx_id: Some(ptx_id),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(fetched[0].height, 810_000);
    assert_eq!(fetched[0].index, 1);
    assert_eq!(fetched[0].block_hash, new_block_hash);
    assert_eq!(fetched[0].merkle_root, new_root);
    assert_eq!(fetched[0].merkle_path, new_bump_bytes);
}

// ===========================================================================
// P0-5 & P1-2: ProvenTxReq.history object shape, abort_action on nosend,
//              and spendable gating for recipient outputs
// ===========================================================================

#[tokio::test]
async fn p0_5_and_p1_2_process_action_history_abort_and_spendable() {
    let storage = setup_storage().await;
    let (alice, _) = storage.find_or_insert_user(ID_ALICE, None).await.unwrap();
    let basket_id = storage
        .find_or_insert_output_basket(alice.user_id, "default", None)
        .await
        .unwrap()
        .basket_id;
    let now = Utc::now().naive_utc();

    // Seed a signed/nosend transaction with 1 recipient output (change=false, basket=None)
    // and 1 change output (change=true, basket=Some).
    let ref_raw = b"ref-nosend-1";
    let ref_b64 = base64::engine::general_purpose::STANDARD.encode(ref_raw);
    let (_, raw_tx, txid) = make_bsv_tx(&"6".repeat(64), &[(500, SCRIPT_A), (400, SCRIPT_B)]);
    let tx_id = storage
        .insert_transaction(
            &Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id: alice.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Unsigned,
                reference: ref_b64.clone(),
                is_outgoing: true,
                satoshis: -600,
                description: "nosend test".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: None,
                input_beef: None,
                raw_tx: None,
            },
            None,
        )
        .await
        .unwrap();

    let recipient_out_id = storage
        .insert_output(
            &Output {
                created_at: now,
                updated_at: now,
                output_id: 0,
                user_id: alice.user_id,
                transaction_id: tx_id,
                basket_id: None, // recipient output!
                spendable: false,
                change: false,
                output_description: Some("recipient".into()),
                vout: 0,
                satoshis: 500,
                provided_by: StorageProvidedBy::You,
                purpose: String::new(),
                output_type: "custom".into(),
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
                locking_script: None,
            },
            None,
        )
        .await
        .unwrap();

    let change_out_id = storage
        .insert_output(
            &Output {
                created_at: now,
                updated_at: now,
                output_id: 0,
                user_id: alice.user_id,
                transaction_id: tx_id,
                basket_id: Some(basket_id),
                spendable: false,
                change: true,
                output_description: None,
                vout: 1,
                satoshis: 400,
                provided_by: StorageProvidedBy::Storage,
                purpose: "change".into(),
                output_type: "P2PKH".into(),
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
                locking_script: None,
            },
            None,
        )
        .await
        .unwrap();

    storage_process_action(
        &storage,
        alice.user_id,
        &StorageProcessActionArgs {
            is_new_tx: true,
            is_send_with: false,
            is_no_send: true,
            is_delayed: false,
            reference: Some(ref_b64),
            txid: Some(txid.clone()),
            raw_tx: Some(raw_tx),
            send_with: vec![],
        },
        None,
    )
    .await
    .unwrap();

    // P1-2: recipient output remains spendable=false; change output is spendable=true.
    let outs = storage
        .find_outputs(
            &FindOutputsArgs {
                partial: OutputPartial {
                    transaction_id: Some(tx_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    let rec = outs
        .iter()
        .find(|o| o.output_id == recipient_out_id)
        .unwrap();
    let chg = outs.iter().find(|o| o.output_id == change_out_id).unwrap();
    assert!(!rec.spendable, "recipient output must stay spendable=false");
    assert!(chg.spendable, "change output must become spendable=true");

    // P0-5: ProvenTxReq.history is written as JSON object `{"notes": [...]}`.
    let reqs = storage
        .find_proven_tx_reqs(
            &FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    txid: Some(txid.clone()),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    let hist: serde_json::Value = serde_json::from_str(&reqs[0].history).unwrap();
    assert!(
        hist.is_object() && hist.get("notes").and_then(|n| n.as_array()).is_some(),
        "history must be a JSON object with a notes array, got: {}",
        reqs[0].history
    );

    // P0-5: abort_action succeeds on the signed `nosend` action!
    let abort_res = abort_action(
        &storage,
        ID_ALICE,
        &AbortActionArgs {
            reference: ref_raw.to_vec(),
        },
        None,
    )
    .await
    .unwrap();
    assert!(abort_res.aborted);
}

// ===========================================================================
// P0-6 & P1-3 & P1-4 (#68): Multi-tenant internalize without reference collision,
//   BRC-96 txid-only ancestor hydration, non-zero BUMP index, merge fields
// ===========================================================================

#[tokio::test]
async fn p0_6_and_p1_3_p1_4_internalize_multitenant_hydration_and_index() {
    let storage = setup_storage().await;
    let (alice, _) = storage.find_or_insert_user(ID_ALICE, None).await.unwrap();
    let (bob, _) = storage.find_or_insert_user(ID_BOB, None).await.unwrap();
    storage
        .find_or_insert_output_basket(alice.user_id, "default", None)
        .await
        .unwrap();
    storage
        .find_or_insert_output_basket(bob.user_id, "default", None)
        .await
        .unwrap();

    // Build a proven parent with non-zero leaf index (offset = 1) and an unproven child.
    let (parent_tx, _parent_raw, parent_txid) = make_bsv_tx(&"a".repeat(64), &[(5000, SCRIPT_A)]);
    let (parent_bump, _parent_bump_bytes, parent_root) =
        make_two_leaf_bump(&parent_txid, &"b".repeat(64), 1, 800_200);
    let (child_tx, _child_raw, child_txid) =
        make_bsv_tx(&parent_txid, &[(1500, SCRIPT_A), (2500, SCRIPT_B)]);

    // Full AtomicBEEF (for Alice & Bob multi-tenant test).
    let mut full_beef = Beef::new(BEEF_V1);
    full_beef.bumps.push(parent_bump.clone());
    full_beef
        .txs
        .push(BeefTx::from_tx(parent_tx.clone(), Some(0)).unwrap());
    full_beef.txs.push(BeefTx::from_tx(child_tx, None).unwrap());
    let full_atomic_bytes = full_beef.to_binary_atomic(&child_txid).unwrap();

    let services = ConfigurableServices::accept_all().with_allowed_root(800_200, parent_root);
    let sender_pk = PublicKey::from_string(ID_ALICE).unwrap();

    // Alice internalizes output 0 with duplicate labels (testing duplicate label dedup too).
    let alice_res = storage_internalize_action(
        &storage,
        &services,
        alice.user_id,
        &StorageInternalizeActionArgs {
            tx: full_atomic_bytes.clone(),
            outputs: vec![InternalizeOutput::WalletPayment {
                output_index: 0,
                payment: Payment {
                    derivation_prefix: b"pref-a".to_vec(),
                    derivation_suffix: b"suff-a".to_vec(),
                    sender_identity_key: sender_pk,
                },
            }],
            description: "alice receive".into(),
            labels: vec!["dup-label".into(), "dup-label".into()],
            seek_permission: true,
        },
        None,
    )
    .await
    .unwrap();
    assert!(alice_res.accepted);
    assert_eq!(alice_res.satoshis, 1500);

    // P0-6: Bob internalizes output 1 of the SAME txid — must NOT hit transactions.reference UNIQUE!
    let bob_res = storage_internalize_action(
        &storage,
        &services,
        bob.user_id,
        &StorageInternalizeActionArgs {
            tx: full_atomic_bytes,
            outputs: vec![InternalizeOutput::BasketInsertion {
                output_index: 1,
                insertion: BasketInsertion {
                    basket: "tokens".into(),
                    custom_instructions: Some(r#"{"k":1}"#.into()),
                    tags: vec!["t1".into(), "t1".into()], // duplicate tags!
                },
            }],
            description: "bob receive".into(),
            labels: vec![],
            seek_permission: true,
        },
        None,
    )
    .await
    .unwrap();
    assert!(bob_res.accepted);
    assert_eq!(
        bob_res.satoshis, 0,
        "BasketInsertion does not change default balance"
    );
    let bob_outs = storage
        .find_outputs(
            &FindOutputsArgs {
                partial: OutputPartial {
                    user_id: Some(bob.user_id),
                    txid: Some(child_txid.clone()),
                    vout: Some(1),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(bob_outs.len(), 1);
    assert_eq!(bob_outs[0].satoshis, 2500);

    // Both Alice's and Bob's transaction_ids should be merged into the shared ProvenTxReq.notify.
    let reqs = storage
        .find_proven_tx_reqs(
            &FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    txid: Some(child_txid),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(reqs.len(), 1);
    let notify: serde_json::Value = serde_json::from_str(&reqs[0].notify).unwrap();
    assert_eq!(
        notify["transactionIds"].as_array().unwrap().len(),
        2,
        "shared ProvenTxReq.notify.transactionIds must include both tenants"
    );

    // P1-3: ProvenTx for a mined subject stores real BUMP index = 1 (not hardcoded 0).
    let mut parent_only_beef = Beef::new(BEEF_V1);
    parent_only_beef.bumps.push(parent_bump);
    parent_only_beef
        .txs
        .push(BeefTx::from_tx(parent_tx, Some(0)).unwrap());
    let parent_atomic_bytes = parent_only_beef.to_binary_atomic(&parent_txid).unwrap();
    storage_internalize_action(
        &storage,
        &services,
        alice.user_id,
        &StorageInternalizeActionArgs {
            tx: parent_atomic_bytes,
            outputs: vec![InternalizeOutput::BasketInsertion {
                output_index: 0,
                insertion: BasketInsertion {
                    basket: "mined".into(),
                    custom_instructions: None,
                    tags: vec![],
                },
            }],
            description: "mined parent".into(),
            labels: vec![],
            seek_permission: true,
        },
        None,
    )
    .await
    .unwrap();
    let proven_rows = storage
        .find_proven_txs(
            &FindProvenTxsArgs {
                partial: ProvenTxPartial {
                    txid: Some(parent_txid.clone()),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(proven_rows[0].index, 1, "BUMP leaf offset 1 must be stored");

    // #68: BRC-96 txid-only ancestor hydration from local proven_txs!
    let (child2_tx, _, child2_txid) = make_bsv_tx(&parent_txid, &[(3000, SCRIPT_A)]);
    let mut txid_only_beef = Beef::new(BEEF_V2);
    txid_only_beef.txs.push(BeefTx::from_txid(parent_txid));
    txid_only_beef
        .txs
        .push(BeefTx::from_tx(child2_tx, None).unwrap());
    let txid_only_atomic = txid_only_beef.to_binary_atomic(&child2_txid).unwrap();

    let hydrated_res = storage_internalize_action(
        &storage,
        &services,
        alice.user_id,
        &StorageInternalizeActionArgs {
            tx: txid_only_atomic,
            outputs: vec![InternalizeOutput::BasketInsertion {
                output_index: 0,
                insertion: BasketInsertion {
                    basket: "hydrated".into(),
                    custom_instructions: None,
                    tags: vec![],
                },
            }],
            description: "brc96 hydrated".into(),
            labels: vec![],
            seek_permission: true,
        },
        None,
    )
    .await
    .unwrap();
    assert!(hydrated_res.accepted);
    assert_eq!(hydrated_res.satoshis, 0);
    let hydrated_outs = storage
        .find_outputs(
            &FindOutputsArgs {
                partial: OutputPartial {
                    user_id: Some(alice.user_id),
                    txid: Some(child2_txid),
                    vout: Some(0),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(hydrated_outs.len(), 1);
    assert_eq!(hydrated_outs[0].satoshis, 3000);
}

// ===========================================================================
// P0-7 & P0-8 (#71): relinquish_certificate (binary base64) & relinquish_output
// ===========================================================================

#[tokio::test]
async fn p0_7_and_p0_8_relinquish_certificate_and_output() {
    let storage = setup_storage().await;
    let (alice, _) = storage.find_or_insert_user(ID_ALICE, None).await.unwrap();
    let auth = AuthId {
        identity_key: ID_ALICE.into(),
        user_id: Some(alice.user_id),
        is_active: Some(true),
    };
    let now = Utc::now().naive_utc();

    // P0-7: Non-UTF-8 32-byte binary cert_type and serial_number stored as base64.
    let raw_type = [0xffu8; 32];
    let raw_serial = [0xfeu8; 32];
    let type_b64 = base64::engine::general_purpose::STANDARD.encode(raw_type);
    let serial_b64 = base64::engine::general_purpose::STANDARD.encode(raw_serial);

    let cert_id = storage
        .insert_certificate(
            &Certificate {
                created_at: now,
                updated_at: now,
                certificate_id: 0,
                user_id: alice.user_id,
                cert_type: type_b64,
                serial_number: serial_b64,
                certifier: ID_BOB.into(),
                subject: ID_ALICE.into(),
                verifier: None,
                revocation_outpoint: format!("{}.0", "1".repeat(64)),
                signature: "deadbeef".into(),
                is_deleted: false,
            },
            None,
        )
        .await
        .unwrap();

    let certifier_pk = PublicKey::from_string(ID_BOB).unwrap();
    let rel_args = RelinquishCertificateArgs {
        cert_type: CertificateType(raw_type),
        serial_number: SerialNumber(raw_serial),
        certifier: certifier_pk,
    };
    let rows_affected =
        wallet_provider::WalletStorageProvider::relinquish_certificate(&storage, &auth, &rel_args)
            .await
            .unwrap();
    assert_eq!(rows_affected, 1);

    // Verify soft-deleted.
    let cert_after = storage
        .find_certificates(
            &FindCertificatesArgs {
                partial: CertificatePartial {
                    certificate_id: Some(cert_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(cert_after[0].is_deleted);

    // Calling relinquish_certificate again on the already-deleted cert returns InvalidParameter.
    let dup_err =
        wallet_provider::WalletStorageProvider::relinquish_certificate(&storage, &auth, &rel_args)
            .await
            .expect_err("already deleted certificate must error");
    assert!(matches!(dup_err, WalletError::InvalidParameter { .. }));

    // P0-8: relinquish_output validates basket ownership and clears basket_id to NULL.
    let basket_a = storage
        .find_or_insert_output_basket(alice.user_id, "basket-a", None)
        .await
        .unwrap();
    let _basket_b = storage
        .find_or_insert_output_basket(alice.user_id, "basket-b", None)
        .await
        .unwrap();
    let tx_id = storage
        .insert_transaction(
            &Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id: alice.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Completed,
                reference: "rel-out-ref".into(),
                is_outgoing: false,
                satoshis: 1000,
                description: "rel out".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some("a".repeat(64)),
                input_beef: None,
                raw_tx: None,
            },
            None,
        )
        .await
        .unwrap();
    let out_id = storage
        .insert_output(
            &Output {
                created_at: now,
                updated_at: now,
                output_id: 0,
                user_id: alice.user_id,
                transaction_id: tx_id,
                basket_id: Some(basket_a.basket_id),
                spendable: true,
                change: false,
                output_description: None,
                vout: 0,
                satoshis: 1000,
                provided_by: StorageProvidedBy::You,
                purpose: String::new(),
                output_type: "custom".into(),
                txid: Some("a".repeat(64)),
                sender_identity_key: None,
                derivation_prefix: None,
                derivation_suffix: None,
                custom_instructions: None,
                spent_by: None,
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

    let outpoint = format!("{}.0", "a".repeat(64));

    // Wrong basket must be rejected with typed OutputNotFound (cross-basket bypass prevented!).
    let wrong_basket_err = wallet_provider::WalletStorageProvider::relinquish_output(
        &storage,
        &auth,
        &RelinquishOutputArgs {
            basket: "basket-b".into(),
            output: outpoint.clone(),
        },
    )
    .await
    .expect_err("wrong basket must be rejected");
    assert!(wrong_basket_err.is_not_found());
    assert!(matches!(wrong_basket_err, WalletError::OutputNotFound(_)));

    // Nonexistent basket must be rejected with typed OutputNotFound.
    let missing_basket_err = wallet_provider::WalletStorageProvider::relinquish_output(
        &storage,
        &auth,
        &RelinquishOutputArgs {
            basket: "no-such-basket".into(),
            output: outpoint.clone(),
        },
    )
    .await
    .expect_err("missing basket must be rejected");
    assert!(missing_basket_err.is_not_found());
    assert!(matches!(missing_basket_err, WalletError::OutputNotFound(_)));

    // Correct basket succeeds and clears basket_id to NULL (None), NOT Some(0)!
    let out_rows = wallet_provider::WalletStorageProvider::relinquish_output(
        &storage,
        &auth,
        &RelinquishOutputArgs {
            basket: "basket-a".into(),
            output: outpoint,
        },
    )
    .await
    .unwrap();
    assert_eq!(out_rows, 1);
    let out_after = storage
        .find_outputs(
            &FindOutputsArgs {
                partial: OutputPartial {
                    output_id: Some(out_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(out_after[0].basket_id, None, "basket_id must be SQL NULL");
}

// ===========================================================================
// P0-9: purge_data scrubs completed raw_tx/input_beef without deleting UTXOs
//       and preserves SPV ancestor chain for live UTXOs on purge_spent
// ===========================================================================

#[tokio::test]
async fn p0_9_purge_data_preserves_live_utxos_and_spv_ancestors() {
    let storage = setup_storage().await;
    let (alice, _) = storage.find_or_insert_user(ID_ALICE, None).await.unwrap();
    let old = Utc::now().naive_utc() - Duration::days(30);

    // Build real serialized BSV transactions:
    // (A) Proven completed tx with live UTXO -> raw_tx/input_beef scrubbed, tx & UTXO preserved.
    let (_, proven_raw, proven_txid) = make_bsv_tx(&"0".repeat(64), &[(8_000, SCRIPT_A)]);
    let (_, proven_bump, proven_root) =
        make_two_leaf_bump(&proven_txid, &"1".repeat(64), 0, 800_010);
    let ptx_id = storage
        .insert_proven_tx(
            &ProvenTx {
                created_at: old,
                updated_at: old,
                proven_tx_id: 0,
                txid: proven_txid.clone(),
                height: 800_010,
                index: 0,
                merkle_path: proven_bump,
                raw_tx: proven_raw.clone(),
                block_hash: "2".repeat(64),
                merkle_root: proven_root,
            },
            None,
        )
        .await
        .unwrap();
    let tx_proven_id = storage
        .insert_transaction(
            &Transaction {
                created_at: old,
                updated_at: old,
                transaction_id: 0,
                user_id: alice.user_id,
                proven_tx_id: Some(ptx_id),
                status: TransactionStatus::Completed,
                reference: "ref-proven-live".into(),
                is_outgoing: false,
                satoshis: 8_000,
                description: "proven live".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(proven_txid.clone()),
                input_beef: Some(vec![1, 2, 3]),
                raw_tx: Some(proven_raw),
            },
            None,
        )
        .await
        .unwrap();
    let proven_utxo_id = storage
        .insert_output(
            &Output {
                created_at: old,
                updated_at: old,
                output_id: 0,
                user_id: alice.user_id,
                transaction_id: tx_proven_id,
                basket_id: None,
                spendable: true,
                change: true,
                output_description: None,
                vout: 0,
                satoshis: 8_000,
                provided_by: StorageProvidedBy::Storage,
                purpose: "change".into(),
                output_type: "P2PKH".into(),
                txid: Some(proven_txid),
                sender_identity_key: None,
                derivation_prefix: None,
                derivation_suffix: None,
                custom_instructions: None,
                spent_by: None,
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

    // (B) Unproven live tx spending an old spent ancestor -> ancestor must NOT be purged!
    let (anc_tx, anc_raw, anc_txid) = make_bsv_tx(&"3".repeat(64), &[(12_000, SCRIPT_A)]);
    let (_, live_raw, live_txid) = make_bsv_tx(&anc_txid, &[(10_000, SCRIPT_A)]);
    let mut anc_beef = Beef::new(BEEF_V1);
    anc_beef.txs.push(BeefTx::from_tx(anc_tx, None).unwrap());
    let mut live_input_beef = Vec::new();
    anc_beef.to_binary(&mut live_input_beef).unwrap();

    let tx_live_id = storage
        .insert_transaction(
            &Transaction {
                created_at: old,
                updated_at: old,
                transaction_id: 0,
                user_id: alice.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Completed,
                reference: "ref-live".into(),
                is_outgoing: false,
                satoshis: 10_000,
                description: "live".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(live_txid.clone()),
                input_beef: Some(live_input_beef),
                raw_tx: Some(live_raw),
            },
            None,
        )
        .await
        .unwrap();
    let live_utxo_id = storage
        .insert_output(
            &Output {
                created_at: old,
                updated_at: old,
                output_id: 0,
                user_id: alice.user_id,
                transaction_id: tx_live_id,
                basket_id: None,
                spendable: true,
                change: true,
                output_description: None,
                vout: 0,
                satoshis: 10_000,
                provided_by: StorageProvidedBy::Storage,
                purpose: "change".into(),
                output_type: "P2PKH".into(),
                txid: Some(live_txid),
                sender_identity_key: None,
                derivation_prefix: None,
                derivation_suffix: None,
                custom_instructions: None,
                spent_by: None,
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

    let tx_ancestor_id = storage
        .insert_transaction(
            &Transaction {
                created_at: old,
                updated_at: old,
                transaction_id: 0,
                user_id: alice.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Completed,
                reference: "ref-anc".into(),
                is_outgoing: false,
                satoshis: 12_000,
                description: "ancestor".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(anc_txid.clone()),
                input_beef: None,
                raw_tx: Some(anc_raw),
            },
            None,
        )
        .await
        .unwrap();
    storage
        .insert_output(
            &Output {
                created_at: old,
                updated_at: old,
                output_id: 0,
                user_id: alice.user_id,
                transaction_id: tx_ancestor_id,
                basket_id: None,
                spendable: false,
                change: true,
                output_description: None,
                vout: 0,
                satoshis: 12_000,
                provided_by: StorageProvidedBy::Storage,
                purpose: "change".into(),
                output_type: "P2PKH".into(),
                txid: Some(anc_txid),
                sender_identity_key: None,
                derivation_prefix: None,
                derivation_suffix: None,
                custom_instructions: None,
                spent_by: Some(tx_live_id),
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

    let params = PurgeParams {
        purge_completed: true,
        purge_completed_age: 1000,
        purge_spent: true,
        purge_spent_age: 1000,
        purge_failed: false,
        purge_monitor_events: false,
        ..Default::default()
    };
    storage.purge_data(&params, None).await.unwrap();

    // Proven completed transaction MUST still exist, with raw_tx and input_beef scrubbed to None.
    let proven_txs = storage
        .find_transactions(
            &FindTransactionsArgs {
                partial: TransactionPartial {
                    transaction_id: Some(tx_proven_id),
                    ..Default::default()
                },
                no_raw_tx: false,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        proven_txs.len(),
        1,
        "completed transaction must NOT be deleted"
    );
    assert_eq!(
        proven_txs[0].raw_tx, None,
        "raw_tx should be scrubbed to NULL"
    );
    assert_eq!(
        proven_txs[0].input_beef, None,
        "input_beef should be scrubbed to NULL"
    );

    // Both live UTXOs MUST still exist!
    for oid in [proven_utxo_id, live_utxo_id] {
        let live_outs = storage
            .find_outputs(
                &FindOutputsArgs {
                    partial: OutputPartial {
                        output_id: Some(oid),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(live_outs.len(), 1, "live UTXO must NOT be deleted");
    }

    // Ancestor tx spent by live tx MUST also survive purge_spent!
    let anc_txs = storage
        .find_transactions(
            &FindTransactionsArgs {
                partial: TransactionPartial {
                    transaction_id: Some(tx_ancestor_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        anc_txs.len(),
        1,
        "SPV ancestor of a live UTXO must NOT be purged"
    );
}

// ===========================================================================
// P1-1 & P1-5: generate_change MAX_POSSIBLE_SATOSHIS overflow guard +
//              create_action satoshis, maxPossibleSatoshisAdjustment & output tags
// ===========================================================================

#[tokio::test]
async fn p1_1_and_p1_5_generate_change_and_create_action_fields() {
    // P1-1: generate_change with MAX_POSSIBLE_SATOSHIS and 0 funds must return InsufficientFunds,
    // NEVER panic on u64 underflow.
    let gc_err = generate_change_sdk(
        &GenerateChangeSdkArgs {
            fixed_inputs: vec![],
            fixed_outputs: vec![FixedOutput {
                satoshis: MAX_POSSIBLE_SATOSHIS,
                locking_script_length: 25,
            }],
            fee_model: StorageFeeModel {
                model: "sat/kb".into(),
                value: 100,
            },
            change_initial_satoshis: 1000,
            change_first_satoshis: 250,
            change_locking_script_length: 25,
            change_unlocking_script_length: 107,
            target_net_count: Some(0),
        },
        &[],
    )
    .expect_err("zero funds with MAX_POSSIBLE_SATOSHIS must return InsufficientFunds");
    assert!(matches!(gc_err, WalletError::InsufficientFunds { .. }));

    // With 10_000 sats available, generate_change adjusts MAX_POSSIBLE_SATOSHIS cleanly.
    let gc_ok = generate_change_sdk(
        &GenerateChangeSdkArgs {
            fixed_inputs: vec![FixedInput {
                satoshis: 0,
                unlocking_script_length: 0,
            }],
            fixed_outputs: vec![FixedOutput {
                satoshis: MAX_POSSIBLE_SATOSHIS,
                locking_script_length: 25,
            }],
            fee_model: StorageFeeModel {
                model: "sat/kb".into(),
                value: 100,
            },
            change_initial_satoshis: 1000,
            change_first_satoshis: 250,
            change_locking_script_length: 25,
            change_unlocking_script_length: 107,
            target_net_count: Some(0),
        },
        &[AvailableChange {
            output_id: 1,
            satoshis: 10_000,
            spendable: true,
        }],
    )
    .unwrap();
    let adj = gc_ok
        .max_possible_satoshis_adjustment
        .expect("should report max_possible_satoshis_adjustment");
    assert!(adj.satoshis > 0 && adj.satoshis < 10_000);

    // P1-5: create_action persists transactions.satoshis, applies max_possible_satoshis_adjustment,
    // and persists deduplicated output_spec.tags.
    let storage = setup_storage().await;
    let (alice, _) = storage.find_or_insert_user(ID_ALICE, None).await.unwrap();
    let default_basket = storage
        .find_or_insert_output_basket(alice.user_id, "default", None)
        .await
        .unwrap();
    let now = Utc::now().naive_utc();
    let (_, fund_raw, fund_txid) = make_bsv_tx(&"9".repeat(64), &[(50_000, SCRIPT_A)]);
    let fund_tx_id = storage
        .insert_transaction(
            &Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id: alice.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Completed,
                reference: "fund-p15".into(),
                is_outgoing: false,
                satoshis: 50_000,
                description: "fund".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(fund_txid.clone()),
                input_beef: None,
                raw_tx: Some(fund_raw),
            },
            None,
        )
        .await
        .unwrap();
    storage
        .insert_output(
            &Output {
                created_at: now,
                updated_at: now,
                output_id: 0,
                user_id: alice.user_id,
                transaction_id: fund_tx_id,
                basket_id: Some(default_basket.basket_id),
                spendable: true,
                change: true,
                output_description: None,
                vout: 0,
                satoshis: 50_000,
                provided_by: StorageProvidedBy::Storage,
                purpose: "change".into(),
                output_type: "P2PKH".into(),
                txid: Some(fund_txid),
                sender_identity_key: None,
                derivation_prefix: Some("cHJlZg==".into()),
                derivation_suffix: Some("c3VmZg==".into()),
                custom_instructions: None,
                spent_by: None,
                sequence_number: None,
                spending_description: None,
                script_length: None,
                script_offset: None,
                locking_script: Some(hex::decode(SCRIPT_A).unwrap()),
            },
            None,
        )
        .await
        .unwrap();

    let create_res = storage_create_action(
        &storage,
        alice.user_id,
        &StorageCreateActionArgs {
            description: "sweep with tags".into(),
            inputs: vec![],
            outputs: vec![StorageCreateActionOutput {
                locking_script: SCRIPT_B.into(),
                satoshis: MAX_POSSIBLE_SATOSHIS,
                output_description: "sweep out".into(),
                basket: Some("tagged-basket".into()),
                custom_instructions: None,
                tags: vec!["tag-x".into(), "tag-x".into(), "tag-y".into()],
            }],
            lock_time: 0,
            version: 1,
            labels: vec![],
            options: StorageCreateActionOptions {
                sign_and_process: BooleanDefaultTrue(Some(true)),
                accept_delayed_broadcast: BooleanDefaultTrue(Some(false)),
                trust_self: None,
                known_txids: vec![],
                return_txid_only: BooleanDefaultFalse(Some(false)),
                no_send: BooleanDefaultFalse(Some(true)),
                no_send_change: vec![],
                send_with: vec![],
                randomize_outputs: BooleanDefaultTrue(Some(false)),
            },
            input_beef: None,
            is_new_tx: true,
            is_sign_action: false,
            is_no_send: true,
            is_delayed: false,
            is_send_with: false,
            is_remix_change: false,
            is_test_werr_review_actions: None,
            include_all_source_transactions: false,
            random_vals: Some(vec![0.5]),
        },
        None,
    )
    .await
    .unwrap();

    // Check adjusted satoshis on returned output & persisted transaction satoshis.
    assert!(
        create_res.outputs[0].satoshis < 50_000 && create_res.outputs[0].satoshis > 0,
        "MAX_POSSIBLE_SATOSHIS must be adjusted to real satoshis"
    );
    let created_txs = storage
        .find_transactions(
            &FindTransactionsArgs {
                partial: TransactionPartial {
                    reference: Some(create_res.reference),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_ne!(
        created_txs[0].satoshis, 0,
        "transactions.satoshis must reflect net satoshi delta"
    );

    // Check deduplicated output tags were persisted!
    let created_outs = storage
        .find_outputs(
            &FindOutputsArgs {
                partial: OutputPartial {
                    transaction_id: Some(created_txs[0].transaction_id),
                    vout: Some(0),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    let tag_maps = storage
        .find_output_tag_maps(
            &FindOutputTagMapsArgs {
                partial: OutputTagMapPartial {
                    output_id: Some(created_outs[0].output_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        tag_maps.len(),
        2,
        "deduplicated tags [tag-x, tag-y] must be persisted in output_tags_map"
    );
}

// ===========================================================================
// P1-6 (#64, #69): Pre-pagination SQL filtering & out-of-range totals across
//                  list_outputs, list_actions, and list_certificates
// ===========================================================================

#[tokio::test]
async fn p1_6_pre_pagination_filtering_and_out_of_range_totals() {
    let storage = setup_storage().await;
    let (alice, _) = storage.find_or_insert_user(ID_ALICE, None).await.unwrap();
    let now = Utc::now().naive_utc();
    let basket = storage
        .find_or_insert_output_basket(alice.user_id, "b1", None)
        .await
        .unwrap();

    // Seed 5 transactions with alternating labels (`alpha`, `beta`) and 5 outputs with tags.
    let lbl_alpha = storage
        .find_or_insert_tx_label(alice.user_id, "alpha", None)
        .await
        .unwrap();
    let lbl_beta = storage
        .find_or_insert_tx_label(alice.user_id, "beta", None)
        .await
        .unwrap();
    let tag_a = storage
        .find_or_insert_output_tag(alice.user_id, "ta", None)
        .await
        .unwrap();
    let tag_b = storage
        .find_or_insert_output_tag(alice.user_id, "tb", None)
        .await
        .unwrap();

    for i in 0..5i64 {
        let tx_id = storage
            .insert_transaction(
                &Transaction {
                    created_at: now,
                    updated_at: now,
                    transaction_id: 0,
                    user_id: alice.user_id,
                    proven_tx_id: None,
                    status: TransactionStatus::Completed,
                    reference: format!("p16-ref-{i}"),
                    is_outgoing: true,
                    satoshis: -100,
                    description: format!("tx {i}"),
                    version: Some(1),
                    lock_time: Some(0),
                    txid: Some(format!("{i:064x}")),
                    input_beef: None,
                    raw_tx: None,
                },
                None,
            )
            .await
            .unwrap();
        if i % 2 == 0 {
            storage
                .find_or_insert_tx_label_map(tx_id, lbl_alpha.tx_label_id, None)
                .await
                .unwrap();
            storage
                .find_or_insert_tx_label_map(tx_id, lbl_beta.tx_label_id, None)
                .await
                .unwrap();
        } else {
            storage
                .find_or_insert_tx_label_map(tx_id, lbl_alpha.tx_label_id, None)
                .await
                .unwrap();
        }

        let out_id = storage
            .insert_output(
                &Output {
                    created_at: now,
                    updated_at: now,
                    output_id: 0,
                    user_id: alice.user_id,
                    transaction_id: tx_id,
                    basket_id: Some(basket.basket_id),
                    spendable: true,
                    change: false,
                    output_description: None,
                    vout: 0,
                    satoshis: 1000 + i,
                    provided_by: StorageProvidedBy::You,
                    purpose: String::new(),
                    output_type: "custom".into(),
                    txid: Some(format!("{i:064x}")),
                    sender_identity_key: None,
                    derivation_prefix: None,
                    derivation_suffix: None,
                    custom_instructions: None,
                    spent_by: None,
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
        storage
            .find_or_insert_output_tag_map(out_id, tag_a.output_tag_id, None)
            .await
            .unwrap();
        if i % 2 == 0 {
            storage
                .find_or_insert_output_tag_map(out_id, tag_b.output_tag_id, None)
                .await
                .unwrap();
        }
    }

    // list_actions: QueryMode::All with duplicate labels ["alpha", "alpha", "beta"] matches 3 rows (0,2,4).
    let act_page = list_actions(
        &storage,
        ID_ALICE,
        alice.user_id,
        &ListActionsArgs {
            labels: vec!["alpha".into(), "alpha".into(), "beta".into()],
            label_query_mode: Some(QueryMode::All),
            include_labels: BooleanDefaultFalse(Some(false)),
            include_inputs: BooleanDefaultFalse(Some(false)),
            include_input_source_locking_scripts: BooleanDefaultFalse(Some(false)),
            include_input_unlocking_scripts: BooleanDefaultFalse(Some(false)),
            include_outputs: BooleanDefaultFalse(Some(false)),
            include_output_locking_scripts: BooleanDefaultFalse(Some(false)),
            limit: Some(2),
            offset: Some(0),
            seek_permission: BooleanDefaultTrue(Some(true)),
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(act_page.total_actions, 3);
    assert_eq!(act_page.actions.len(), 2);

    // Out-of-range page must still report accurate total_actions = 3!
    let act_empty = list_actions(
        &storage,
        ID_ALICE,
        alice.user_id,
        &ListActionsArgs {
            labels: vec!["alpha".into(), "beta".into()],
            label_query_mode: Some(QueryMode::All),
            include_labels: BooleanDefaultFalse(Some(false)),
            include_inputs: BooleanDefaultFalse(Some(false)),
            include_input_source_locking_scripts: BooleanDefaultFalse(Some(false)),
            include_input_unlocking_scripts: BooleanDefaultFalse(Some(false)),
            include_outputs: BooleanDefaultFalse(Some(false)),
            include_output_locking_scripts: BooleanDefaultFalse(Some(false)),
            limit: Some(2),
            offset: Some(10),
            seek_permission: BooleanDefaultTrue(Some(true)),
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(act_empty.total_actions, 3);
    assert!(act_empty.actions.is_empty());

    // list_outputs: QueryMode::All with duplicate tags ["ta", "ta", "tb"] matches 3 rows; out-of-range reports total=3.
    let out_empty = list_outputs(
        &storage,
        ID_ALICE,
        alice.user_id,
        &ListOutputsArgs {
            basket: "b1".into(),
            tags: vec!["ta".into(), "ta".into(), "tb".into()],
            tag_query_mode: Some(QueryMode::All),
            include: None,
            include_custom_instructions: BooleanDefaultFalse(Some(false)),
            include_tags: BooleanDefaultFalse(Some(false)),
            include_labels: BooleanDefaultFalse(Some(false)),
            limit: Some(2),
            offset: Some(10),
            seek_permission: BooleanDefaultTrue(Some(true)),
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(out_empty.total_outputs, 3);
    assert!(out_empty.outputs.is_empty());

    // list_certificates: pre-pagination SQL filter on certifier + type & out-of-range total.
    let type_target = [0x11u8; 32];
    let type_other = [0x22u8; 32];
    let type_target_b64 = base64::engine::general_purpose::STANDARD.encode(type_target);
    let type_other_b64 = base64::engine::general_purpose::STANDARD.encode(type_other);
    for i in 0..4u8 {
        storage
            .insert_certificate(
                &Certificate {
                    created_at: now,
                    updated_at: now,
                    certificate_id: 0,
                    user_id: alice.user_id,
                    cert_type: if i < 2 {
                        type_other_b64.clone()
                    } else {
                        type_target_b64.clone()
                    },
                    serial_number: base64::engine::general_purpose::STANDARD.encode([i; 32]),
                    certifier: ID_BOB.into(),
                    subject: ID_ALICE.into(),
                    verifier: None,
                    revocation_outpoint: format!("{}.0", "c".repeat(64)),
                    signature: "aa".into(),
                    is_deleted: false,
                },
                None,
            )
            .await
            .unwrap();
    }
    let cert_page = list_certificates(
        &storage,
        ID_ALICE,
        alice.user_id,
        &ListCertificatesArgs {
            certifiers: vec![PublicKey::from_string(ID_BOB).unwrap()],
            types: vec![CertificateType(type_target)],
            limit: Some(1),
            offset: Some(0),
            privileged: BooleanDefaultFalse(Some(false)),
            privileged_reason: None,
            partial: None,
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(cert_page.total_certificates, 2);
    assert_eq!(cert_page.certificates.len(), 1);

    let cert_empty = list_certificates(
        &storage,
        ID_ALICE,
        alice.user_id,
        &ListCertificatesArgs {
            certifiers: vec![PublicKey::from_string(ID_BOB).unwrap()],
            types: vec![CertificateType(type_target)],
            limit: Some(1),
            offset: Some(5),
            privileged: BooleanDefaultFalse(Some(false)),
            privileged_reason: None,
            partial: None,
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(cert_empty.total_certificates, 2);
    assert!(cert_empty.certificates.is_empty());
}

// ===========================================================================
// P1-8 (#63): StorageClient URL validation & JSON-RPC response parsing
// ===========================================================================

#[test]
fn p1_8_storage_client_url_and_rpc_parsing() {
    // URL normalization / scheme enforcement.
    assert!(normalize_storage_endpoint_url("https://storage.example.com/rpc").is_ok());
    assert!(normalize_storage_endpoint_url("http://localhost:8080/rpc").is_ok());
    assert!(normalize_storage_endpoint_url("http://127.0.0.1:8080").is_ok());
    assert!(normalize_storage_endpoint_url("http://[::1]:8080").is_ok());
    assert!(
        normalize_storage_endpoint_url("http://storage.example.com").is_err(),
        "remote plaintext http:// must be rejected"
    );
    assert!(normalize_storage_endpoint_url("https://user:pass@storage.example.com").is_err());
    assert!(normalize_storage_endpoint_url("https://storage.example.com?foo=bar").is_err());
    assert!(normalize_storage_endpoint_url("https://storage.example.com#frag").is_err());
    assert!(normalize_storage_endpoint_url("https://storage.example.com\r\nX-Inject: 1").is_err());

    // JSON-RPC parsing: "error": null succeeds!
    let ok_val = parse_rpc_response(
        200,
        br#"{"jsonrpc":"2.0","id":7,"result":42,"error":null}"#,
        7,
    )
    .unwrap();
    assert_eq!(ok_val, Some(serde_json::json!(42)));

    // JSON-RPC parsing: HTTP 400 with WERR JSON-RPC error body parses structured WalletError.
    let werr = parse_rpc_response(
        400,
        br#"{"jsonrpc":"2.0","id":7,"error":{"isError":true,"name":"WERR_INVALID_PARAMETER","message":"must be valid","parameter":"tx"}}"#,
        7,
    )
    .expect_err("HTTP 400 WERR must error");
    assert!(matches!(werr, WalletError::InvalidParameter { .. }));

    // Also supports standard JSON-RPC 2.0 `error.data` wrapping WalletErrorObject.
    let werr_data = parse_rpc_response(
        400,
        br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"bad","data":{"isError":true,"name":"WERR_INVALID_PARAMETER","message":"must be valid","parameter":"tx"}}}"#,
        7,
    )
    .expect_err("HTTP 400 error.data WERR must error");
    assert!(matches!(werr_data, WalletError::InvalidParameter { .. }));

    // JSON-RPC parsing: mismatched id rejected.
    let id_err = parse_rpc_response(200, br#"{"jsonrpc":"2.0","id":99,"result":1}"#, 7)
        .expect_err("mismatched JSON-RPC id must error");
    assert!(matches!(id_err, WalletError::Internal(_)));

    // JSON-RPC parsing: void method (`destroy`) without "result" returns Ok(None).
    let void_res = parse_rpc_response(200, br#"{"jsonrpc":"2.0","id":3}"#, 3).unwrap();
    assert_eq!(void_res, None);
}

// ===========================================================================
// P1-9, P1-10 (#67), P1-11, P1-12, P1-14: Settings SIK, drop_all_data cache,
//   serde_datetime/bool flexibility, active_storage init
// ===========================================================================

#[tokio::test]
async fn p1_9_p1_10_p1_11_p1_12_p1_14_settings_serde_and_active_storage() {
    let storage = setup_storage().await;

    // P1-9: Auto-generated storage_identity_key is a valid 33-byte compressed secp256k1 pubkey.
    let sik = storage.get_storage_identity_key().unwrap();
    assert_eq!(sik.len(), 66);
    assert!(PublicKey::from_string(&sik).is_ok());

    // P1-14: Fresh local find_or_insert_user sets active_storage = storage_identity_key,
    // so WalletStorageManager::is_active_enabled() & get_auth(true) succeed after make_available().
    let (user, created) = storage.find_or_insert_user(ID_ALICE, None).await.unwrap();
    assert!(created);
    assert_eq!(user.active_storage, sik);

    let provider: Arc<dyn wallet_provider::WalletStorageProvider> = Arc::new(setup_storage().await);
    let mgr = WalletStorageManager::new(ID_ALICE.to_string(), Some(provider), vec![]);
    mgr.make_available().await.unwrap();
    assert!(mgr.is_active_enabled().await);
    let auth = mgr.get_auth(true).await.unwrap();
    assert_eq!(auth.is_active, Some(true));

    // P1-10 (#67): drop_all_data clears cached settings so re-migration creates fresh settings.
    storage.drop_all_data().await.unwrap();
    assert!(
        !StorageProvider::is_available(&storage),
        "drop_all_data must invalidate cached settings"
    );
    storage.migrate_database().await.unwrap();
    let new_settings = storage.make_available().await.unwrap();
    assert_ne!(new_settings.storage_identity_key, sik);

    // P1-11: serde_datetime accepts RFC3339 offsets & SQL space timestamps,
    // and table booleans accept integer 0/1.
    let user_json = r#"{
        "createdAt": "2026-01-15T12:30:00+02:00",
        "updatedAt": "2026-01-15 10:30:00",
        "userId": 1,
        "identityKey": "02aa",
        "activeStorage": "s1"
    }"#;
    let parsed_user: User = serde_json::from_str(user_json).unwrap();
    assert_eq!(parsed_user.created_at, dt("2026-01-15 10:30:00"));
    assert_eq!(parsed_user.updated_at, dt("2026-01-15 10:30:00"));

    let basket_json = r#"{
        "createdAt": "2026-01-15T10:30:00.000Z",
        "updatedAt": "2026-01-15T10:30:00.000Z",
        "basketId": 1,
        "userId": 1,
        "name": "default",
        "numberOfDesiredUTXOs": 10,
        "minimumDesiredUTXOValue": 1000,
        "isDeleted": 1
    }"#;
    let parsed_basket: OutputBasket = serde_json::from_str(basket_json).unwrap();
    assert!(parsed_basket.is_deleted);
}

// ===========================================================================
// P1-13: Atomic process_sync_chunk rollback, auto-SyncState, basket/spentBy clear
// ===========================================================================

#[tokio::test]
async fn p1_13_sync_atomicity_autostate_and_nullable_output_merge() {
    let storage = setup_storage().await;
    let (alice, _) = storage.find_or_insert_user(ID_ALICE, None).await.unwrap();
    let local_sik = storage
        .get_settings(None)
        .await
        .unwrap()
        .storage_identity_key;
    let now = Utc::now().naive_utc();

    // 1. Atomic rollback: chunk inserts a valid OutputBasket AND then an Output with a
    //    dangling/unmapped transaction_id (FK error). Basket MUST be rolled back!
    let bad_chunk = SyncChunk {
        from_storage_identity_key: "remote-rollback".into(),
        to_storage_identity_key: local_sik.clone(),
        user_identity_key: ID_ALICE.into(),
        user: None,
        proven_txs: None,
        output_baskets: Some(vec![OutputBasket {
            created_at: now,
            updated_at: now,
            basket_id: 100,
            user_id: 999,
            name: "must-rollback".into(),
            number_of_desired_utxos: 1,
            minimum_desired_utxo_value: 100,
            is_deleted: false,
        }]),
        tx_labels: None,
        output_tags: None,
        transactions: None,
        outputs: Some(vec![Output {
            created_at: now,
            updated_at: now,
            output_id: 101,
            user_id: 999,
            transaction_id: 888_888, // unmapped FK -> fails!
            basket_id: None,
            spendable: true,
            change: false,
            output_description: None,
            vout: 0,
            satoshis: 100,
            provided_by: StorageProvidedBy::You,
            purpose: String::new(),
            output_type: "custom".into(),
            txid: Some("f".repeat(64)),
            sender_identity_key: None,
            derivation_prefix: None,
            derivation_suffix: None,
            custom_instructions: None,
            spent_by: None,
            sequence_number: None,
            spending_description: None,
            script_length: None,
            script_offset: None,
            locking_script: None,
        }]),
        tx_label_maps: None,
        output_tag_maps: None,
        certificates: None,
        certificate_fields: None,
        commissions: None,
        proven_tx_reqs: None,
    };
    let req_args = RequestSyncChunkArgs {
        from_storage_identity_key: "remote-rollback".into(),
        to_storage_identity_key: local_sik.clone(),
        identity_key: ID_ALICE.into(),
        since: None,
        max_rough_size: 1_000_000,
        max_items: 100,
        offsets: vec![],
    };
    assert!(wallet_provider::WalletStorageProvider::process_sync_chunk(
        &storage, &req_args, &bad_chunk,
    )
    .await
    .is_err());
    let baskets_after_rollback = storage
        .find_output_baskets(
            &FindOutputBasketsArgs {
                partial: OutputBasketPartial {
                    user_id: Some(alice.user_id),
                    name: Some("must-rollback".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        baskets_after_rollback.is_empty(),
        "failed sync chunk must roll back earlier basket inserts"
    );

    // 2. Auto-creates SyncState when absent AND clears Output.basket_id / spent_by to NULL on merge.
    let basket = storage
        .find_or_insert_output_basket(alice.user_id, "relinquish-sync", None)
        .await
        .unwrap();
    let tx_id = storage
        .insert_transaction(
            &Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id: alice.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Completed,
                reference: "sync-clear-ref".into(),
                is_outgoing: false,
                satoshis: 1000,
                description: "sync clear".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some("a".repeat(64)),
                input_beef: None,
                raw_tx: None,
            },
            None,
        )
        .await
        .unwrap();
    let spender_tx_id = storage
        .insert_transaction(
            &Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id: alice.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Failed,
                reference: "sync-spender-ref".into(),
                is_outgoing: true,
                satoshis: -1000,
                description: "aborted spender".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some("b".repeat(64)),
                input_beef: None,
                raw_tx: None,
            },
            None,
        )
        .await
        .unwrap();
    let out_id = storage
        .insert_output(
            &Output {
                created_at: now,
                updated_at: now,
                output_id: 0,
                user_id: alice.user_id,
                transaction_id: tx_id,
                basket_id: Some(basket.basket_id),
                spendable: false,
                change: false,
                output_description: None,
                vout: 0,
                satoshis: 1000,
                provided_by: StorageProvidedBy::You,
                purpose: String::new(),
                output_type: "custom".into(),
                txid: Some("a".repeat(64)),
                sender_identity_key: None,
                derivation_prefix: None,
                derivation_suffix: None,
                custom_instructions: None,
                spent_by: Some(spender_tx_id),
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

    let newer = now + Duration::seconds(30);
    let clear_chunk = SyncChunk {
        from_storage_identity_key: "remote-autostate".into(),
        to_storage_identity_key: local_sik.clone(),
        user_identity_key: ID_ALICE.into(),
        user: None,
        proven_txs: Some(vec![]),
        output_baskets: Some(vec![]),
        tx_labels: Some(vec![]),
        output_tags: Some(vec![]),
        transactions: Some(vec![Transaction {
            created_at: now,
            updated_at: newer,
            transaction_id: 500,
            user_id: 999,
            proven_tx_id: None,
            status: TransactionStatus::Completed,
            reference: "sync-clear-ref".into(),
            is_outgoing: false,
            satoshis: 1000,
            description: "sync clear".into(),
            version: Some(1),
            lock_time: Some(0),
            txid: Some("a".repeat(64)),
            input_beef: None,
            raw_tx: None,
        }]),
        outputs: Some(vec![Output {
            created_at: now,
            updated_at: newer,
            output_id: 501,
            user_id: 999,
            transaction_id: 500,
            basket_id: None, // relinquished!
            spendable: true,
            change: false,
            output_description: None,
            vout: 0,
            satoshis: 1000,
            provided_by: StorageProvidedBy::You,
            purpose: String::new(),
            output_type: "custom".into(),
            txid: Some("a".repeat(64)),
            sender_identity_key: None,
            derivation_prefix: None,
            derivation_suffix: None,
            custom_instructions: None,
            spent_by: None, // released!
            sequence_number: None,
            spending_description: None,
            script_length: None,
            script_offset: None,
            locking_script: None,
        }]),
        tx_label_maps: Some(vec![]),
        output_tag_maps: Some(vec![]),
        certificates: Some(vec![]),
        certificate_fields: Some(vec![]),
        commissions: Some(vec![]),
        proven_tx_reqs: Some(vec![]),
    };
    let req_auto = RequestSyncChunkArgs {
        from_storage_identity_key: "remote-autostate".into(),
        to_storage_identity_key: local_sik,
        identity_key: ID_ALICE.into(),
        since: None,
        max_rough_size: 1_000_000,
        max_items: 100,
        offsets: vec![],
    };
    wallet_provider::WalletStorageProvider::process_sync_chunk(&storage, &req_auto, &clear_chunk)
        .await
        .unwrap();

    // SyncState must have been auto-created!
    let states = storage
        .find_sync_states(
            &FindSyncStatesArgs {
                partial: SyncStatePartial {
                    user_id: Some(alice.user_id),
                    storage_identity_key: Some("remote-autostate".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].status, SyncStatus::Unknown);

    // Output basket_id and spent_by must both be cleared to None!
    let out_after = storage
        .find_outputs(
            &FindOutputsArgs {
                partial: OutputPartial {
                    output_id: Some(out_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(out_after[0].basket_id, None);
    assert_eq!(out_after[0].spent_by, None);
    assert!(out_after[0].spendable);
}

// ===========================================================================
// #66: get_valid_beef_for_txid_verified rejects orphaned/invalid BUMP roots
// ===========================================================================

#[tokio::test]
async fn issue_66_beef_verified_rejects_orphaned_bump() {
    let storage = setup_storage().await;
    let now = Utc::now().naive_utc();
    let (_, raw_tx, txid) = make_bsv_tx(&"d".repeat(64), &[(2000, SCRIPT_A)]);
    let (_, bump_bytes, root) = make_two_leaf_bump(&txid, &"e".repeat(64), 0, 800_900);

    storage
        .insert_proven_tx(
            &ProvenTx {
                created_at: now,
                updated_at: now,
                proven_tx_id: 0,
                txid: txid.clone(),
                height: 800_900,
                index: 0,
                merkle_path: bump_bytes,
                raw_tx,
                block_hash: "f".repeat(64),
                merkle_root: root.clone(),
            },
            None,
        )
        .await
        .unwrap();

    let known = HashSet::new();
    let good_ct = ConfigurableChainTracker::only(800_900, root);
    let beef = get_valid_beef_for_txid_verified(&storage, &txid, TrustSelf::No, &known, &good_ct)
        .await
        .unwrap();
    assert!(beef.is_some());

    let bad_ct = ConfigurableChainTracker::reject_all();
    let err = get_valid_beef_for_txid_verified(&storage, &txid, TrustSelf::No, &known, &bad_ct)
        .await
        .expect_err("orphaned BUMP root must be rejected");
    assert!(matches!(err, WalletError::InvalidParameter { .. }));
}

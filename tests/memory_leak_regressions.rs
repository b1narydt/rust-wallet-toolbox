//! Regression tests for memory leaks, `Arc` cycles, zombie Tokio tasks,
//! Chaintracks SQLite `destroy()` data-preservation, SQL gaps-and-islands,
//! packed bulk headers, pool bounds, sync-transfer round-trip, and
//! cycle-breaking teardown (F-01 through F-13).

mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bsv::primitives::private_key::PrivateKey;
use bsv::wallet::interfaces::{
    AbortActionArgs, AbortActionResult, ListActionsArgs, ListActionsResult, ListCertificatesArgs,
    ListCertificatesResult, ListOutputsArgs, ListOutputsResult, RelinquishCertificateArgs,
    RelinquishOutputArgs,
};
use bsv::wallet::proto_wallet::ProtoWallet;

use bsv_wallet_toolbox::chaintracks::{
    BlockHeader, Chaintracks, ChaintracksClient, ChaintracksManagement, ChaintracksOptions,
    ChaintracksStorage, ChaintracksStorageIngest, ChaintracksStorageQuery, HeightRange,
    LiveBlockHeader, MemoryStorage, SqliteStorage,
};
use bsv_wallet_toolbox::error::{WalletError, WalletResult};
use bsv_wallet_toolbox::monitor::Monitor;
use bsv_wallet_toolbox::services::traits::WalletServices;
use bsv_wallet_toolbox::storage::action_types::{
    StorageCreateActionArgs, StorageCreateActionResult, StorageInternalizeActionArgs,
    StorageInternalizeActionResult, StorageProcessActionArgs, StorageProcessActionResult,
};
use bsv_wallet_toolbox::storage::find_args::{
    FindCertificatesArgs, FindOutputBasketsArgs, FindOutputsArgs, FindProvenTxReqsArgs,
};
use bsv_wallet_toolbox::storage::manager::WalletStorageManager;
use bsv_wallet_toolbox::storage::remoting::sync_transfer::{
    decode_sync_transfer, encode_sync_transfer, SyncTransferValue,
};
use bsv_wallet_toolbox::storage::remoting::{StorageClient, StorageClientOptions, WalletArc};
use bsv_wallet_toolbox::storage::sync::request_args::RequestSyncChunkArgs;
use bsv_wallet_toolbox::storage::sync::{ProcessSyncChunkResult, SyncChunk};
use bsv_wallet_toolbox::storage::traits::WalletStorageProvider;
use bsv_wallet_toolbox::storage::StorageConfig;
use bsv_wallet_toolbox::tables::{
    Certificate, Output, OutputBasket, ProvenTxReq, Settings, SyncState, User,
};
use bsv_wallet_toolbox::types::Chain;
use bsv_wallet_toolbox::wallet::setup::WalletBuilder;
use bsv_wallet_toolbox::wallet::types::{AdminStatsResult, AuthId};

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let wal = PathBuf::from(format!("{}-wal", self.0.display()));
        let shm = PathBuf::from(format!("{}-shm", self.0.display()));
        let _ = std::fs::remove_file(wal);
        let _ = std::fs::remove_file(shm);
    }
}

fn make_canonical_header(height: u32, prev_hash: &str) -> BlockHeader {
    BlockHeader {
        version: 1,
        previous_hash: prev_hash.to_string(),
        merkle_root: format!("{:064x}", height.wrapping_add(1000)),
        time: 1_700_000_000 + height * 600,
        bits: 0x1d00ffff,
        nonce: height,
        height,
        hash: format!("{:064x}", height.wrapping_add(1)),
    }
}

fn make_live_header(height: u32, prev_hash: &str) -> LiveBlockHeader {
    let h = make_canonical_header(height, prev_hash);
    LiveBlockHeader {
        version: h.version,
        previous_hash: h.previous_hash,
        merkle_root: h.merkle_root,
        time: h.time,
        bits: h.bits,
        nonce: h.nonce,
        height: h.height,
        hash: h.hash,
        header_id: None,
        previous_header_id: None,
        chain_work: "00".repeat(32),
        is_chain_tip: true,
        is_active: true,
    }
}

// ============================================================================
// F-01: Monitor + Wallet destroy() stops tasks and drops cleanly (Weak == 0)
// ============================================================================

#[tokio::test]
async fn f01_monitor_explicit_destroy_and_implicit_drop_release_all_arcs() {
    let setup = common::create_test_wallet().await;
    let services: Arc<dyn WalletServices> = Arc::new(common::MockWalletServices);

    // 1. Explicit start_tasks() -> destroy() -> drop.
    let monitor = Arc::new(
        Monitor::builder()
            .chain(Chain::Test)
            .storage(setup.storage.clone())
            .services(services.clone())
            .build()
            .expect("build monitor"),
    );
    let weak = Arc::downgrade(&monitor);
    monitor.start_tasks().expect("start tasks");
    tokio::time::sleep(Duration::from_millis(30)).await;

    monitor.destroy().await;
    drop(monitor);
    assert_eq!(
        weak.strong_count(),
        0,
        "Monitor must not leak strong Arcs after destroy()"
    );

    // 2. Implicit Drop without calling destroy() must still abort task & drop.
    let monitor2 = Arc::new(
        Monitor::builder()
            .chain(Chain::Test)
            .storage(setup.storage.clone())
            .services(services)
            .build()
            .expect("build monitor2"),
    );
    let weak2 = Arc::downgrade(&monitor2);
    monitor2.start_tasks().expect("start tasks 2");
    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(monitor2);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        weak2.strong_count(),
        0,
        "Monitor Drop must abort background task and release all Arcs"
    );

    setup.wallet.destroy().await.expect("destroy wallet");
}

#[tokio::test]
async fn f01_wallet_with_monitor_destroys_cleanly() {
    let root_key = common::random_root_key();
    let setup = WalletBuilder::new()
        .chain(Chain::Test)
        .root_key(root_key)
        .with_sqlite_memory()
        .with_services(Arc::new(common::MockWalletServices))
        .build()
        .await
        .expect("build wallet with monitor");

    assert!(
        setup.monitor.is_some(),
        "default WalletBuilder with services should start a Monitor"
    );
    let monitor_weak = Arc::downgrade(setup.monitor.as_ref().unwrap());
    let wallet = setup.wallet;
    drop(setup.monitor);

    wallet.destroy().await.expect("wallet destroy");
    drop(wallet);
    assert_eq!(
        monitor_weak.strong_count(),
        0,
        "Wallet::destroy() must tear down and release its Monitor"
    );
}

// ============================================================================
// F-02: Chaintracks SqliteStorage::destroy() MUST NOT wipe persisted headers
// ============================================================================

#[tokio::test]
async fn f02_chaintracks_sqlite_destroy_preserves_persisted_headers_and_gaps_and_islands() {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "wt_chaintracks_destroy_preserve_{}_{}.sqlite",
        std::process::id(),
        id
    ));
    let _guard = TempFileGuard(path.clone());
    let db_url = format!("sqlite://{}", path.display());

    // 1. Open file-backed SQLite storage, insert bulk islands + live headers, then destroy().
    {
        let storage = SqliteStorage::new(&db_url, Chain::Test)
            .await
            .expect("open sqlite storage");
        storage.migrate_latest().await.expect("migrate_latest");
        storage.make_available().await.expect("make_available");

        // Insert 3 non-contiguous bulk islands: 0..=4, 10..=12, 50..=50.
        let mut bulk_headers = Vec::new();
        for h in 0..=4u32 {
            let prev = if h == 0 {
                "00".repeat(32)
            } else {
                format!("{h:064x}")
            };
            bulk_headers.push(make_canonical_header(h, &prev));
        }
        for h in 10..=12u32 {
            bulk_headers.push(make_canonical_header(h, &"00".repeat(32)));
        }
        bulk_headers.push(make_canonical_header(50, &"00".repeat(32)));

        let inserted = storage
            .insert_bulk_headers_batch(&bulk_headers)
            .await
            .expect("batch insert bulk headers");
        assert_eq!(inserted, 9);

        // Insert a live header at height 51.
        storage
            .insert_header(make_live_header(51, &bulk_headers.last().unwrap().hash))
            .await
            .expect("insert live header");

        // Verify SQL gaps-and-islands query returns exact islands.
        let ranges = storage
            .get_available_height_ranges()
            .await
            .expect("get_available_height_ranges");
        assert_eq!(
            ranges,
            vec![
                HeightRange::new(0, 4),
                HeightRange::new(10, 12),
                HeightRange::new(50, 50),
            ]
        );

        // Critical F-02 assertion: destroy() closes the pool WITHOUT dropping data!
        storage.destroy().await.expect("destroy sqlite storage");
        assert!(!storage.is_available().await);
    }

    // 2. Reopen the SAME SQLite file and verify every persisted header survived!
    {
        let reopened = SqliteStorage::new(&db_url, Chain::Test)
            .await
            .expect("reopen sqlite storage");
        reopened
            .make_available()
            .await
            .expect("make_available reopened");

        let ranges = reopened
            .get_available_height_ranges()
            .await
            .expect("ranges after reopen");
        assert_eq!(
            ranges,
            vec![
                HeightRange::new(0, 4),
                HeightRange::new(10, 12),
                HeightRange::new(50, 50),
            ],
            "bulk headers MUST survive SqliteStorage::destroy()"
        );

        let h50 = reopened
            .find_header_for_height(50)
            .await
            .expect("find h50")
            .expect("height 50 persisted");
        assert_eq!(h50.height, 50);

        let h51 = reopened
            .find_header_for_height(51)
            .await
            .expect("find h51")
            .expect("live height 51 persisted");
        assert_eq!(h51.height, 51);

        reopened.destroy().await.expect("destroy reopened");
    }
}

// ============================================================================
// F-02 & F-04: Chaintracks destroy() breaks subscriber Arc cycles & works readonly
// ============================================================================

#[tokio::test]
async fn f02_chaintracks_destroy_breaks_subscriber_arc_cycle_and_allows_readonly() {
    let storage = MemoryStorage::new(Chain::Test);
    let ct = Arc::new(Chaintracks::new(
        ChaintracksOptions::default_testnet(),
        Box::new(storage),
    ));
    let weak = Arc::downgrade(&ct);

    // Deliberately create an Arc cycle by capturing `Arc<Chaintracks>` inside a subscriber.
    let ct_captured = Arc::clone(&ct);
    let _sub_id = ct
        .subscribe_headers(Box::new(move |_hdr| {
            let _keep_alive = &ct_captured;
        }))
        .await
        .expect("subscribe headers");

    assert!(
        weak.strong_count() >= 2,
        "subscriber closure must hold strong Arc creating a cycle"
    );

    ct.start_listening().await.expect("start listening");
    ct.destroy().await.expect("destroy breaks cycle");
    drop(ct);
    assert_eq!(
        weak.strong_count(),
        0,
        "Chaintracks::destroy() must clear subscribers and break Arc cycles"
    );

    // Readonly mode must STILL permit destroy() to clean up resources.
    let mut ro_opts = ChaintracksOptions::default_testnet();
    ro_opts.readonly = true;
    let ro_ct = Arc::new(Chaintracks::new(
        ro_opts,
        Box::new(MemoryStorage::new(Chain::Test)),
    ));
    ro_ct
        .destroy()
        .await
        .expect("destroy() must succeed even in readonly mode");
}

#[tokio::test]
async fn f04_memory_storage_packed_bulk_headers_roundtrip_and_islands() {
    let storage = MemoryStorage::new(Chain::Test);
    storage.make_available().await.expect("make_available");

    let mut batch = Vec::new();
    for h in 0..50u32 {
        let prev = if h == 0 {
            "00".repeat(32)
        } else {
            format!("{h:064x}")
        };
        batch.push(make_canonical_header(h, &prev));
    }
    for h in 100..110u32 {
        batch.push(make_canonical_header(h, &"00".repeat(32)));
    }

    let inserted = storage
        .insert_bulk_headers_batch(&batch)
        .await
        .expect("batch insert");
    assert_eq!(inserted, 60);

    // Verify exact round-trip by height and by block hash.
    for expected in [&batch[0], &batch[25], &batch[49], &batch[55]] {
        let by_height = storage
            .find_header_for_height(expected.height)
            .await
            .expect("by height")
            .expect("header present");
        assert_eq!(by_height, *expected);

        let by_hash = storage
            .find_header_for_block_hash(&expected.hash)
            .await
            .expect("by hash")
            .expect("header by hash");
        assert_eq!(by_hash, *expected);
    }

    let ranges = storage.get_available_height_ranges().await.expect("ranges");
    assert_eq!(
        ranges,
        vec![HeightRange::new(0, 49), HeightRange::new(100, 109)]
    );
}

// ============================================================================
// F-05: StorageConfig tuned pool bounds & statement cache capacity
// ============================================================================

#[test]
fn f05_storage_config_defaults_are_memory_bounded() {
    let cfg = StorageConfig::default();
    assert_eq!(cfg.sqlite_read_connections, 4);
    assert_eq!(cfg.min_connections, 1);
    assert_eq!(cfg.max_connections, 25);
    assert_eq!(cfg.idle_timeout, Duration::from_secs(120));
    assert_eq!(cfg.max_lifetime, Some(Duration::from_secs(1800)));
    assert_eq!(cfg.statement_cache_capacity, 128);
}

// ============================================================================
// F-08: sync_transfer zero-copy encode & low-peak decode round-trip
// ============================================================================

#[test]
fn f08_sync_transfer_encode_decode_large_binary_roundtrip() {
    let original = SyncTransferValue::Array(vec![
        SyncTransferValue::String("aa".repeat(32)),
        SyncTransferValue::Bytes(vec![0x42; 2 * 1024 * 1024]),
        SyncTransferValue::Array(vec![
            SyncTransferValue::Bytes(vec![0x11; 512 * 1024]),
            SyncTransferValue::Bytes(vec![0x22; 512 * 1024]),
        ]),
    ]);

    let encoded = encode_sync_transfer(&original).expect("encode");
    let decoded = decode_sync_transfer(&encoded).expect("decode");
    assert_eq!(decoded, original);
}

// ============================================================================
// F-11: StorageClient::destroy() drops AuthFetch even on RPC failure &
//       WalletStorageManager::destroy() destroys all stores without short-circuit
// ============================================================================

#[tokio::test]
async fn f11_storage_client_destroy_drops_auth_fetch_even_when_rpc_fails() {
    let key = PrivateKey::from_random().expect("key");
    let proto = ProtoWallet::new(key);
    let wallet_arc = WalletArc::new(proto);

    // Point to a closed loopback port with a very short timeout so the remote
    // `destroy` RPC fails immediately.
    let client = StorageClient::try_new_with_options(
        wallet_arc,
        "http://127.0.0.1:1",
        StorageClientOptions {
            request_timeout: Duration::from_millis(200),
            ..Default::default()
        },
    )
    .expect("construct client");

    // Remote RPC fails (connection refused), yet local auth_fetch MUST be dropped!
    let res = client.destroy().await;
    assert!(res.is_err(), "expected remote destroy RPC to fail");
    assert!(!client.is_available());

    // Subsequent call must immediately reject with "StorageClient has been destroyed"
    // rather than attempting network I/O.
    let err = client
        .make_available()
        .await
        .expect_err("destroyed client must reject further calls");
    assert!(
        err.to_string().contains("destroyed"),
        "unexpected error after destroy: {err}"
    );
}

struct MockDestroyStore {
    fail_destroy: bool,
    destroyed: Arc<AtomicBool>,
}

#[async_trait]
impl WalletStorageProvider for MockDestroyStore {
    fn is_storage_provider(&self) -> bool {
        true
    }
    fn is_available(&self) -> bool {
        true
    }
    async fn get_settings(&self) -> WalletResult<Settings> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn make_available(&self) -> WalletResult<Settings> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn migrate(&self, _: &str, _: &str) -> WalletResult<String> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn destroy(&self) -> WalletResult<()> {
        self.destroyed.store(true, Ordering::SeqCst);
        if self.fail_destroy {
            Err(WalletError::Internal(
                "simulated destroy failure".to_string(),
            ))
        } else {
            Ok(())
        }
    }
    async fn find_or_insert_user(&self, _: &str) -> WalletResult<(User, bool)> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn find_certificates_auth(
        &self,
        _: &AuthId,
        _: &FindCertificatesArgs,
    ) -> WalletResult<Vec<Certificate>> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn find_output_baskets_auth(
        &self,
        _: &AuthId,
        _: &FindOutputBasketsArgs,
    ) -> WalletResult<Vec<OutputBasket>> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn find_outputs_auth(
        &self,
        _: &AuthId,
        _: &FindOutputsArgs,
    ) -> WalletResult<Vec<Output>> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn find_proven_tx_reqs(
        &self,
        _: &FindProvenTxReqsArgs,
    ) -> WalletResult<Vec<ProvenTxReq>> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn list_actions(
        &self,
        _: &AuthId,
        _: &ListActionsArgs,
    ) -> WalletResult<ListActionsResult> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn list_certificates(
        &self,
        _: &AuthId,
        _: &ListCertificatesArgs,
    ) -> WalletResult<ListCertificatesResult> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn list_outputs(
        &self,
        _: &AuthId,
        _: &ListOutputsArgs,
    ) -> WalletResult<ListOutputsResult> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn abort_action(
        &self,
        _: &AuthId,
        _: &AbortActionArgs,
    ) -> WalletResult<AbortActionResult> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn create_action(
        &self,
        _: &AuthId,
        _: &StorageCreateActionArgs,
    ) -> WalletResult<StorageCreateActionResult> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn process_action(
        &self,
        _: &AuthId,
        _: &StorageProcessActionArgs,
    ) -> WalletResult<StorageProcessActionResult> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn internalize_action(
        &self,
        _: &AuthId,
        _: &StorageInternalizeActionArgs,
        _: &dyn WalletServices,
    ) -> WalletResult<StorageInternalizeActionResult> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn insert_certificate_auth(&self, _: &AuthId, _: &Certificate) -> WalletResult<i64> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn relinquish_certificate(
        &self,
        _: &AuthId,
        _: &RelinquishCertificateArgs,
    ) -> WalletResult<i64> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn relinquish_output(&self, _: &AuthId, _: &RelinquishOutputArgs) -> WalletResult<i64> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn find_or_insert_sync_state_auth(
        &self,
        _: &AuthId,
        _: &str,
        _: &str,
    ) -> WalletResult<(SyncState, bool)> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn set_active(&self, _: &AuthId, _: &str) -> WalletResult<i64> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn get_sync_chunk(&self, _: &RequestSyncChunkArgs) -> WalletResult<SyncChunk> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn process_sync_chunk(
        &self,
        _: &RequestSyncChunkArgs,
        _: &SyncChunk,
    ) -> WalletResult<ProcessSyncChunkResult> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
    async fn admin_stats(&self, _: &str) -> WalletResult<AdminStatsResult> {
        Err(WalletError::NotImplemented("mock".to_string()))
    }
}

#[tokio::test]
async fn f11_storage_manager_destroy_cleans_all_stores_without_short_circuiting() {
    let first_destroyed = Arc::new(AtomicBool::new(false));
    let second_destroyed = Arc::new(AtomicBool::new(false));

    let store1: Arc<dyn WalletStorageProvider> = Arc::new(MockDestroyStore {
        fail_destroy: true,
        destroyed: Arc::clone(&first_destroyed),
    });
    let store2: Arc<dyn WalletStorageProvider> = Arc::new(MockDestroyStore {
        fail_destroy: false,
        destroyed: Arc::clone(&second_destroyed),
    });

    let manager = WalletStorageManager::new("02".to_string(), Some(store1), vec![store2]);
    let res = manager.destroy().await;

    assert!(
        res.is_err(),
        "manager.destroy() should propagate the first error"
    );
    assert!(
        first_destroyed.load(Ordering::SeqCst),
        "first store destroy() must be invoked"
    );
    assert!(
        second_destroyed.load(Ordering::SeqCst),
        "second store destroy() must STILL be invoked even after first store fails"
    );
    assert!(!manager.is_available());
}

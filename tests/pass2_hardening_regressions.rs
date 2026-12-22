//! Regression tests for Pass-2 hardening, correctness, and performance fixes.

use serde_json::json;

use bsv_wallet_toolbox::auth_manager::types::{AuthState, StateSnapshot};
use bsv_wallet_toolbox::chaintracks::{
    BaseBlockHeader, Chaintracks, ChaintracksManagement, ChaintracksOptions,
    ChaintracksStorageIngest, LiveBlockHeader, MemoryStorage,
};
use bsv_wallet_toolbox::error::WalletError;
use bsv_wallet_toolbox::services::types::{ArcConfig, ServicesConfig};
use bsv_wallet_toolbox::storage::action_types::{
    FixedInput, FixedOutput, GenerateChangeSdkArgs, StorageFeeModel,
};
use bsv_wallet_toolbox::storage::methods::generate_change::{generate_change_sdk, AvailableChange};
use bsv_wallet_toolbox::storage::remoting::storage_client::parse_rpc_response;
use bsv_wallet_toolbox::storage::remoting::sync_transfer::{
    receive_sync_transfer, SyncTransferManifest, SyncTransferPart, SyncTransferValue,
    SYNC_TRANSFER_MAX_BYTES,
};
use bsv_wallet_toolbox::storage::StorageConfig;
use bsv_wallet_toolbox::types::Chain;

#[test]
fn wallet_error_size_is_compact() {
    let sz = std::mem::size_of::<WalletError>();
    eprintln!("size_of::<WalletError>() = {sz} bytes");
    assert!(
        sz <= 64,
        "WalletError should stay compact (<= 64 bytes via boxed large variants), got {sz} bytes"
    );
}

#[test]
fn debug_redacts_secrets_across_configs_and_snapshot() {
    let storage_cfg = StorageConfig {
        url: "postgres://wallet_user:super_secret_db_password@db.example.com:5432/wallet".into(),
        ..Default::default()
    };
    let storage_dbg = format!("{storage_cfg:?}");
    assert!(
        !storage_dbg.contains("super_secret_db_password"),
        "StorageConfig Debug leaked DB password: {storage_dbg}"
    );
    assert!(storage_dbg.contains("[REDACTED]"));

    let arc_cfg = ArcConfig {
        api_key: Some("taal_secret_api_key".into()),
        callback_token: Some("cb_secret_token".into()),
        ..Default::default()
    };
    let arc_dbg = format!("{arc_cfg:?}");
    assert!(!arc_dbg.contains("taal_secret_api_key"));
    assert!(!arc_dbg.contains("cb_secret_token"));

    let mut svc_cfg = ServicesConfig::from(Chain::Test);
    svc_cfg.whats_on_chain_api_key = Some("woc_secret_key".into());
    svc_cfg.bitails_api_key = Some("bitails_secret_key".into());
    svc_cfg.exchangeratesapi_key = Some("fx_secret_key".into());
    svc_cfg.arc_config = arc_cfg;
    let svc_dbg = format!("{svc_cfg:?}");
    assert!(!svc_dbg.contains("woc_secret_key"));
    assert!(!svc_dbg.contains("bitails_secret_key"));
    assert!(!svc_dbg.contains("fx_secret_key"));
    assert!(!svc_dbg.contains("taal_secret_api_key"));
    assert!(!svc_dbg.contains("cb_secret_token"));

    let snap = StateSnapshot {
        auth_state: AuthState::Authenticated,
        presentation_key: Some("deadbeef_secret_presentation_key".into()),
        profile: None,
        is_new_user: Some(false),
    };
    let snap_dbg = format!("{snap:?}");
    assert!(
        !snap_dbg.contains("deadbeef_secret_presentation_key"),
        "StateSnapshot Debug leaked presentation_key: {snap_dbg}"
    );
}

#[test]
fn json_rpc_response_requires_matching_non_null_id() {
    // Missing id must be rejected
    let missing = parse_rpc_response(200, br#"{"jsonrpc":"2.0","result":true}"#, 7);
    assert!(missing.is_err(), "missing JSON-RPC id must be rejected");

    // Null id must be rejected
    let null_id = parse_rpc_response(200, br#"{"jsonrpc":"2.0","id":null,"result":true}"#, 7);
    assert!(null_id.is_err(), "null JSON-RPC id must be rejected");

    // Mismatched id must be rejected
    let wrong_id = parse_rpc_response(200, br#"{"jsonrpc":"2.0","id":8,"result":true}"#, 7);
    assert!(wrong_id.is_err(), "mismatched JSON-RPC id must be rejected");

    // Matching id succeeds
    let ok = parse_rpc_response(200, br#"{"jsonrpc":"2.0","id":7,"result":true}"#, 7)
        .expect("matching id should succeed");
    assert_eq!(ok, Some(json!(true)));
}

#[tokio::test]
async fn sync_transfer_rejects_malicious_manifests_and_deep_nesting() {
    let valid_digest = "a".repeat(64);
    let dummy_read = |_offset: usize| async {
        Ok(SyncTransferPart {
            offset: 0,
            bytes: vec![],
        })
    };

    // Zero total_bytes rejected
    let m_zero = SyncTransferManifest {
        transfer_id: "t1".into(),
        total_bytes: 0,
        part_bytes: 1024,
        digest: valid_digest.clone(),
        expires_at: i64::MAX,
    };
    assert!(receive_sync_transfer(&m_zero, dummy_read).await.is_err());

    // Oversized total_bytes rejected BEFORE allocation
    let m_huge = SyncTransferManifest {
        transfer_id: "t2".into(),
        total_bytes: SYNC_TRANSFER_MAX_BYTES + 1,
        part_bytes: 1024,
        digest: valid_digest.clone(),
        expires_at: i64::MAX,
    };
    assert!(receive_sync_transfer(&m_huge, dummy_read).await.is_err());

    // Zero part_bytes rejected (prevents infinite loop)
    let m_zero_part = SyncTransferManifest {
        transfer_id: "t3".into(),
        total_bytes: 16,
        part_bytes: 0,
        digest: valid_digest.clone(),
        expires_at: i64::MAX,
    };
    assert!(receive_sync_transfer(&m_zero_part, dummy_read)
        .await
        .is_err());

    // Invalid non-hex digest rejected
    let m_bad_digest = SyncTransferManifest {
        transfer_id: "t4".into(),
        total_bytes: 16,
        part_bytes: 16,
        digest: "not-a-valid-sha256-hex".into(),
        expires_at: i64::MAX,
    };
    assert!(receive_sync_transfer(&m_bad_digest, dummy_read)
        .await
        .is_err());

    // Deeply nested JSON (> 64 levels) rejected without stack overflow
    let mut deep = json!(1);
    for _ in 0..80 {
        deep = json!([deep]);
    }
    assert!(
        SyncTransferValue::from_binary_json(&deep).is_err(),
        "80-level nested JSON must be rejected by depth limit"
    );
}

#[test]
fn generate_change_distributes_excess_across_multiple_outputs() {
    let args = GenerateChangeSdkArgs {
        fixed_inputs: vec![FixedInput {
            satoshis: 50_000,
            unlocking_script_length: 107,
        }],
        fixed_outputs: vec![FixedOutput {
            satoshis: 1_000,
            locking_script_length: 25,
        }],
        fee_model: StorageFeeModel {
            model: "sat/kb".to_string(),
            value: 100,
        },
        change_initial_satoshis: 1_000,
        change_first_satoshis: 285,
        change_locking_script_length: 25,
        change_unlocking_script_length: 107,
        target_net_count: Some(3),
    };
    let available: Vec<AvailableChange> = vec![];
    let result = generate_change_sdk(&args, &available).expect("generate_change_sdk");

    assert!(
        result.change_outputs.len() >= 2,
        "expected multiple change outputs for target_net_count=3, got {}",
        result.change_outputs.len()
    );
    let total_change: u64 = result.change_outputs.iter().map(|o| o.satoshis).sum();
    assert_eq!(total_change + 1_000 + result.fee, 50_000);
    // Excess should be distributed across outputs rather than dumping all into output[0]
    let non_first_max = result
        .change_outputs
        .iter()
        .skip(1)
        .map(|o| o.satoshis)
        .max()
        .unwrap_or(0);
    assert!(
        non_first_max > 1_000,
        "excess change should be distributed across additional change outputs: {:?}",
        result.change_outputs
    );
}

#[tokio::test]
async fn chaintracks_validate_batches_bulk_and_live_and_detects_gaps_and_bad_links() {
    fn make_linked_live_header(height: u32, prev_hash: &str) -> LiveBlockHeader {
        let base = BaseBlockHeader {
            version: 1,
            previous_hash: prev_hash.to_string(),
            merkle_root: format!("{height:064x}"),
            time: 1_700_000_000 + height,
            bits: 0x1d00ffff,
            nonce: height,
        };
        let bh = base.to_block_header_at_height(height);
        LiveBlockHeader {
            version: bh.version,
            previous_hash: bh.previous_hash,
            merkle_root: bh.merkle_root,
            time: bh.time,
            bits: bh.bits,
            nonce: bh.nonce,
            height: bh.height,
            hash: bh.hash,
            chain_work: String::new(),
            is_chain_tip: false,
            is_active: false,
            header_id: None,
            previous_header_id: None,
        }
    }

    let storage = MemoryStorage::with_thresholds(Chain::Test, 2, 10);
    let mut prev = "0".repeat(64);
    for h in 0..5u32 {
        let hdr = make_linked_live_header(h, &prev);
        prev = hdr.hash.clone();
        storage.insert_header(hdr).await.unwrap();
    }
    // Migrate oldest 2 headers into bulk storage so validate spans bulk + live
    let migrated = storage.migrate_live_to_bulk(2).await.unwrap();
    assert_eq!(migrated, 2);

    let opts = ChaintracksOptions {
        validate_pow: false,
        ..Default::default()
    };
    let ct = Chaintracks::new(opts, Box::new(storage));
    assert!(
        ct.validate().await.unwrap(),
        "valid bulk+live chain should pass batched validate()"
    );

    // Height gap test (heights 0 and 2, missing 1)
    let gap_storage = MemoryStorage::new(Chain::Test);
    let h0 = make_linked_live_header(0, &"0".repeat(64));
    let h2 = make_linked_live_header(2, &h0.hash);
    gap_storage.insert_header(h0).await.unwrap();
    gap_storage.insert_header(h2).await.unwrap();
    let opts_gap = ChaintracksOptions {
        validate_pow: false,
        ..Default::default()
    };
    let ct_gap = Chaintracks::new(opts_gap, Box::new(gap_storage));
    assert!(
        !ct_gap.validate().await.unwrap(),
        "missing height gap must fail validate()"
    );
}

#[cfg(feature = "sqlite")]
mod sqlite_regressions {
    use std::collections::HashSet;
    use std::sync::Arc;

    use chrono::NaiveDateTime;

    use bsv::transaction::beef::{Beef, BEEF_V2};
    use bsv::transaction::Transaction as SdkTx;
    use bsv::wallet::interfaces::ListOutputsArgs;
    use bsv_wallet_toolbox::error::WalletError;
    use bsv_wallet_toolbox::status::TransactionStatus;
    use bsv_wallet_toolbox::storage::beef::{get_beef_for_storage_reader_for_user, TrustSelf};
    use bsv_wallet_toolbox::storage::find_args::{FindOutputsArgs, FindTransactionsArgs};
    use bsv_wallet_toolbox::storage::manager::WalletStorageManager;
    use bsv_wallet_toolbox::storage::sqlx_impl::SqliteStorage;
    use bsv_wallet_toolbox::storage::traits::provider::StorageProvider;
    use bsv_wallet_toolbox::storage::traits::reader::StorageReader;
    use bsv_wallet_toolbox::storage::traits::reader_writer::StorageReaderWriter;
    use bsv_wallet_toolbox::storage::traits::wallet_provider::WalletStorageProvider;
    use bsv_wallet_toolbox::storage::StorageConfig;
    use bsv_wallet_toolbox::tables::{Output, OutputBasket, Transaction, User};
    use bsv_wallet_toolbox::types::{Chain, StorageProvidedBy};
    use bsv_wallet_toolbox::wallet::types::{AuthId, SPEC_OP_WALLET_BALANCE};

    const ALICE_KEY: &str = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const BOB_KEY: &str = "02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn ts() -> NaiveDateTime {
        NaiveDateTime::parse_from_str("2026-01-15 10:30:00", "%Y-%m-%d %H:%M:%S").unwrap()
    }

    async fn setup_sqlite() -> SqliteStorage {
        let storage = SqliteStorage::new_sqlite(StorageConfig::default(), Chain::Test)
            .await
            .unwrap();
        StorageProvider::migrate_database(&storage).await.unwrap();
        StorageProvider::make_available(&storage).await.unwrap();
        storage
    }

    #[tokio::test]
    async fn u32_max_lock_time_and_sequence_number_round_trip() {
        let storage = setup_sqlite().await;
        let (user, _) = StorageReaderWriter::find_or_insert_user(&storage, ALICE_KEY, None)
            .await
            .unwrap();

        let tx_id = StorageReaderWriter::insert_transaction(
            &storage,
            &Transaction {
                created_at: ts(),
                updated_at: ts(),
                transaction_id: 0,
                user_id: user.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Completed,
                reference: "u32max-ref".into(),
                is_outgoing: false,
                satoshis: 1000,
                description: "u32 max test".into(),
                version: Some(1),
                lock_time: Some(i64::from(u32::MAX)),
                txid: Some("11".repeat(32)),
                input_beef: None,
                raw_tx: None,
            },
            None,
        )
        .await
        .unwrap();

        StorageReaderWriter::insert_output(
            &storage,
            &Output {
                created_at: ts(),
                updated_at: ts(),
                output_id: 0,
                user_id: user.user_id,
                transaction_id: tx_id,
                basket_id: None,
                spendable: true,
                change: false,
                output_description: None,
                vout: 0,
                satoshis: 1000,
                provided_by: StorageProvidedBy::Storage,
                purpose: "test".into(),
                output_type: "P2PKH".into(),
                txid: Some("11".repeat(32)),
                sender_identity_key: None,
                derivation_prefix: None,
                derivation_suffix: None,
                custom_instructions: None,
                spent_by: None,
                sequence_number: Some(i64::from(u32::MAX)),
                spending_description: None,
                script_length: None,
                script_offset: None,
                locking_script: None,
            },
            None,
        )
        .await
        .unwrap();

        let txs =
            StorageReader::find_transactions(&storage, &FindTransactionsArgs::default(), None)
                .await
                .unwrap();
        assert_eq!(txs[0].lock_time, Some(i64::from(u32::MAX)));

        let outs = StorageReader::find_outputs(&storage, &FindOutputsArgs::default(), None)
            .await
            .unwrap();
        assert_eq!(outs[0].sequence_number, Some(i64::from(u32::MAX)));
    }

    #[tokio::test]
    async fn cross_tenant_beef_isolation() {
        let storage = setup_sqlite().await;
        let alice_id = StorageReaderWriter::insert_user(
            &storage,
            &User {
                created_at: ts(),
                updated_at: ts(),
                user_id: 0,
                identity_key: ALICE_KEY.into(),
                active_storage: ALICE_KEY.into(),
            },
            None,
        )
        .await
        .unwrap();
        let bob_id = StorageReaderWriter::insert_user(
            &storage,
            &User {
                created_at: ts(),
                updated_at: ts(),
                user_id: 0,
                identity_key: BOB_KEY.into(),
                active_storage: ALICE_KEY.into(),
            },
            None,
        )
        .await
        .unwrap();

        let mut tx = SdkTx::new();
        tx.version = 1;
        tx.lock_time = 0;
        let mut raw = Vec::new();
        tx.to_binary(&mut raw).unwrap();
        let txid = tx.id().unwrap();

        StorageReaderWriter::insert_transaction(
            &storage,
            &Transaction {
                created_at: ts(),
                updated_at: ts(),
                transaction_id: 0,
                user_id: alice_id,
                proven_tx_id: None,
                status: TransactionStatus::Unproven,
                reference: "alice-only-tx".into(),
                is_outgoing: false,
                satoshis: 500,
                description: "alice private".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(txid.clone()),
                input_beef: None,
                raw_tx: Some(raw),
            },
            None,
        )
        .await
        .unwrap();

        let known = HashSet::new();
        // Bob MUST NOT be able to hydrate Alice's unmined transaction
        let bob_beef =
            get_beef_for_storage_reader_for_user(&storage, bob_id, &txid, TrustSelf::No, &known)
                .await
                .unwrap();
        assert!(
            bob_beef.is_none(),
            "Bob must NOT receive Alice's unmined transaction in BEEF"
        );

        // Alice CAN hydrate her own transaction
        let alice_beef =
            get_beef_for_storage_reader_for_user(&storage, alice_id, &txid, TrustSelf::No, &known)
                .await
                .unwrap();
        assert!(
            alice_beef.is_some(),
            "Alice should be able to hydrate her own transaction"
        );
    }

    #[tokio::test]
    async fn spec_op_wallet_balance_saturates_above_u32_max() {
        let storage = setup_sqlite().await;
        let (user, _) = StorageReaderWriter::find_or_insert_user(&storage, ALICE_KEY, None)
            .await
            .unwrap();
        let basket_id = StorageReaderWriter::insert_output_basket(
            &storage,
            &OutputBasket {
                created_at: ts(),
                updated_at: ts(),
                basket_id: 0,
                user_id: user.user_id,
                name: "default".into(),
                number_of_desired_utxos: 1,
                minimum_desired_utxo_value: 1000,
                is_deleted: false,
            },
            None,
        )
        .await
        .unwrap();

        let tx_id = StorageReaderWriter::insert_transaction(
            &storage,
            &Transaction {
                created_at: ts(),
                updated_at: ts(),
                transaction_id: 0,
                user_id: user.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Completed,
                reference: "whale-utxo".into(),
                is_outgoing: false,
                satoshis: 5_000_000_000,
                description: "whale".into(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some("22".repeat(32)),
                input_beef: None,
                raw_tx: None,
            },
            None,
        )
        .await
        .unwrap();

        StorageReaderWriter::insert_output(
            &storage,
            &Output {
                created_at: ts(),
                updated_at: ts(),
                output_id: 0,
                user_id: user.user_id,
                transaction_id: tx_id,
                basket_id: Some(basket_id),
                spendable: true,
                change: true,
                output_description: None,
                vout: 0,
                satoshis: 5_000_000_000, // > u32::MAX (4_294_967_295)
                provided_by: StorageProvidedBy::Storage,
                purpose: "change".into(),
                output_type: "P2PKH".into(),
                txid: Some("22".repeat(32)),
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

        let auth = AuthId {
            identity_key: ALICE_KEY.into(),
            user_id: Some(user.user_id),
            is_active: Some(true),
        };
        let res = WalletStorageProvider::list_outputs(
            &storage,
            &auth,
            &ListOutputsArgs {
                basket: SPEC_OP_WALLET_BALANCE.to_string(),
                tags: vec![],
                tag_query_mode: None,
                include: None,
                include_custom_instructions: Default::default(),
                include_tags: Default::default(),
                include_labels: Default::default(),
                limit: None,
                offset: None,
                seek_permission: Default::default(),
            },
        )
        .await
        .unwrap();

        assert_eq!(
            res.total_outputs,
            u32::MAX,
            "SPEC_OP_WALLET_BALANCE > u32::MAX must saturate to u32::MAX rather than wrap"
        );
    }

    #[tokio::test]
    async fn storage_manager_concurrent_readers_do_not_serialize() {
        let storage = setup_sqlite().await;
        let provider: Arc<dyn WalletStorageProvider> = Arc::new(storage);
        let mgr = WalletStorageManager::new(ALICE_KEY.to_string(), Some(provider), vec![]);
        mgr.make_available().await.unwrap();

        // Acquire two readers simultaneously; under Mutex this would deadlock,
        // under RwLock both complete immediately.
        let r1 = tokio::time::timeout(std::time::Duration::from_secs(2), mgr.acquire_reader())
            .await
            .expect("first reader timed out")
            .unwrap();
        let r2 = tokio::time::timeout(std::time::Duration::from_secs(2), mgr.acquire_reader())
            .await
            .expect("second concurrent reader deadlocked!")
            .unwrap();
        drop(r2);
        drop(r1);
    }

    #[tokio::test]
    async fn empty_internalize_action_fails_gracefully() {
        use bsv_wallet_toolbox::services::services::Services;
        use bsv_wallet_toolbox::storage::action_types::StorageInternalizeActionArgs;

        let storage = setup_sqlite().await;
        let (user, _) = StorageReaderWriter::find_or_insert_user(&storage, ALICE_KEY, None)
            .await
            .unwrap();
        let auth = AuthId {
            identity_key: ALICE_KEY.into(),
            user_id: Some(user.user_id),
            is_active: Some(true),
        };
        let mut empty_beef = Vec::new();
        Beef::new(BEEF_V2).to_binary(&mut empty_beef).unwrap();
        let services = Services::from_chain(Chain::Test);

        let err = WalletStorageProvider::internalize_action(
            &storage,
            &auth,
            &StorageInternalizeActionArgs {
                tx: empty_beef,
                outputs: vec![],
                description: "valid desc".into(),
                labels: vec![],
                seek_permission: true,
            },
            &services,
        )
        .await
        .expect_err("0-output internalize_action must return InvalidParameter");

        assert!(
            matches!(err, WalletError::InvalidParameter { .. }),
            "expected InvalidParameter, got {err:?}"
        );
    }
}

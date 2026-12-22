//! Parity regression tests for the wallet-toolbox Core Wallet & Signer audit
//! (`04-wt-core-wallet-signer.md`: F-01 through F-25).
//!
//! All tests run offline with in-memory SQLite storage and deterministic mock
//! services — zero network calls.

mod common;

#[cfg(feature = "sqlite")]
mod wt_core_signer_parity_tests {
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use base64::Engine as _;
    use chrono::Utc;
    use indexmap::IndexMap;

    use bsv::auth::certificates::certificate::AuthCertificate;
    use bsv::auth::certificates::verifiable::VerifiableCertificate;
    use bsv::auth::certificates::MasterCertificate;
    use bsv::primitives::private_key::PrivateKey;
    use bsv::primitives::public_key::PublicKey;
    use bsv::script::locking_script::LockingScript;
    use bsv::script::templates::push_drop::PushDrop;
    use bsv::services::overlay_tools::{LookupAnswer, LookupOutputEntry};
    use bsv::transaction::beef::{Beef, BEEF_V2};
    use bsv::transaction::chain_tracker::ChainTracker;
    use bsv::transaction::transaction::Transaction as BsvTransaction;
    use bsv::transaction::transaction_input::TransactionInput;
    use bsv::transaction::transaction_output::TransactionOutput;
    use bsv::transaction::TransactionError;
    use bsv::wallet::error::WalletError as SdkWalletError;
    use bsv::wallet::interfaces::{
        AbortActionArgs, AcquireCertificateArgs, AcquisitionProtocol, ActionResultStatus,
        Certificate as SdkCertificate, CertificateType, CreateActionArgs, CreateActionOptions,
        CreateActionOutput, KeyringRevealer, ListOutputsArgs, ProveCertificateArgs,
        ReviewActionResult, ReviewActionResultStatus, SendWithResult, SerialNumber, SignActionArgs,
        SignActionOptions, SignActionSpend, WalletInterface,
    };
    use bsv::wallet::key_deriver::KeyDeriver;
    use bsv::wallet::proto_wallet::ProtoWallet;
    use bsv::wallet::types::{
        BooleanDefaultFalse, BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol,
    };

    use bsv_wallet_toolbox::error::{
        wallet_error_from_object, WalletError, WalletErrorObject, WalletResult,
    };
    use bsv_wallet_toolbox::services::traits::WalletServices;
    use bsv_wallet_toolbox::services::types::{
        self, GetStatusForTxidsResult, PostBeefResult, PostTxResultForTxid, StatusForTxidResult,
    };
    use bsv_wallet_toolbox::signer::build_signable::build_signable_transaction;
    use bsv_wallet_toolbox::signer::complete_signed::validate_sign_action_spends;
    use bsv_wallet_toolbox::signer::signing_context::SigningContext;
    use bsv_wallet_toolbox::signer::types::{
        OutpointInfo, ValidCreateActionArgs, ValidCreateActionInput,
    };
    use bsv_wallet_toolbox::status::TransactionStatus;
    use bsv_wallet_toolbox::storage::action_types::{
        StorageCreateActionResult, StorageCreateTransactionSdkOutput,
    };
    use bsv_wallet_toolbox::storage::find_args::{
        FindCertificateFieldsArgs, FindCertificatesArgs, FindTransactionsArgs, TransactionPartial,
    };
    use bsv_wallet_toolbox::storage::manager::WalletStorageManager;
    use bsv_wallet_toolbox::storage::sqlx_impl::SqliteStorage;
    use bsv_wallet_toolbox::storage::traits::provider::StorageProvider;
    use bsv_wallet_toolbox::storage::traits::wallet_provider::WalletStorageProvider;
    use bsv_wallet_toolbox::storage::StorageConfig;
    use bsv_wallet_toolbox::tables::{Output, OutputBasket, Transaction};
    use bsv_wallet_toolbox::types::{Chain, StorageProvidedBy};
    use bsv_wallet_toolbox::utility::script_template_brc29::ScriptTemplateBRC29;
    use bsv_wallet_toolbox::wallet::beef_helpers::serialize_result_beef;
    use bsv_wallet_toolbox::wallet::certificates::{
        create_nonce_for_counterparty, validate_certifier_url, verify_nonce_for_counterparty,
    };
    use bsv_wallet_toolbox::wallet::discovery::{
        filter_certificates_by_attributes, filter_certificates_by_identity_key,
        parse_results_with_tracker, transform_verifiable_certificates_with_trust_paged,
    };
    use bsv_wallet_toolbox::wallet::settings::{
        default_settings, TrustSettings, TrustedCertifier,
    };
    use bsv_wallet_toolbox::wallet::setup::{SetupWallet, WalletBuilder};
    use bsv_wallet_toolbox::wallet::types::{AuthId, WalletArgs};
    use bsv_wallet_toolbox::wallet::validation::{canonical_originator, validate_originator};
    use bsv_wallet_toolbox::wallet::wallet::Wallet;

    use super::common::{self, MockWalletServices};

    // -----------------------------------------------------------------------
    // Shared Helpers & Programmable Mock Services
    // -----------------------------------------------------------------------

    const SEED_PREFIX: &str = "cGFyaXR5LXByZWZpeA==";
    const SEED_SUFFIX: &str = "cGFyaXR5LXN1ZmZpeA==";

    fn brc29_lock(
        root_key: &PrivateKey,
        identity_pub: &PublicKey,
        prefix: &str,
        suffix: &str,
    ) -> Vec<u8> {
        let template = ScriptTemplateBRC29::new(prefix.to_string(), suffix.to_string());
        template
            .lock(root_key, identity_pub)
            .expect("derive BRC-29 lock script")
    }

    async fn seed_spendable_change(
        storage: &WalletStorageManager,
        identity_key: &str,
        count: usize,
        satoshis: i64,
        locking_script: Vec<u8>,
    ) {
        let now = Utc::now().naive_utc();
        let (user, _) = storage
            .find_or_insert_user(identity_key)
            .await
            .expect("find_or_insert_user");

        let basket_id = {
            use bsv_wallet_toolbox::storage::find_args::{
                FindOutputBasketsArgs, OutputBasketPartial,
            };
            let existing = storage
                .find_output_baskets(&FindOutputBasketsArgs {
                    partial: OutputBasketPartial {
                        user_id: Some(user.user_id),
                        name: Some("default".to_string()),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .await
                .expect("find baskets");
            if let Some(b) = existing.first() {
                b.basket_id
            } else {
                storage
                    .insert_output_basket(&OutputBasket {
                        created_at: now,
                        updated_at: now,
                        basket_id: 0,
                        user_id: user.user_id,
                        name: "default".to_string(),
                        number_of_desired_utxos: 10,
                        minimum_desired_utxo_value: 1000,
                        is_deleted: false,
                    })
                    .await
                    .expect("insert basket")
            }
        };

        let mut funding = BsvTransaction::new();
        for _ in 0..count {
            funding
                .add_output(TransactionOutput {
                    satoshis: Some(satoshis as u64),
                    locking_script: LockingScript::from_binary(&locking_script),
                    change: false,
                })
                .expect("funding output");
        }
        let mut funding_raw = Vec::new();
        funding
            .to_binary(&mut funding_raw)
            .expect("serialize funding tx");
        let funding_txid = funding.id().expect("funding txid");

        let tx_id = storage
            .insert_transaction(&Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id: user.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Completed,
                reference: format!("seed-{}", rand::random::<u32>()),
                is_outgoing: false,
                satoshis: satoshis * count as i64,
                description: "seed funding".to_string(),
                version: Some(funding.version as i32),
                lock_time: Some(funding.lock_time as i32),
                txid: Some(funding_txid.clone()),
                input_beef: None,
                raw_tx: Some(funding_raw),
            })
            .await
            .expect("insert funding tx");

        for i in 0..count {
            storage
                .insert_output(&Output {
                    created_at: now,
                    updated_at: now,
                    output_id: 0,
                    user_id: user.user_id,
                    transaction_id: tx_id,
                    basket_id: Some(basket_id),
                    spendable: true,
                    change: true,
                    output_description: Some(format!("seed change {i}")),
                    vout: i as i32,
                    satoshis,
                    provided_by: StorageProvidedBy::Storage,
                    purpose: "change".to_string(),
                    output_type: "P2PKH".to_string(),
                    txid: Some(funding_txid.clone()),
                    sender_identity_key: None,
                    derivation_prefix: Some(SEED_PREFIX.to_string()),
                    derivation_suffix: Some(SEED_SUFFIX.to_string()),
                    custom_instructions: None,
                    spent_by: None,
                    sequence_number: None,
                    spending_description: None,
                    script_length: Some(locking_script.len() as i64),
                    script_offset: None,
                    locking_script: Some(locking_script.clone()),
                })
                .await
                .expect("insert seed utxo");
        }
    }

    #[derive(Clone, Copy)]
    enum BroadcastBehavior {
        Success,
        DoubleSpendUnknown,
        DoubleSpendActuallyMined,
    }

    struct ConfigurableServices {
        chain: Chain,
        behavior: BroadcastBehavior,
        posted_txids: Arc<Mutex<Vec<Vec<String>>>>,
    }

    impl ConfigurableServices {
        fn new(chain: Chain, behavior: BroadcastBehavior) -> Self {
            Self {
                chain,
                behavior,
                posted_txids: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    struct StaticChainTracker(bool);

    #[async_trait]
    impl ChainTracker for StaticChainTracker {
        async fn is_valid_root_for_height(
            &self,
            _root: &str,
            _height: u32,
        ) -> Result<bool, TransactionError> {
            Ok(self.0)
        }
    }

    #[async_trait]
    impl WalletServices for ConfigurableServices {
        fn chain(&self) -> Chain {
            self.chain.clone()
        }

        async fn get_chain_tracker(&self) -> WalletResult<Box<dyn ChainTracker>> {
            Ok(Box::new(StaticChainTracker(true)))
        }

        async fn get_merkle_path(
            &self,
            _txid: &str,
            _use_next: bool,
        ) -> types::GetMerklePathResult {
            types::GetMerklePathResult {
                name: Some("cfg".to_string()),
                merkle_path: None,
                header: None,
                error: None,
            }
        }

        async fn get_raw_tx(&self, txid: &str, _use_next: bool) -> types::GetRawTxResult {
            types::GetRawTxResult {
                txid: txid.to_string(),
                name: Some("cfg".to_string()),
                raw_tx: None,
                error: None,
            }
        }

        async fn post_beef(&self, _beef: &[u8], txids: &[String]) -> Vec<PostBeefResult> {
            self.posted_txids.lock().unwrap().push(txids.to_vec());
            let txid_results: Vec<PostTxResultForTxid> = txids
                .iter()
                .map(|txid| match self.behavior {
                    BroadcastBehavior::Success => PostTxResultForTxid {
                        txid: txid.clone(),
                        status: "success".to_string(),
                        already_known: None,
                        double_spend: None,
                        block_hash: None,
                        block_height: None,
                        competing_txs: None,
                        service_error: None,
                        orphan_mempool: None,
                    },
                    BroadcastBehavior::DoubleSpendUnknown
                    | BroadcastBehavior::DoubleSpendActuallyMined => PostTxResultForTxid {
                        txid: txid.clone(),
                        status: "error".to_string(),
                        already_known: None,
                        double_spend: Some(true),
                        block_hash: None,
                        block_height: None,
                        competing_txs: Some(vec!["cc".repeat(32)]),
                        service_error: None,
                        orphan_mempool: None,
                    },
                })
                .collect();

            vec![PostBeefResult {
                name: "cfg".to_string(),
                status: match self.behavior {
                    BroadcastBehavior::Success => "success".to_string(),
                    _ => "error".to_string(),
                },
                error: None,
                txid_results,
            }]
        }

        async fn get_utxo_status(
            &self,
            _output: &str,
            _output_format: Option<types::GetUtxoStatusOutputFormat>,
            _outpoint: Option<&str>,
            _use_next: bool,
        ) -> types::GetUtxoStatusResult {
            types::GetUtxoStatusResult {
                name: "cfg".to_string(),
                status: "success".to_string(),
                error: None,
                is_utxo: Some(true),
                details: vec![],
            }
        }

        async fn get_status_for_txids(
            &self,
            txids: &[String],
            _use_next: bool,
        ) -> GetStatusForTxidsResult {
            let status_str = match self.behavior {
                BroadcastBehavior::DoubleSpendActuallyMined => "mined",
                _ => "unknown",
            };
            let results = txids
                .iter()
                .map(|txid| StatusForTxidResult {
                    txid: txid.clone(),
                    depth: if status_str == "mined" { Some(1) } else { None },
                    status: status_str.to_string(),
                })
                .collect();
            GetStatusForTxidsResult {
                name: "cfg".to_string(),
                status: "success".to_string(),
                error: None,
                results,
            }
        }

        async fn get_script_hash_history(
            &self,
            _hash: &str,
            _use_next: bool,
        ) -> types::GetScriptHashHistoryResult {
            types::GetScriptHashHistoryResult {
                name: "cfg".to_string(),
                status: "success".to_string(),
                error: None,
                history: vec![],
            }
        }

        async fn hash_to_header(&self, _hash: &str) -> WalletResult<types::BlockHeader> {
            Err(WalletError::NotImplemented("cfg".to_string()))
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
            Err(WalletError::NotImplemented("cfg".to_string()))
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

    async fn build_funded_wallet(services: Arc<dyn WalletServices>) -> SetupWallet {
        let root_key = common::random_root_key();
        let identity_pub = root_key.to_public_key();
        let setup = WalletBuilder::new()
            .chain(Chain::Test)
            .root_key(root_key.clone())
            .with_sqlite_memory()
            .with_services(services)
            .without_monitor()
            .build()
            .await
            .expect("build funded wallet");
        let lock = brc29_lock(&root_key, &identity_pub, SEED_PREFIX, SEED_SUFFIX);
        seed_spendable_change(&setup.storage, &setup.identity_key, 3, 50_000, lock).await;
        setup
    }

    fn p2pkh_payment_args(options: CreateActionOptions) -> CreateActionArgs {
        CreateActionArgs {
            description: "parity payment test".to_string(),
            inputs: None,
            outputs: Some(vec![CreateActionOutput {
                locking_script: Some(vec![
                    0x76, 0xa9, 0x14, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb,
                    0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0x88, 0xac,
                ]),
                satoshis: 5_000,
                output_description: "payment".to_string(),
                basket: None,
                custom_instructions: None,
                tags: None,
            }]),
            lock_time: None,
            version: None,
            labels: None,
            options: Some(options),
            input_beef: None,
            reference: None,
        }
    }

    async fn issue_signed_direct_cert_args(
        subject_pub: PublicKey,
        certifier_key: PrivateKey,
        plain_fields: IndexMap<String, String>,
    ) -> AcquireCertificateArgs {
        let certifier_wallet = ProtoWallet::new(certifier_key.clone());
        let certifier_pub = certifier_key.to_public_key();

        let (certificate_fields, master_keyring) =
            MasterCertificate::create_certificate_fields(
                &plain_fields,
                &certifier_wallet,
                &subject_pub,
            )
            .await
            .expect("create encrypted certificate fields");

        let serial = SerialNumber([0x42u8; 32]);
        let cert_type = CertificateType([0x11u8; 32]);
        let revocation = format!("{}.0", "ab".repeat(32));

        let mut cert = SdkCertificate {
            cert_type: cert_type.clone(),
            serial_number: serial.clone(),
            subject: subject_pub,
            certifier: certifier_pub.clone(),
            revocation_outpoint: Some(revocation.clone()),
            fields: Some(certificate_fields.clone()),
            signature: None,
        };
        AuthCertificate::sign(&mut cert, &certifier_wallet)
            .await
            .expect("sign certificate");

        AcquireCertificateArgs {
            cert_type,
            certifier: certifier_pub,
            acquisition_protocol: AcquisitionProtocol::Direct,
            fields: certificate_fields,
            serial_number: Some(serial),
            revocation_outpoint: Some(revocation),
            signature: cert.signature,
            certifier_url: None,
            keyring_revealer: Some(KeyringRevealer::Certifier),
            keyring_for_subject: Some(master_keyring),
            privileged: false,
            privileged_reason: None,
        }
    }

    // -----------------------------------------------------------------------
    // F-01 & F-19: Direct Certificate Verification & Prove Fallback
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn f01_direct_certificate_rejects_forged_signature_without_db_write() {
        let setup = common::create_test_wallet().await;
        let subject_pub = PublicKey::from_string(&setup.identity_key).unwrap();
        let certifier_key = common::random_root_key();
        let auth = AuthId {
            identity_key: setup.identity_key.clone(),
            user_id: None,
            is_active: None,
        };

        let mut fields = IndexMap::new();
        fields.insert("email".to_string(), "alice@example.com".to_string());
        let mut args =
            issue_signed_direct_cert_args(subject_pub, certifier_key, fields).await;
        // Corrupt the signature bytes.
        args.signature = Some(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);

        let res = setup.wallet.acquire_certificate(args, None).await;
        assert!(
            res.is_err(),
            "Forged direct certificate signature must be rejected"
        );

        let certs = setup
            .storage
            .find_certificates_auth(&auth, &FindCertificatesArgs::default())
            .await
            .unwrap();
        let cert_fields = setup
            .storage
            .find_certificate_fields(&FindCertificateFieldsArgs::default())
            .await
            .unwrap();
        assert!(
            certs.is_empty() && cert_fields.is_empty(),
            "No certificate rows may be written when signature verification fails"
        );
    }

    #[tokio::test]
    async fn f01_direct_certificate_rejects_bad_keyring_without_db_write() {
        let setup = common::create_test_wallet().await;
        let subject_pub = PublicKey::from_string(&setup.identity_key).unwrap();
        let certifier_key = common::random_root_key();
        let auth = AuthId {
            identity_key: setup.identity_key.clone(),
            user_id: None,
            is_active: None,
        };

        let mut fields = IndexMap::new();
        fields.insert("name".to_string(), "Alice".to_string());
        let mut args =
            issue_signed_direct_cert_args(subject_pub, certifier_key, fields).await;
        // Tamper with keyring_for_subject so field decryption fails.
        args.keyring_for_subject = Some(IndexMap::new());

        let res = setup.wallet.acquire_certificate(args, None).await;
        assert!(
            res.is_err(),
            "Direct certificate with missing/invalid keyring must be rejected"
        );

        let certs = setup
            .storage
            .find_certificates_auth(&auth, &FindCertificatesArgs::default())
            .await
            .unwrap();
        assert!(
            certs.is_empty(),
            "No certificate row may be persisted when field decryption fails"
        );
    }

    #[tokio::test]
    async fn f01_f19_direct_certificate_accepts_valid_and_prove_uses_storage_fallback() {
        let setup = common::create_test_wallet().await;
        let subject_pub = PublicKey::from_string(&setup.identity_key).unwrap();
        let certifier_key = common::random_root_key();
        let verifier_key = common::random_root_key();

        let mut plain_fields = IndexMap::new();
        plain_fields.insert("email".to_string(), "alice@example.com".to_string());
        plain_fields.insert("handle".to_string(), "@alice".to_string());

        let args = issue_signed_direct_cert_args(
            subject_pub.clone(),
            certifier_key.clone(),
            plain_fields,
        )
        .await;

        let acquired = setup
            .wallet
            .acquire_certificate(args.clone(), None)
            .await
            .expect("valid direct certificate must be accepted");
        assert_eq!(acquired.serial_number.0, [0x42u8; 32]);
        assert!(acquired.signature.is_some());

        // F-19: Call prove_certificate with signature: None — must recover signature
        // from storage rather than panicking or failing with missing signature.
        let prove_args = ProveCertificateArgs {
            certificate: SdkCertificate {
                cert_type: args.cert_type,
                serial_number: args.serial_number.unwrap(),
                subject: subject_pub,
                certifier: certifier_key.to_public_key(),
                revocation_outpoint: args.revocation_outpoint,
                fields: None,
                signature: None,
            }
            .into(),
            fields_to_reveal: vec!["email".to_string()],
            verifier: verifier_key.to_public_key(),
            privileged: BooleanDefaultFalse(Some(false)),
            privileged_reason: None,
        };

        let proof = setup
            .wallet
            .prove_certificate(prove_args, None)
            .await
            .expect("prove_certificate must succeed via storage signature fallback");
        assert!(
            proof.keyring_for_verifier.contains_key("email"),
            "Revealed field must be present in verifier keyring"
        );
        assert!(
            !proof.keyring_for_verifier.contains_key("handle"),
            "Unrevealed field must NOT be present in verifier keyring"
        );
    }

    // -----------------------------------------------------------------------
    // F-02: Undelayed Broadcast Failure Propagation & #74 Reconciliation
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn f02_undelayed_double_spend_returns_review_actions_error() {
        let services = Arc::new(ConfigurableServices::new(
            Chain::Test,
            BroadcastBehavior::DoubleSpendUnknown,
        ));
        let setup = build_funded_wallet(services).await;

        let args = p2pkh_payment_args(CreateActionOptions {
            sign_and_process: BooleanDefaultTrue(Some(true)),
            accept_delayed_broadcast: BooleanDefaultTrue(Some(false)),
            ..Default::default()
        });

        let err = setup
            .wallet
            .create_action(args, None)
            .await
            .expect_err("undelayed DoubleSpend must return ReviewActions error");

        match err {
            SdkWalletError::ReviewActions(payload) => {
                let obj: WalletErrorObject =
                    serde_json::from_str(&payload).expect("valid WalletErrorObject JSON");
                assert_eq!(obj.name, "WERR_REVIEW_ACTIONS");
                assert_eq!(obj.code, Some(5));
                let reconstructed = wallet_error_from_object(obj);
                match reconstructed {
                    WalletError::ReviewActions {
                        review_action_results,
                        ..
                    } => {
                        assert!(
                            review_action_results
                                .iter()
                                .any(|r| r.status == ReviewActionResultStatus::DoubleSpend),
                            "review_action_results must contain DoubleSpend"
                        );
                    }
                    other => panic!("Expected WalletError::ReviewActions, got {other:?}"),
                }
            }
            other => panic!("Expected SdkWalletError::ReviewActions, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn f02_double_spend_reconciled_as_mined_transitions_to_unproven_and_succeeds() {
        let services = Arc::new(ConfigurableServices::new(
            Chain::Test,
            BroadcastBehavior::DoubleSpendActuallyMined,
        ));
        let setup = build_funded_wallet(services).await;

        let args = p2pkh_payment_args(CreateActionOptions {
            sign_and_process: BooleanDefaultTrue(Some(true)),
            accept_delayed_broadcast: BooleanDefaultTrue(Some(false)),
            ..Default::default()
        });

        let result = setup
            .wallet
            .create_action(args, None)
            .await
            .expect("false-negative DoubleSpend reconciled as mined must succeed (#74)");
        let txid = result.txid.expect("txid present");

        let txs = setup
            .storage
            .find_transactions(&FindTransactionsArgs {
                partial: TransactionPartial {
                    txid: Some(txid.clone()),
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(txs.len(), 1);
        assert_eq!(
            txs[0].status,
            TransactionStatus::Unproven,
            "Reconciled tx must transition from Sending to Unproven"
        );
    }

    #[tokio::test]
    async fn f02_sign_action_undelayed_failure_returns_review_actions() {
        let services = Arc::new(ConfigurableServices::new(
            Chain::Test,
            BroadcastBehavior::DoubleSpendUnknown,
        ));
        let setup = build_funded_wallet(services).await;

        let create_res = setup
            .wallet
            .create_action(
                p2pkh_payment_args(CreateActionOptions {
                    sign_and_process: BooleanDefaultTrue(Some(false)),
                    ..Default::default()
                }),
                None,
            )
            .await
            .expect("create unsigned action");
        let reference = create_res.signable_transaction.unwrap().reference;

        let sign_err = setup
            .wallet
            .sign_action(
                SignActionArgs {
                    reference,
                    spends: HashMap::new(),
                    options: Some(SignActionOptions {
                        accept_delayed_broadcast: BooleanDefaultTrue(Some(false)),
                        ..Default::default()
                    }),
                },
                None,
            )
            .await
            .expect_err("undelayed sign_action DoubleSpend must return ReviewActions");

        assert!(
            matches!(sign_err, SdkWalletError::ReviewActions(_)),
            "Expected SdkWalletError::ReviewActions, got {sign_err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // F-03: MAX_POSSIBLE_SATOSHIS Sweep Exemption in build_signable_transaction
    // -----------------------------------------------------------------------

    #[test]
    fn f03_verify_requested_outputs_allows_max_possible_satoshis_sweep_and_blocks_tampering() {
        use bsv_wallet_toolbox::signer::build_signable::MAX_POSSIBLE_SATOSHIS;
        let root = common::random_root_key();
        let deriver = KeyDeriver::new(root.clone());
        let id_pub = root.to_public_key();
        let script_bytes = vec![
            0x76, 0xa9, 0x14, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x88, 0xac,
        ];
        let script_hex = "76a914aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa88ac".to_string();

        let make_dcr = |sats: u64, locking_script: String| StorageCreateActionResult {
            input_beef: None,
            inputs: vec![],
            outputs: vec![StorageCreateTransactionSdkOutput {
                vout: 0,
                satoshis: sats,
                locking_script,
                provided_by: StorageProvidedBy::You,
                purpose: None,
                basket: None,
                tags: vec![],
                output_description: Some("sweep".to_string()),
                derivation_suffix: None,
                custom_instructions: None,
            }],
            no_send_change_output_vouts: None,
            derivation_prefix: SEED_PREFIX.to_string(),
            version: 1,
            lock_time: 0,
            reference: "ref".to_string(),
        };

        let make_args = |req_sats: u64| ValidCreateActionArgs {
            description: "sweep test".to_string(),
            input_beef: None,
            inputs: vec![],
            outputs: vec![CreateActionOutput {
                locking_script: Some(script_bytes.clone()),
                satoshis: req_sats,
                output_description: "sweep".to_string(),
                basket: None,
                custom_instructions: None,
                tags: None,
            }],
            lock_time: 0,
            version: 1,
            labels: vec![],
            options: CreateActionOptions::default(),
            is_send_with: false,
            is_delayed: true,
            is_no_send: false,
            is_new_tx: true,
            is_sign_action: false,
        };

        // 1. Sweep request (MAX_POSSIBLE_SATOSHIS) with reduced net satoshis & matching script -> OK
        let dcr_sweep = make_dcr(49_500, script_hex.clone());
        let args_sweep = make_args(MAX_POSSIBLE_SATOSHIS);
        build_signable_transaction(&dcr_sweep, &args_sweep, &deriver, &id_pub)
            .expect("MAX_POSSIBLE_SATOSHIS sweep must allow net satoshis <= MAX");

        // 2. Sweep request with tampered locking script -> REJECTED
        let dcr_tampered_script = make_dcr(
            49_500,
            "76a914bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb88ac".to_string(),
        );
        assert!(
            build_signable_transaction(&dcr_tampered_script, &args_sweep, &deriver, &id_pub)
                .is_err(),
            "Locking script tampering during sweep must still be rejected"
        );

        // 3. Normal (non-sweep) request with modified satoshis -> REJECTED
        let dcr_tampered_sats = make_dcr(9_000, script_hex);
        let args_normal = make_args(10_000);
        assert!(
            build_signable_transaction(&dcr_tampered_sats, &args_normal, &deriver, &id_pub)
                .is_err(),
            "Non-sweep satoshi mismatch must be rejected"
        );
    }

    // -----------------------------------------------------------------------
    // F-05: Discovery Hardening
    // -----------------------------------------------------------------------

    fn make_verifiable_cert(
        subject: PublicKey,
        certifier: PublicKey,
        serial_byte: u8,
        decrypted: Option<IndexMap<String, String>>,
    ) -> VerifiableCertificate {
        let cert = SdkCertificate {
            cert_type: CertificateType([1u8; 32]),
            serial_number: SerialNumber([serial_byte; 32]),
            subject,
            certifier,
            revocation_outpoint: Some(format!("{}.0", "11".repeat(32))),
            fields: None,
            signature: Some(vec![1, 2, 3]),
        };
        let mut vc = VerifiableCertificate::new(cert, IndexMap::new());
        vc.decrypted_fields = decrypted;
        vc
    }

    #[test]
    fn f05_discovery_query_rebinding_filters() {
        let subj_a = common::random_root_key().to_public_key();
        let subj_b = common::random_root_key().to_public_key();
        let certifier = common::random_root_key().to_public_key();

        let mut fields_a = IndexMap::new();
        fields_a.insert("firstName".to_string(), "Alice".to_string());
        fields_a.insert("email".to_string(), "alice@example.org".to_string());

        let mut fields_b = IndexMap::new();
        fields_b.insert("firstName".to_string(), "Bob".to_string());

        let certs = vec![
            make_verifiable_cert(subj_a.clone(), certifier.clone(), 1, Some(fields_a)),
            make_verifiable_cert(subj_b.clone(), certifier, 2, Some(fields_b)),
        ];

        // Subject re-binding
        let by_id = filter_certificates_by_identity_key(&certs, &subj_a.to_der_hex());
        assert_eq!(by_id.len(), 1);
        assert_eq!(by_id[0].certificate.serial_number.0[0], 1);

        // Named attribute re-binding (case-insensitive)
        let mut q_name = IndexMap::new();
        q_name.insert("firstName".to_string(), "alice".to_string());
        let by_name = filter_certificates_by_attributes(&certs, &q_name);
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0].certificate.serial_number.0[0], 1);

        // "any" wildcard attribute re-binding
        let mut q_any = IndexMap::new();
        q_any.insert("any".to_string(), "example.org".to_string());
        let by_any = filter_certificates_by_attributes(&certs, &q_any);
        assert_eq!(by_any.len(), 1);
        assert_eq!(by_any[0].certificate.serial_number.0[0], 1);
    }

    #[test]
    fn f05_discovery_trust_dedup_pagination_and_description_clamp() {
        let subj_inflated = common::random_root_key().to_public_key();
        let subj_valid = common::random_root_key().to_public_key();
        let certifier_1 = common::random_root_key().to_public_key();
        let certifier_2 = common::random_root_key().to_public_key();

        let trust_settings = TrustSettings {
            trust_level: 3,
            trusted_certifiers: vec![
                TrustedCertifier {
                    name: "Certifier One".to_string(),
                    description: "A".repeat(80), // > 50 bytes, must be clamped
                    identity_key: certifier_1.to_der_hex(),
                    trust: 2,
                    icon_url: None,
                    base_url: None,
                },
                TrustedCertifier {
                    name: "Certifier Two".to_string(),
                    description: "ok".to_string(), // < 5 bytes, must be clamped to >= 5
                    identity_key: certifier_2.to_der_hex(),
                    trust: 2,
                    icon_url: None,
                    base_url: None,
                },
            ],
        };

        // subj_inflated has TWO certs from certifier_1 (trust 2) -> total trust must stay 2 (< 3)
        // subj_valid has ONE cert from certifier_1 (2) + ONE from certifier_2 (2) -> total trust 4 (>= 3)
        let certs = vec![
            make_verifiable_cert(subj_inflated.clone(), certifier_1.clone(), 1, None),
            make_verifiable_cert(subj_inflated, certifier_1.clone(), 2, None),
            make_verifiable_cert(subj_valid.clone(), certifier_1, 3, None),
            make_verifiable_cert(subj_valid, certifier_2, 4, None),
        ];

        // Page 1: offset=0, limit=1
        let page1 =
            transform_verifiable_certificates_with_trust_paged(&trust_settings, &certs, Some(0), Some(1));
        assert_eq!(
            page1.total_certificates, 2,
            "Only the 2 certs for subj_valid should meet threshold; single certifier cannot inflate trust"
        );
        assert_eq!(page1.certificates.len(), 1);
        assert!(
            (5..=50).contains(&page1.certificates[0].certifier_info.description.len()),
            "Certifier description must be clamped to 5..=50 bytes"
        );

        // Page 2: offset=1, limit=1
        let page2 =
            transform_verifiable_certificates_with_trust_paged(&trust_settings, &certs, Some(1), Some(1));
        assert_eq!(page2.total_certificates, 2);
        assert_eq!(page2.certificates.len(), 1);
        assert!(
            (5..=50).contains(&page2.certificates[0].certifier_info.description.len()),
            "Short certifier description must be clamped to 5..=50 bytes"
        );
        assert_ne!(
            page1.certificates[0].certificate.serial_number.0,
            page2.certificates[0].certificate.serial_number.0
        );
    }

    #[tokio::test]
    async fn f05_discovery_parse_results_rejects_spv_failure_and_forged_signature() {
        let signer_key = common::random_root_key();
        let signer_wallet = ProtoWallet::new(signer_key.clone());
        let subject_pub = common::random_root_key().to_public_key();
        let certifier_pub = signer_key.to_public_key();

        let b64 = base64::engine::general_purpose::STANDARD;
        let cert_json = serde_json::json!({
            "type": b64.encode([1u8; 32]),
            "serialNumber": b64.encode([2u8; 32]),
            "subject": subject_pub.to_der_hex(),
            "certifier": certifier_pub.to_der_hex(),
            "revocationOutpoint": format!("{}.0", "11".repeat(32)),
            "fields": { "email": "not-valid-ciphertext" },
            "keyring": {},
            "signature": "3006020101020101"
        })
        .to_string();

        let push_drop = PushDrop::new(&signer_wallet, None);
        let locking_script = push_drop
            .lock(
                vec![cert_json.into_bytes()],
                Protocol {
                    security_level: 0,
                    protocol: "identity".to_string(),
                },
                "1",
                Counterparty {
                    counterparty_type: CounterpartyType::Anyone,
                    public_key: None,
                },
                false,
                true,
                bsv::script::templates::push_drop::LockPosition::Before,
            )
            .await
            .expect("pushdrop lock");

        let mut tx = BsvTransaction::new();
        tx.add_output(TransactionOutput {
            satoshis: Some(1),
            locking_script,
            change: false,
        })
        .unwrap();
        let mut raw_tx = Vec::new();
        tx.to_binary(&mut raw_tx).unwrap();

        let mut beef = Beef::new(BEEF_V2);
        beef.merge_raw_tx(&raw_tx, None).unwrap();
        let mut beef_bytes = Vec::new();
        beef.to_binary(&mut beef_bytes).unwrap();

        let answer = LookupAnswer::OutputList {
            outputs: vec![LookupOutputEntry {
                beef: beef_bytes,
                output_index: 0,
                context: None,
            }],
        };

        // 1. Without chain tracker: forged signature must be rejected before decryption.
        let parsed_no_tracker = parse_results_with_tracker(answer.clone(), None)
            .await
            .expect("parse_results returns Ok with invalid entries skipped");
        assert!(
            parsed_no_tracker.is_empty(),
            "Forged certificate signature must be skipped"
        );

        // 2. With a ChainTracker: unbacked BEEF (no merkle proof / invalid root) must be rejected.
        let rejecting_tracker = StaticChainTracker(false);
        let parsed_with_tracker = parse_results_with_tracker(answer, Some(&rejecting_tracker))
            .await
            .expect("parse_results with tracker");
        assert!(
            parsed_with_tracker.is_empty(),
            "Unproven BEEF must fail SPV verification when ChainTracker is supplied"
        );
    }

    // -----------------------------------------------------------------------
    // F-06: Certifier URL Validation & Counterparty-Scoped Nonces
    // -----------------------------------------------------------------------

    #[test]
    fn f06_validate_certifier_url_rules() {
        assert!(validate_certifier_url("https://certifier.example.com").is_ok());
        assert!(validate_certifier_url("https://certifier.example.com/api").is_ok());
        assert!(validate_certifier_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_certifier_url("http://localhost:3000/sign").is_ok());
        assert!(validate_certifier_url("http://[::1]:8080").is_ok());

        assert!(validate_certifier_url("http://certifier.example.com").is_err());
        assert!(validate_certifier_url("ftp://certifier.example.com").is_err());
        assert!(validate_certifier_url("https://").is_err());
        assert!(validate_certifier_url("").is_err());
        assert!(validate_certifier_url("https://certifier.example.com/with space").is_err());
    }

    #[tokio::test]
    async fn f06_counterparty_scoped_nonce_roundtrip_and_isolation() {
        let alice_key = common::random_root_key();
        let bob_key = common::random_root_key();
        let carol_key = common::random_root_key();

        let alice = ProtoWallet::new(alice_key.clone());
        let bob = ProtoWallet::new(bob_key.clone());
        let carol = ProtoWallet::new(carol_key.clone());

        let nonce = create_nonce_for_counterparty(&alice, &bob_key.to_public_key())
            .await
            .expect("create counterparty nonce");

        let bob_valid = verify_nonce_for_counterparty(&bob, &nonce, &alice_key.to_public_key())
            .await
            .expect("bob verify");
        assert!(bob_valid, "Intended counterparty must verify the nonce");

        let carol_res =
            verify_nonce_for_counterparty(&carol, &nonce, &alice_key.to_public_key()).await;
        assert!(
            !matches!(carol_res, Ok(true)),
            "Different counterparty must NOT verify a nonce scoped to Bob, got {carol_res:?}"
        );
    }

    // -----------------------------------------------------------------------
    // F-07: noSend + sendWith Rejection & sendWith-only Broadcast
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn f07_rejects_no_send_combined_with_send_with() {
        let setup = common::create_test_wallet().await;
        let args = CreateActionArgs {
            description: "invalid combo".to_string(),
            inputs: None,
            outputs: None,
            lock_time: None,
            version: None,
            labels: None,
            options: Some(CreateActionOptions {
                no_send: BooleanDefaultFalse(Some(true)),
                send_with: Some(vec!["aa".repeat(32)]),
                ..Default::default()
            }),
            input_beef: None,
            reference: None,
        };
        let err = setup
            .wallet
            .create_action(args, None)
            .await
            .expect_err("noSend + sendWith must be rejected");
        assert!(
            matches!(err, SdkWalletError::InvalidParameter(_)),
            "Expected InvalidParameter, got {err:?}"
        );
    }

    #[tokio::test]
    async fn f07_send_with_only_create_action_broadcasts_nosend_tx() {
        let services = Arc::new(ConfigurableServices::new(
            Chain::Test,
            BroadcastBehavior::Success,
        ));
        let posted = services.posted_txids.clone();
        let setup = build_funded_wallet(services).await;

        // 1. Create a noSend transaction — must NOT broadcast yet.
        let nosend_res = setup
            .wallet
            .create_action(
                p2pkh_payment_args(CreateActionOptions {
                    sign_and_process: BooleanDefaultTrue(Some(true)),
                    no_send: BooleanDefaultFalse(Some(true)),
                    ..Default::default()
                }),
                None,
            )
            .await
            .expect("create noSend tx");
        let nosend_txid = nosend_res.txid.expect("noSend txid");
        assert!(
            posted.lock().unwrap().is_empty(),
            "noSend action must not call post_beef"
        );

        // 2. Broadcast it via a sendWith-only createAction (no inputs, no outputs).
        let sw_res = setup
            .wallet
            .create_action(
                CreateActionArgs {
                    description: "sendWith-only batch".to_string(),
                    inputs: None,
                    outputs: None,
                    lock_time: None,
                    version: None,
                    labels: None,
                    options: Some(CreateActionOptions {
                        accept_delayed_broadcast: BooleanDefaultTrue(Some(false)),
                        send_with: Some(vec![nosend_txid.clone()]),
                        ..Default::default()
                    }),
                    input_beef: None,
                    reference: None,
                },
                None,
            )
            .await
            .expect("sendWith-only createAction must succeed");

        assert!(
            sw_res.txid.is_none(),
            "sendWith-only action must not fabricate a new txid"
        );
        let sw_results = sw_res
            .send_with_results
            .expect("send_with_results present");
        assert_eq!(sw_results.len(), 1);
        assert_eq!(sw_results[0].txid, nosend_txid);
        assert_eq!(sw_results[0].status, ActionResultStatus::Unproven);

        let all_posted: Vec<String> = posted
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .cloned()
            .collect();
        assert!(
            all_posted.contains(&nosend_txid),
            "post_beef must have been called with the noSend txid"
        );
    }

    // -----------------------------------------------------------------------
    // F-08 & F-18: Wire Error Mapping & No Double WERR Prefix
    // -----------------------------------------------------------------------

    #[test]
    fn f08_f18_error_wire_codes_and_no_double_prefix() {
        let invalid = WalletError::InvalidParameter {
            parameter: "originator".to_string(),
            must_be: "a valid domain".to_string(),
        };
        let invalid_obj = invalid.to_wallet_error_object();
        assert_eq!(invalid_obj.code, Some(6));
        let rt_invalid = wallet_error_from_object(invalid_obj);
        let rt_invalid_2 = wallet_error_from_object(rt_invalid.to_wallet_error_object());
        assert_eq!(
            rt_invalid.to_string(),
            rt_invalid_2.to_string(),
            "Round-tripping InvalidParameter must not double-prefix message"
        );

        let insuf = WalletError::InsufficientFunds {
            message: "not enough sats".to_string(),
            total_satoshis_needed: 1000,
            more_satoshis_needed: 500,
        };
        let insuf_obj = insuf.to_wallet_error_object();
        assert_eq!(insuf_obj.code, Some(7));
        let rt_insuf = wallet_error_from_object(insuf_obj);
        assert_eq!(rt_insuf.to_string(), insuf.to_string());

        // Numeric code fallback when `name` is generic "WalletError"
        let generic_code_7 = WalletErrorObject {
            is_error: true,
            name: "WalletError".to_string(),
            message: "need more funds".to_string(),
            code: Some(7),
            parameter: None,
            total_satoshis_needed: Some(2000),
            more_satoshis_needed: Some(1500),
            review_action_results: None,
            send_with_results: None,
            txid: None,
            tx: None,
            no_send_change: None,
            block_hash: None,
            block_height: None,
            merkle_root: None,
            key: None,
        };
        assert!(matches!(
            wallet_error_from_object(generic_code_7),
            WalletError::InsufficientFunds {
                total_satoshis_needed: 2000,
                more_satoshis_needed: 1500,
                ..
            }
        ));

        let generic_code_5 = WalletErrorObject {
            is_error: true,
            name: "WalletError".to_string(),
            message: "review needed".to_string(),
            code: Some(5),
            parameter: None,
            total_satoshis_needed: None,
            more_satoshis_needed: None,
            review_action_results: Some(vec![ReviewActionResult {
                txid: "aa".repeat(32),
                status: ReviewActionResultStatus::ServiceError,
                competing_txs: None,
                competing_beef: None,
            }]),
            send_with_results: Some(vec![SendWithResult {
                txid: "aa".repeat(32),
                status: ActionResultStatus::Failed,
            }]),
            txid: None,
            tx: None,
            no_send_change: None,
            block_hash: None,
            block_height: None,
            merkle_root: None,
            key: None,
        };
        assert!(matches!(
            wallet_error_from_object(generic_code_5),
            WalletError::ReviewActions { .. }
        ));
    }

    // -----------------------------------------------------------------------
    // F-09 & F-12: SignAction Spend Validation & Pending Retention on Error
    // -----------------------------------------------------------------------

    #[test]
    fn f12_validate_sign_action_spends_blocks_storage_input_overwrite_and_oversize() {
        let prior_inputs = vec![ValidCreateActionInput {
            outpoint: OutpointInfo {
                txid: "aa".repeat(32),
                vout: 0,
            },
            input_description: "caller input".to_string(),
            sequence_number: 0xffff_ffff,
            unlocking_script: None,
            unlocking_script_length: 10,
        }];

        // 1. Valid spend for caller input vin=0
        let mut valid_spends = HashMap::new();
        valid_spends.insert(
            0u32,
            SignActionSpend {
                unlocking_script: vec![0x51; 10],
                sequence_number: None,
            },
        );
        assert!(validate_sign_action_spends(&prior_inputs, &valid_spends, 2).is_ok());

        // 2. Attempting to overwrite storage-managed vin=1 (>= prior_inputs.len())
        let mut storage_spend = HashMap::new();
        storage_spend.insert(
            1u32,
            SignActionSpend {
                unlocking_script: vec![0x51],
                sequence_number: None,
            },
        );
        assert!(validate_sign_action_spends(&prior_inputs, &storage_spend, 2).is_err());

        // 3. Oversized unlocking script (> unlocking_script_length 10)
        let mut oversize = HashMap::new();
        oversize.insert(
            0u32,
            SignActionSpend {
                unlocking_script: vec![0x51; 11],
                sequence_number: None,
            },
        );
        assert!(validate_sign_action_spends(&prior_inputs, &oversize, 2).is_err());

        // 4. Caller input that already supplied unlocking_script in createAction
        let already_signed = vec![ValidCreateActionInput {
            unlocking_script: Some(vec![0x51]),
            ..prior_inputs[0].clone()
        }];
        assert!(validate_sign_action_spends(&already_signed, &valid_spends, 2).is_err());
    }

    #[tokio::test]
    async fn f09_f12_sign_action_retains_pending_on_error_and_allows_retry() {
        let services = Arc::new(ConfigurableServices::new(
            Chain::Test,
            BroadcastBehavior::Success,
        ));
        let setup = build_funded_wallet(services).await;

        let create_res = setup
            .wallet
            .create_action(
                p2pkh_payment_args(CreateActionOptions {
                    sign_and_process: BooleanDefaultTrue(Some(false)),
                    ..Default::default()
                }),
                None,
            )
            .await
            .expect("create unsigned action");
        let reference = create_res.signable_transaction.unwrap().reference;

        // First sign_action passes an illegal spend for storage-managed vin=0.
        let mut bad_spends = HashMap::new();
        bad_spends.insert(
            0u32,
            SignActionSpend {
                unlocking_script: vec![0x51],
                sequence_number: None,
            },
        );
        let first_err = setup
            .wallet
            .sign_action(
                SignActionArgs {
                    reference: reference.clone(),
                    spends: bad_spends,
                    options: None,
                },
                None,
            )
            .await;
        assert!(
            first_err.is_err(),
            "Overwriting storage-managed input must fail"
        );

        // Retry with valid (empty) spends must SUCCEED because the pending sign action
        // was retained after the error (F-09).
        let retry_res = setup
            .wallet
            .sign_action(
                SignActionArgs {
                    reference,
                    spends: HashMap::new(),
                    options: None,
                },
                None,
            )
            .await
            .expect("Retry sign_action after validation error must succeed");
        assert!(retry_res.txid.is_some());
    }

    // -----------------------------------------------------------------------
    // F-10: serialize_result_beef Known Ancestor Compaction
    // -----------------------------------------------------------------------

    #[test]
    fn f10_serialize_result_beef_compacts_known_ancestors_only() {
        let mut parent = BsvTransaction::new();
        parent
            .add_output(TransactionOutput {
                satoshis: Some(1_000),
                locking_script: LockingScript::from_binary(&[0x51]),
                change: false,
            })
            .unwrap();
        let parent_txid = parent.id().unwrap();
        let mut parent_raw = Vec::new();
        parent.to_binary(&mut parent_raw).unwrap();

        let mut child = BsvTransaction::new();
        child
            .add_input(TransactionInput {
                source_txid: Some(parent_txid.clone()),
                source_output_index: 0,
                source_transaction: None,
                unlocking_script: Some(
                    bsv::script::unlocking_script::UnlockingScript::from_binary(&[0x51]),
                ),
                sequence: 0xffff_ffff,
            })
            .unwrap();
        child
            .add_output(TransactionOutput {
                satoshis: Some(900),
                locking_script: LockingScript::from_binary(&[0x51]),
                change: false,
            })
            .unwrap();
        let child_txid = child.id().unwrap();
        let mut child_raw = Vec::new();
        child.to_binary(&mut child_raw).unwrap();

        let mut beef = Beef::new(BEEF_V2);
        beef.merge_raw_tx(&parent_raw, None).unwrap();
        beef.merge_raw_tx(&child_raw, None).unwrap();

        // Pass BOTH parent_txid and child_txid in known_txids:
        // parent must become txidOnly; subject child must stay full!
        let atomic = serialize_result_beef(
            &beef,
            &child_txid,
            &[parent_txid.clone(), child_txid.clone()],
        )
        .expect("serialize_result_beef");

        let parsed = Beef::from_binary(&mut Cursor::new(&atomic)).expect("parse Atomic BEEF");
        let parent_entry = parsed.find_txid(&parent_txid).expect("parent in beef");
        let child_entry = parsed.find_txid(&child_txid).expect("child in beef");
        assert!(
            parent_entry.is_txid_only(),
            "Known ancestor must be compacted to txidOnly"
        );
        assert!(
            !child_entry.is_txid_only(),
            "Subject tx must never be compacted to txidOnly"
        );
    }

    // -----------------------------------------------------------------------
    // F-11: Network / Chain Mismatch Fail-Closed
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn f11_wallet_new_rejects_mismatched_services_chain() {
        let root_key = common::random_root_key();
        let id_hex = root_key.to_public_key().to_der_hex();
        let storage = Arc::new(WalletStorageManager::new(id_hex, None, vec![]));

        let res = Wallet::new(WalletArgs {
            chain: Chain::Main,
            key_deriver: Arc::new(KeyDeriver::new(root_key)),
            storage,
            services: Some(Arc::new(MockWalletServices)), // MockWalletServices is Chain::Test
            monitor: None,
            privileged_key_manager: None,
            settings_manager: None,
            lookup_resolver: None,
            signing_provider: None,
        });

        match res {
            Err(WalletError::NetworkChain(_)) => {}
            Err(other) => panic!("Expected WalletError::NetworkChain, got {other:?}"),
            Ok(_) => panic!("Wallet::new must reject mismatched services chain"),
        }
    }

    #[tokio::test]
    async fn f11_verify_storage_chain_rejects_mismatched_storage() {
        let root_key = common::random_root_key();
        let id_hex = root_key.to_public_key().to_der_hex();

        let config = StorageConfig {
            url: "sqlite::memory:".to_string(),
            ..Default::default()
        };
        let sqlite = SqliteStorage::new_sqlite(config, Chain::Test)
            .await
            .unwrap();
        StorageProvider::migrate_database(&sqlite).await.unwrap();
        let provider: Arc<dyn WalletStorageProvider> = Arc::new(sqlite);

        let manager = Arc::new(WalletStorageManager::new(id_hex, Some(provider), vec![]));
        manager.make_available().await.unwrap();

        let main_services = Arc::new(ConfigurableServices::new(
            Chain::Main,
            BroadcastBehavior::Success,
        ));
        let wallet = Wallet::new(WalletArgs {
            chain: Chain::Main,
            key_deriver: Arc::new(KeyDeriver::new(root_key)),
            storage: manager,
            services: Some(main_services),
            monitor: None,
            privileged_key_manager: None,
            settings_manager: None,
            lookup_resolver: None,
            signing_provider: None,
        })
        .expect("Wallet::new succeeds when services match Chain::Main");

        let err = wallet
            .verify_storage_chain()
            .await
            .expect_err("verify_storage_chain must reject Chain::Test storage on Chain::Main wallet");
        assert!(
            matches!(err, WalletError::NetworkChain(_)),
            "Expected WalletError::NetworkChain, got {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // F-13: 64-bit Balance Precision (> u32::MAX) & Custom Basket Pagination
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn f13_balance_handles_over_u32_max_satoshis_without_truncation() {
        let setup = common::create_test_wallet().await;
        let now = Utc::now().naive_utc();
        let (user, _) = setup
            .storage
            .find_or_insert_user(&setup.identity_key)
            .await
            .unwrap();

        // Seed 2 x 3_000_000_000 = 6_000_000_000 sats (> u32::MAX = 4_294_967_295) in "default"
        common::seed_outputs(&setup.storage, &setup.identity_key, 2, 3_000_000_000).await;

        let default_bal = setup.wallet.balance(None).await.expect("default balance");
        assert_eq!(
            default_bal, 6_000_000_000u64,
            "default balance must not truncate at u32::MAX"
        );
        let default_bu = setup
            .wallet
            .balance_and_utxos(None)
            .await
            .expect("default balance_and_utxos");
        assert_eq!(default_bu.total, 6_000_000_000u64);
        assert_eq!(default_bu.utxos.len(), 2);

        // Also seed a custom basket with 2 x 3_000_000_000 sats
        let custom_basket_id = setup
            .storage
            .insert_output_basket(&OutputBasket {
                created_at: now,
                updated_at: now,
                basket_id: 0,
                user_id: user.user_id,
                name: "whale-vault".to_string(),
                number_of_desired_utxos: 0,
                minimum_desired_utxo_value: 0,
                is_deleted: false,
            })
            .await
            .unwrap();
        let txid_hex = format!("{:064x}", rand::random::<u64>());
        let tx_id = setup
            .storage
            .insert_transaction(&Transaction {
                created_at: now,
                updated_at: now,
                transaction_id: 0,
                user_id: user.user_id,
                proven_tx_id: None,
                status: TransactionStatus::Completed,
                reference: "whale-ref".to_string(),
                is_outgoing: false,
                satoshis: 6_000_000_000,
                description: "whale funding".to_string(),
                version: Some(1),
                lock_time: Some(0),
                txid: Some(txid_hex.clone()),
                input_beef: None,
                raw_tx: None,
            })
            .await
            .unwrap();
        for vout in 0..2 {
            setup
                .storage
                .insert_output(&Output {
                    created_at: now,
                    updated_at: now,
                    output_id: 0,
                    user_id: user.user_id,
                    transaction_id: tx_id,
                    basket_id: Some(custom_basket_id),
                    spendable: true,
                    change: false,
                    output_description: Some("whale utxo".to_string()),
                    vout,
                    satoshis: 3_000_000_000,
                    provided_by: StorageProvidedBy::You,
                    purpose: "custom".to_string(),
                    output_type: "P2PKH".to_string(),
                    txid: Some(txid_hex.clone()),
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
                })
                .await
                .unwrap();
        }

        let custom_args = ListOutputsArgs {
            basket: "whale-vault".to_string(),
            tags: vec![],
            tag_query_mode: None,
            include: None,
            include_custom_instructions: BooleanDefaultFalse::default(),
            include_tags: BooleanDefaultFalse::default(),
            include_labels: BooleanDefaultFalse::default(),
            limit: None,
            offset: None,
            seek_permission: Default::default(),
        };

        let custom_bal = setup
            .wallet
            .balance(Some(custom_args.clone()))
            .await
            .expect("custom basket balance");
        assert_eq!(custom_bal, 6_000_000_000u64);
        let custom_bu = setup
            .wallet
            .balance_and_utxos(Some(custom_args))
            .await
            .expect("custom basket balance_and_utxos");
        assert_eq!(custom_bu.total, 6_000_000_000u64);
        assert_eq!(custom_bu.utxos.len(), 2);
    }

    // -----------------------------------------------------------------------
    // F-14: Wallet::abort_action Routes Through Signer & Releases UTXOs
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn f14_abort_action_evicts_pending_sign_action_and_releases_utxos() {
        let services = Arc::new(ConfigurableServices::new(
            Chain::Test,
            BroadcastBehavior::Success,
        ));
        let setup = build_funded_wallet(services).await;
        let initial_balance = setup.wallet.balance(None).await.unwrap();
        assert_eq!(initial_balance, 150_000);

        let create_res = setup
            .wallet
            .create_action(
                p2pkh_payment_args(CreateActionOptions {
                    sign_and_process: BooleanDefaultTrue(Some(false)),
                    ..Default::default()
                }),
                None,
            )
            .await
            .expect("create unsigned action");
        let reference = create_res.signable_transaction.unwrap().reference;

        // Abort the unsigned action via WalletInterface::abort_action.
        let abort_res = setup
            .wallet
            .abort_action(
                AbortActionArgs {
                    reference: reference.clone(),
                },
                None,
            )
            .await
            .expect("abort_action must succeed");
        assert!(abort_res.aborted);

        // UTXOs must be released back to spendable.
        let restored_balance = setup.wallet.balance(None).await.unwrap();
        assert_eq!(
            restored_balance, initial_balance,
            "Aborting must restore spendable UTXOs"
        );

        // Subsequent sign_action must fail because the pending sign action was evicted.
        let sign_after_abort = setup
            .wallet
            .sign_action(
                SignActionArgs {
                    reference,
                    spends: HashMap::new(),
                    options: None,
                },
                None,
            )
            .await;
        assert!(
            sign_after_abort.is_err(),
            "sign_action must fail after abort_action evicted the pending action"
        );
    }

    // -----------------------------------------------------------------------
    // F-15, F-17, F-20, F-21: Settings, Version, Originator, Flags, Destroy
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn f15_default_certifier_descriptions_and_version_string() {
        let defaults = default_settings();
        for cert in &defaults.trust_settings.trusted_certifiers {
            assert!(
                (5..=50).contains(&cert.description.len()),
                "Default certifier '{}' description len {} out of BRC-100 5..=50 range",
                cert.name,
                cert.description.len()
            );
        }

        let setup = common::create_test_wallet().await;
        let version = setup.wallet.get_version(None).await.expect("get_version");
        assert_eq!(version.version, "bsvwt-1.0.0");
    }

    #[test]
    fn f17_originator_validation_strict_fqdn() {
        assert_eq!(
            canonical_originator(Some("  Example.COM:8443  ")).unwrap(),
            Some("example.com:8443".to_string())
        );
        assert!(validate_originator(Some("sub.example.com")).is_ok());
        assert!(validate_originator(Some("localhost:3000")).is_ok());
        assert!(validate_originator(None).is_ok());

        for invalid in [
            "",
            "   ",
            "https://example.com",
            "http://example.com",
            "example.com/path",
            "example.com?q=1",
            "example.com#frag",
            "user@example.com",
            "example.com:99999",
            "example.com:abc",
            "example.com:",
            "-leading.com",
            "trailing-.com",
            "double..dot.com",
            "has space.com",
        ] {
            assert!(
                validate_originator(Some(invalid)).is_err(),
                "Originator '{invalid}' must be rejected"
            );
        }
    }

    #[test]
    fn f20_signing_context_threads_wallet_flags() {
        let ctx = SigningContext::itself().with_wallet_flags(true, Some(vec![0.25, 0.75]));
        assert!(ctx.include_all_source_transactions);
        assert_eq!(ctx.random_vals, Some(vec![0.25, 0.75]));
    }

    #[tokio::test]
    async fn f21_destroy_clears_pending_sign_actions() {
        let services = Arc::new(ConfigurableServices::new(
            Chain::Test,
            BroadcastBehavior::Success,
        ));
        let setup = build_funded_wallet(services).await;

        let create_res = setup
            .wallet
            .create_action(
                p2pkh_payment_args(CreateActionOptions {
                    sign_and_process: BooleanDefaultTrue(Some(false)),
                    ..Default::default()
                }),
                None,
            )
            .await
            .expect("create unsigned action");
        let reference = create_res.signable_transaction.unwrap().reference;

        setup.wallet.destroy().await.expect("destroy wallet");

        let sign_after_destroy = setup
            .wallet
            .sign_action(
                SignActionArgs {
                    reference,
                    spends: HashMap::new(),
                    options: None,
                },
                None,
            )
            .await;
        assert!(
            sign_after_destroy.is_err(),
            "Pending sign action must be cleared on Wallet::destroy()"
        );
    }
}

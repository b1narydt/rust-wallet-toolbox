//! Comprehensive security regression tests for:
//! - WalletPermissionsManager (BRC-116, P0-01 through P0-11, P1-01/05/06/07/10/11/12, #35/#36/#61/#62/#72)
//! - WABClient & Interactors (P1-08)
//! - WalletAuthenticationManager, UMP tokens, KDF bounds, LocalPrivilegedKeyManager, Faucet (P0-12, P1-02, P1-09)

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use chrono::Datelike as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use bsv::primitives::private_key::PrivateKey;
use bsv::script::locking_script::LockingScript;
use bsv::script::templates::push_drop::{LockPosition, PushDrop};
use bsv::transaction::beef::{Beef, BEEF_V1};
use bsv::transaction::transaction::Transaction;
use bsv::transaction::transaction_input::TransactionInput;
use bsv::transaction::transaction_output::TransactionOutput;
use bsv::wallet::error::WalletError as SdkWalletError;
use bsv::wallet::interfaces::{
    AbortActionArgs, AbortActionResult, AcquireCertificateArgs, Action, ActionStatus,
    AuthenticatedResult, BasketInsertion, Certificate, CreateActionArgs, CreateActionOptions,
    CreateActionOutput, CreateActionResult, CreateHmacArgs, CreateHmacResult, CreateSignatureArgs,
    CreateSignatureResult, DecryptArgs, DecryptResult, DiscoverByAttributesArgs,
    DiscoverByIdentityKeyArgs, DiscoverCertificatesResult, EncryptArgs, EncryptResult,
    GetHeaderArgs, GetHeaderResult, GetHeightResult, GetNetworkResult, GetPublicKeyArgs,
    GetPublicKeyResult, GetVersionResult, InternalizeActionArgs, InternalizeActionResult,
    InternalizeOutput, ListActionsArgs, ListActionsResult, ListCertificatesArgs,
    ListCertificatesResult, ListOutputsArgs, ListOutputsResult, Output, ProveCertificateArgs,
    ProveCertificateResult, RelinquishCertificateArgs, RelinquishCertificateResult,
    RelinquishOutputArgs, RelinquishOutputResult, RevealCounterpartyKeyLinkageArgs,
    RevealCounterpartyKeyLinkageResult, RevealSpecificKeyLinkageArgs,
    RevealSpecificKeyLinkageResult, SignActionArgs, SignActionResult, SignableTransaction,
    VerifyHmacArgs, VerifyHmacResult, VerifySignatureArgs, VerifySignatureResult, WalletInterface,
};
use bsv::wallet::proto_wallet::ProtoWallet;
use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};

use bsv_wallet_toolbox::auth_manager::cwi_logic::{
    derive_password_key, derive_root_primary_key, derive_root_privileged_key, save_snapshot,
    unwrap_key_with_privileged_key, validate_password_kdf, wrap_key_with_privileged_key,
};
use bsv_wallet_toolbox::auth_manager::types::{AuthState, StateSnapshot, WalletBuilderFn};
use bsv_wallet_toolbox::auth_manager::ump_token::{
    build_new_user_ump_token, decode_authenticated_ump_script, decode_ump_token_fields,
    InMemoryUMPTokenInteractor, PasswordKdf, KDF_ALGORITHM_ARGON2ID, KDF_ALGORITHM_PBKDF2,
    UMP_PROTOCOL_NAME, UMP_PROTOCOL_SECURITY_LEVEL, UMP_VERSION_V3,
};
use bsv_wallet_toolbox::auth_manager::{LocalPrivilegedKeyManager, WalletAuthenticationManager};
use bsv_wallet_toolbox::permissions::cache::{
    wait_for_deduplicated_result, DeduplicateResult, PermissionCache,
};
use bsv_wallet_toolbox::permissions::callbacks::PermissionCallbacks;
use bsv_wallet_toolbox::permissions::config::PermissionsManagerConfig;
use bsv_wallet_toolbox::permissions::originator::{
    is_admin_originator, normalize_originator, prepare_originator,
};
use bsv_wallet_toolbox::permissions::p_module::{detect_p_module_scheme, PermissionsModule};
use bsv_wallet_toolbox::permissions::token_crud::{self, TokenLookupFilters};
use bsv_wallet_toolbox::permissions::types::{
    GroupedPermissions, PermissionRequest, PermissionResponse, PermissionType,
};
use bsv_wallet_toolbox::permissions::WalletPermissionsManager;
use bsv_wallet_toolbox::wab_client::interactors::DevConsoleInteractor;
use bsv_wallet_toolbox::wab_client::types::FaucetResponse;
use bsv_wallet_toolbox::wab_client::{validate_wab_server_url, WABClient};
use bsv_wallet_toolbox::wallet::privileged::PrivilegedKeyManager;
use bsv_wallet_toolbox::WalletError as ToolboxWalletError;

const ADMIN: &str = "admin.atlas.test";

// ============================================================================
// Real ProtoWallet-backed TestWallet (real BRC-2 encryption, real ECDSA, BEEF)
// ============================================================================

#[derive(Clone)]
struct StoredOutput {
    basket: String,
    outpoint: String,
    script: Vec<u8>,
    satoshis: u64,
    tags: Vec<String>,
    raw_tx: Vec<u8>,
}

#[derive(Clone)]
struct StoredAction {
    txid: String,
    labels: Vec<String>,
    satoshis: i64,
    description: String,
}

#[derive(Clone)]
struct PendingActionRecord {
    spent_outpoints: Vec<String>,
    outputs: Vec<CreateActionOutput>,
    labels: Vec<String>,
    description: String,
    net_satoshis: i64,
    raw_tx: Vec<u8>,
    txid: String,
}

struct TestWallet {
    proto: ProtoWallet,
    outputs: Mutex<Vec<StoredOutput>>,
    actions: Mutex<Vec<StoredAction>>,
    pending: Mutex<HashMap<Vec<u8>, PendingActionRecord>>,
    aborted_refs: Mutex<Vec<Vec<u8>>>,
    relinquished_count: AtomicUsize,
    counter: Mutex<u32>,
    fail_list_actions: AtomicBool,
    /// Optional forced signable-tx outputs override (for tamper testing).
    #[allow(clippy::type_complexity)]
    tamper_signable_outputs: Mutex<Option<Vec<(Vec<u8>, u64)>>>,
    /// Optional simulated fee (input satoshis > output satoshis) on signable txs.
    simulated_input_satoshis: Mutex<Option<u64>>,
    /// Optional synthetic large action list for >10,000 pagination testing.
    synthetic_actions: Mutex<Option<Vec<StoredAction>>>,
}

impl TestWallet {
    fn new() -> Self {
        let key = PrivateKey::from_random().expect("random key");
        Self {
            proto: ProtoWallet::new(key),
            outputs: Mutex::new(Vec::new()),
            actions: Mutex::new(Vec::new()),
            pending: Mutex::new(HashMap::new()),
            aborted_refs: Mutex::new(Vec::new()),
            relinquished_count: AtomicUsize::new(0),
            counter: Mutex::new(0),
            fail_list_actions: AtomicBool::new(false),
            tamper_signable_outputs: Mutex::new(None),
            simulated_input_satoshis: Mutex::new(None),
            synthetic_actions: Mutex::new(None),
        }
    }

    fn inject_output(&self, out: StoredOutput) {
        self.outputs.lock().unwrap().push(out);
    }

    fn push_action_raw(&self, action: StoredAction) {
        self.actions.lock().unwrap().push(action);
    }
}

fn p2pkh_script(tag: u8) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(&[tag; 20]);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

fn build_tx_and_beef(
    outputs: &[(Vec<u8>, u64)],
    lock_time: u32,
    input_sats: Option<u64>,
) -> (String, Vec<u8>, Vec<u8>) {
    build_tx_and_beef_with_inputs(outputs, lock_time, input_sats, &[])
}

fn build_tx_and_beef_with_inputs(
    outputs: &[(Vec<u8>, u64)],
    lock_time: u32,
    input_sats: Option<u64>,
    explicit_inputs: &[(String, u32, Vec<u8>)],
) -> (String, Vec<u8>, Vec<u8>) {
    let mut tx = Transaction::new();
    tx.lock_time = lock_time;

    let mut beef = Beef::new(BEEF_V1);

    for (src_txid, vout, src_raw) in explicit_inputs {
        if !src_raw.is_empty() {
            let _ = beef.merge_raw_tx(src_raw, None);
        }
        let mut tx_in = TransactionInput {
            source_txid: Some(src_txid.clone()),
            source_output_index: *vout,
            ..Default::default()
        };
        if let Ok(src_tx) = Transaction::from_binary(&mut std::io::Cursor::new(src_raw)) {
            tx_in.source_transaction = Some(Box::new(src_tx));
        }
        tx.inputs.push(tx_in);
    }

    if let Some(in_sats) = input_sats {
        // Build a funding source transaction so Transaction::from_beef / Beef has source_transaction.
        let mut src_tx = Transaction::new();
        src_tx.lock_time = lock_time.wrapping_add(10_000);
        src_tx.outputs.push(TransactionOutput {
            satoshis: Some(in_sats),
            locking_script: LockingScript::from_binary(&p2pkh_script(0xEE)),
            change: false,
        });
        let src_txid = src_tx.id().unwrap();
        let mut src_raw = Vec::new();
        src_tx.to_binary(&mut src_raw).unwrap();
        beef.merge_raw_tx(&src_raw, None).unwrap();

        let tx_in = TransactionInput {
            source_txid: Some(src_txid),
            source_output_index: 0,
            source_transaction: Some(Box::new(src_tx)),
            ..Default::default()
        };
        tx.inputs.push(tx_in);
    }

    for (script, sats) in outputs {
        tx.outputs.push(TransactionOutput {
            satoshis: Some(*sats),
            locking_script: LockingScript::from_binary(script),
            change: false,
        });
    }

    let txid = tx.id().unwrap();
    let mut raw = Vec::new();
    tx.to_binary(&mut raw).unwrap();
    beef.merge_raw_tx(&raw, None).unwrap();
    let atomic = beef.to_binary_atomic(&txid).unwrap();
    (txid, raw, atomic)
}

#[async_trait]
impl WalletInterface for TestWallet {
    async fn is_authenticated(
        &self,
        _originator: Option<&str>,
    ) -> Result<AuthenticatedResult, SdkWalletError> {
        Ok(AuthenticatedResult {
            authenticated: true,
        })
    }

    async fn wait_for_authentication(
        &self,
        _originator: Option<&str>,
    ) -> Result<AuthenticatedResult, SdkWalletError> {
        Ok(AuthenticatedResult {
            authenticated: true,
        })
    }

    async fn get_public_key(
        &self,
        args: GetPublicKeyArgs,
        originator: Option<&str>,
    ) -> Result<GetPublicKeyResult, SdkWalletError> {
        WalletInterface::get_public_key(&self.proto, args, originator).await
    }

    async fn encrypt(
        &self,
        args: EncryptArgs,
        originator: Option<&str>,
    ) -> Result<EncryptResult, SdkWalletError> {
        WalletInterface::encrypt(&self.proto, args, originator).await
    }

    async fn decrypt(
        &self,
        args: DecryptArgs,
        originator: Option<&str>,
    ) -> Result<DecryptResult, SdkWalletError> {
        WalletInterface::decrypt(&self.proto, args, originator).await
    }

    async fn create_hmac(
        &self,
        args: CreateHmacArgs,
        originator: Option<&str>,
    ) -> Result<CreateHmacResult, SdkWalletError> {
        WalletInterface::create_hmac(&self.proto, args, originator).await
    }

    async fn verify_hmac(
        &self,
        args: VerifyHmacArgs,
        originator: Option<&str>,
    ) -> Result<VerifyHmacResult, SdkWalletError> {
        WalletInterface::verify_hmac(&self.proto, args, originator).await
    }

    async fn create_signature(
        &self,
        args: CreateSignatureArgs,
        originator: Option<&str>,
    ) -> Result<CreateSignatureResult, SdkWalletError> {
        WalletInterface::create_signature(&self.proto, args, originator).await
    }

    async fn verify_signature(
        &self,
        args: VerifySignatureArgs,
        originator: Option<&str>,
    ) -> Result<VerifySignatureResult, SdkWalletError> {
        WalletInterface::verify_signature(&self.proto, args, originator).await
    }

    async fn reveal_counterparty_key_linkage(
        &self,
        args: RevealCounterpartyKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult, SdkWalletError> {
        WalletInterface::reveal_counterparty_key_linkage(&self.proto, args, originator).await
    }

    async fn reveal_specific_key_linkage(
        &self,
        args: RevealSpecificKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult, SdkWalletError> {
        WalletInterface::reveal_specific_key_linkage(&self.proto, args, originator).await
    }

    async fn create_action(
        &self,
        args: CreateActionArgs,
        _originator: Option<&str>,
    ) -> Result<CreateActionResult, SdkWalletError> {
        let seq = {
            let mut c = self.counter.lock().unwrap();
            *c += 1;
            *c
        };

        let sign_and_process = args
            .options
            .as_ref()
            .map(|o| *o.sign_and_process)
            .unwrap_or(true);

        let spent_outpoints: Vec<String> = args
            .inputs
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|i| i.outpoint.clone())
            .collect();

        let requested_outputs = args.outputs.clone().unwrap_or_default();
        let output_pairs: Vec<(Vec<u8>, u64)> =
            if let Some(tampered) = self.tamper_signable_outputs.lock().unwrap().clone() {
                tampered
            } else {
                requested_outputs
                    .iter()
                    .map(|o| (o.locking_script.clone().unwrap_or_default(), o.satoshis))
                    .collect()
            };

        let in_sats = *self.simulated_input_satoshis.lock().unwrap();
        let mut net_out: i64 = output_pairs.iter().map(|(_, s)| *s as i64).sum();
        if let Some(in_s) = in_sats {
            let out_s: u64 = output_pairs.iter().map(|(_, s)| *s).sum();
            if in_s > out_s {
                net_out = in_s as i64;
            }
        }

        let explicit_inputs: Vec<(String, u32, Vec<u8>)> = {
            let outs = self.outputs.lock().unwrap();
            spent_outpoints
                .iter()
                .filter_map(|op| {
                    let (txid_part, vout_part) = op.split_once('.')?;
                    let vout = vout_part.parse::<u32>().ok()?;
                    let src_raw = outs
                        .iter()
                        .find(|o| o.outpoint == *op)
                        .map(|o| o.raw_tx.clone())
                        .unwrap_or_default();
                    Some((txid_part.to_string(), vout, src_raw))
                })
                .collect()
        };

        let (txid, raw_tx, atomic_beef) =
            build_tx_and_beef_with_inputs(&output_pairs, seq, in_sats, &explicit_inputs);

        // If `sign_and_process == false`, stage a signable transaction!
        if !sign_and_process {
            let reference = format!("ref-{seq}").into_bytes();
            self.pending.lock().unwrap().insert(
                reference.clone(),
                PendingActionRecord {
                    spent_outpoints,
                    outputs: requested_outputs,
                    labels: args.labels.clone().unwrap_or_default(),
                    description: args.description,
                    net_satoshis: -net_out,
                    raw_tx,
                    txid,
                },
            );
            return Ok(CreateActionResult {
                txid: None,
                tx: None,
                no_send_change: None,
                send_with_results: None,
                signable_transaction: Some(SignableTransaction {
                    tx: atomic_beef,
                    reference,
                }),
            });
        }

        // Immediate finalization (used by admin minting tokens).
        {
            let mut outs = self.outputs.lock().unwrap();
            if !spent_outpoints.is_empty() {
                outs.retain(|o| !spent_outpoints.contains(&o.outpoint));
            }
            for (i, out) in requested_outputs.iter().enumerate() {
                if let Some(script) = &out.locking_script {
                    outs.push(StoredOutput {
                        basket: out.basket.clone().unwrap_or_default(),
                        outpoint: format!("{txid}.{i}"),
                        script: script.clone(),
                        satoshis: out.satoshis,
                        tags: out.tags.clone().unwrap_or_default(),
                        raw_tx: raw_tx.clone(),
                    });
                }
            }
        }

        self.actions.lock().unwrap().push(StoredAction {
            txid: txid.clone(),
            labels: args.labels.unwrap_or_default(),
            satoshis: -net_out,
            description: args.description,
        });

        Ok(CreateActionResult {
            txid: Some(txid),
            tx: None,
            no_send_change: None,
            send_with_results: None,
            signable_transaction: None,
        })
    }

    async fn sign_action(
        &self,
        args: SignActionArgs,
        _originator: Option<&str>,
    ) -> Result<SignActionResult, SdkWalletError> {
        let rec = self
            .pending
            .lock()
            .unwrap()
            .remove(&args.reference)
            .ok_or_else(|| SdkWalletError::InvalidParameter("unknown action reference".into()))?;

        {
            let mut outs = self.outputs.lock().unwrap();
            if !rec.spent_outpoints.is_empty() {
                outs.retain(|o| !rec.spent_outpoints.contains(&o.outpoint));
            }
            for (i, out) in rec.outputs.iter().enumerate() {
                if let Some(script) = &out.locking_script {
                    outs.push(StoredOutput {
                        basket: out.basket.clone().unwrap_or_default(),
                        outpoint: format!("{}.{i}", rec.txid),
                        script: script.clone(),
                        satoshis: out.satoshis,
                        tags: out.tags.clone().unwrap_or_default(),
                        raw_tx: rec.raw_tx.clone(),
                    });
                }
            }
        }

        self.actions.lock().unwrap().push(StoredAction {
            txid: rec.txid.clone(),
            labels: rec.labels,
            satoshis: rec.net_satoshis,
            description: rec.description,
        });

        Ok(SignActionResult {
            txid: Some(rec.txid),
            tx: None,
            send_with_results: None,
        })
    }

    async fn abort_action(
        &self,
        args: AbortActionArgs,
        _originator: Option<&str>,
    ) -> Result<AbortActionResult, SdkWalletError> {
        self.pending.lock().unwrap().remove(&args.reference);
        self.aborted_refs.lock().unwrap().push(args.reference);
        Ok(AbortActionResult { aborted: true })
    }

    async fn list_actions(
        &self,
        args: ListActionsArgs,
        _originator: Option<&str>,
    ) -> Result<ListActionsResult, SdkWalletError> {
        if self.fail_list_actions.load(Ordering::SeqCst) {
            return Err(SdkWalletError::Internal("simulated storage failure".into()));
        }

        let synthetic_guard = self.synthetic_actions.lock().unwrap();
        let actions_guard = self.actions.lock().unwrap();
        let source: &[StoredAction] = match synthetic_guard.as_ref() {
            Some(s) => s.as_slice(),
            None => actions_guard.as_slice(),
        };

        let matched: Vec<Action> = source
            .iter()
            .filter(|a| args.labels.iter().all(|l| a.labels.contains(l)))
            .map(|a| Action {
                txid: a.txid.clone(),
                satoshis: a.satoshis,
                status: ActionStatus::Completed,
                is_outgoing: a.satoshis < 0,
                description: a.description.clone(),
                labels: (!a.labels.is_empty()).then_some(a.labels.clone()),
                version: 0,
                lock_time: 0,
                inputs: None,
                outputs: None,
            })
            .collect();

        let total = matched.len() as u32;
        let offset = args.offset.unwrap_or(0) as usize;
        let limit = args.limit.unwrap_or(10_000) as usize;
        let page = matched.into_iter().skip(offset).take(limit).collect();

        Ok(ListActionsResult {
            total_actions: total,
            actions: page,
        })
    }

    async fn internalize_action(
        &self,
        _args: InternalizeActionArgs,
        _originator: Option<&str>,
    ) -> Result<InternalizeActionResult, SdkWalletError> {
        Ok(InternalizeActionResult { accepted: true })
    }

    async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        _originator: Option<&str>,
    ) -> Result<ListOutputsResult, SdkWalletError> {
        let outs = self.outputs.lock().unwrap();
        let mut beef = Beef::new(BEEF_V1);
        let mut has_beef = false;
        let matched: Vec<Output> = outs
            .iter()
            .filter(|o| o.basket == args.basket)
            .map(|o| {
                if !o.raw_tx.is_empty() {
                    let _ = beef.merge_raw_tx(&o.raw_tx, None);
                    has_beef = true;
                }
                Output {
                    satoshis: o.satoshis,
                    locking_script: Some(o.script.clone()),
                    spendable: true,
                    custom_instructions: None,
                    tags: (!o.tags.is_empty()).then_some(o.tags.clone()),
                    outpoint: o.outpoint.clone(),
                    labels: None,
                }
            })
            .collect();

        let total = matched.len() as u32;
        let offset = args.offset.unwrap_or(0).max(0) as usize;
        let limit = args.limit.unwrap_or(10_000) as usize;
        let page = matched.into_iter().skip(offset).take(limit).collect();

        let beef_bytes = if has_beef {
            let mut buf = Vec::new();
            beef.to_binary(&mut buf).unwrap();
            Some(buf)
        } else {
            None
        };

        Ok(ListOutputsResult {
            total_outputs: total,
            beef: beef_bytes,
            outputs: page,
        })
    }

    async fn relinquish_output(
        &self,
        _args: RelinquishOutputArgs,
        _originator: Option<&str>,
    ) -> Result<RelinquishOutputResult, SdkWalletError> {
        self.relinquished_count.fetch_add(1, Ordering::SeqCst);
        Ok(RelinquishOutputResult { relinquished: true })
    }

    async fn discover_by_identity_key(
        &self,
        _args: DiscoverByIdentityKeyArgs,
        _originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, SdkWalletError> {
        Ok(DiscoverCertificatesResult {
            total_certificates: 0,
            certificates: vec![],
        })
    }

    async fn discover_by_attributes(
        &self,
        _args: DiscoverByAttributesArgs,
        _originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, SdkWalletError> {
        Ok(DiscoverCertificatesResult {
            total_certificates: 0,
            certificates: vec![],
        })
    }

    async fn prove_certificate(
        &self,
        _args: ProveCertificateArgs,
        _originator: Option<&str>,
    ) -> Result<ProveCertificateResult, SdkWalletError> {
        Ok(ProveCertificateResult {
            keyring_for_verifier: Default::default(),
            certificate: None,
            verifier: None,
        })
    }

    async fn get_height(&self, _o: Option<&str>) -> Result<GetHeightResult, SdkWalletError> {
        Ok(GetHeightResult { height: 850_000 })
    }
    async fn get_header_for_height(
        &self,
        _a: GetHeaderArgs,
        _o: Option<&str>,
    ) -> Result<GetHeaderResult, SdkWalletError> {
        Err(SdkWalletError::NotImplemented("test".into()))
    }
    async fn get_network(&self, _o: Option<&str>) -> Result<GetNetworkResult, SdkWalletError> {
        Err(SdkWalletError::NotImplemented("test".into()))
    }
    async fn get_version(&self, _o: Option<&str>) -> Result<GetVersionResult, SdkWalletError> {
        Ok(GetVersionResult {
            version: "test".to_string(),
        })
    }
    async fn acquire_certificate(
        &self,
        _a: AcquireCertificateArgs,
        _o: Option<&str>,
    ) -> Result<Certificate, SdkWalletError> {
        Err(SdkWalletError::NotImplemented("test".into()))
    }
    async fn list_certificates(
        &self,
        _a: ListCertificatesArgs,
        _o: Option<&str>,
    ) -> Result<ListCertificatesResult, SdkWalletError> {
        Ok(ListCertificatesResult {
            total_certificates: 0,
            certificates: vec![],
        })
    }
    async fn relinquish_certificate(
        &self,
        _a: RelinquishCertificateArgs,
        _o: Option<&str>,
    ) -> Result<RelinquishCertificateResult, SdkWalletError> {
        Ok(RelinquishCertificateResult { relinquished: true })
    }
}

fn default_config() -> PermissionsManagerConfig {
    PermissionsManagerConfig::default()
}

fn config_no_metadata() -> PermissionsManagerConfig {
    PermissionsManagerConfig {
        encrypt_wallet_metadata: false,
        ..PermissionsManagerConfig::default()
    }
}

// ============================================================================
// P0-01: Cryptographic Token Verification & internalize_action Protection
// ============================================================================

#[tokio::test]
async fn test_p0_01_forged_and_tampered_permission_tokens_are_rejected() {
    let wallet = Arc::new(TestWallet::new());

    // 1. Forged raw non-PushDrop blob in admin DPACP basket.
    let raw_blob = vec![0x01, 0x02, 0x03, 0x04, 0x05];
    let (txid1, raw_tx1, _) = build_tx_and_beef(&[(raw_blob.clone(), 1)], 1, None);
    wallet.inject_output(StoredOutput {
        basket: "admin protocol-permission".to_string(),
        outpoint: format!("{txid1}.0"),
        script: raw_blob,
        satoshis: 1,
        tags: vec!["originator evil.com".to_string()],
        raw_tx: raw_tx1,
    });

    // 2. Forged PushDrop signed by an ATTACKER'S key (not wallet's derived token key).
    let attacker_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
    let encrypted_fields = vec![
        wallet
            .encrypt(
                EncryptArgs {
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: "admin permission token encryption".into(),
                    },
                    key_id: "1".into(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Self_,
                        public_key: None,
                    },
                    plaintext: b"evil.com".to_vec(),
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: Some(false),
                },
                Some(ADMIN),
            )
            .await
            .unwrap()
            .ciphertext,
        wallet
            .encrypt(
                EncryptArgs {
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: "admin permission token encryption".into(),
                    },
                    key_id: "1".into(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Self_,
                        public_key: None,
                    },
                    plaintext: b"0".to_vec(),
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: Some(false),
                },
                Some(ADMIN),
            )
            .await
            .unwrap()
            .ciphertext,
        wallet
            .encrypt(
                EncryptArgs {
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: "admin permission token encryption".into(),
                    },
                    key_id: "1".into(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Self_,
                        public_key: None,
                    },
                    plaintext: b"false".to_vec(),
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: Some(false),
                },
                Some(ADMIN),
            )
            .await
            .unwrap()
            .ciphertext,
        wallet
            .encrypt(
                EncryptArgs {
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: "admin permission token encryption".into(),
                    },
                    key_id: "1".into(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Self_,
                        public_key: None,
                    },
                    plaintext: b"1".to_vec(),
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: Some(false),
                },
                Some(ADMIN),
            )
            .await
            .unwrap()
            .ciphertext,
        wallet
            .encrypt(
                EncryptArgs {
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: "admin permission token encryption".into(),
                    },
                    key_id: "1".into(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Self_,
                        public_key: None,
                    },
                    plaintext: b"target proto".to_vec(),
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: Some(false),
                },
                Some(ADMIN),
            )
            .await
            .unwrap()
            .ciphertext,
        wallet
            .encrypt(
                EncryptArgs {
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: "admin permission token encryption".into(),
                    },
                    key_id: "1".into(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Self_,
                        public_key: None,
                    },
                    plaintext: b"self".to_vec(),
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: Some(false),
                },
                Some(ADMIN),
            )
            .await
            .unwrap()
            .ciphertext,
    ];
    let attacker_script = PushDrop::new(&attacker_wallet, None)
        .lock(
            encrypted_fields.clone(),
            Protocol {
                security_level: 2,
                protocol: "admin permission token encryption".into(),
            },
            "1",
            Counterparty {
                counterparty_type: CounterpartyType::Self_,
                public_key: None,
            },
            true,
            true,
            LockPosition::Before,
        )
        .await
        .unwrap()
        .to_binary();
    let (txid2, raw_tx2, _) = build_tx_and_beef(&[(attacker_script.clone(), 1)], 2, None);
    wallet.inject_output(StoredOutput {
        basket: "admin protocol-permission".to_string(),
        outpoint: format!("{txid2}.0"),
        script: attacker_script,
        satoshis: 1,
        tags: vec!["originator evil.com".to_string()],
        raw_tx: raw_tx2,
    });

    // 3. Valid wallet-signed PushDrop with tampered signature byte.
    let mut tampered_script = PushDrop::new(wallet.as_ref(), Some(ADMIN.to_string()))
        .lock(
            encrypted_fields,
            Protocol {
                security_level: 2,
                protocol: "admin permission token encryption".into(),
            },
            "1",
            Counterparty {
                counterparty_type: CounterpartyType::Self_,
                public_key: None,
            },
            true,
            true,
            LockPosition::Before,
        )
        .await
        .unwrap()
        .to_binary();
    // Flip a byte inside the trailing DER signature (before the drop opcodes).
    let flip_idx = tampered_script.len() - 10;
    tampered_script[flip_idx] ^= 0xFF;
    let (txid3, raw_tx3, _) = build_tx_and_beef(&[(tampered_script.clone(), 1)], 3, None);
    wallet.inject_output(StoredOutput {
        basket: "admin protocol-permission".to_string(),
        outpoint: format!("{txid3}.0"),
        script: tampered_script,
        satoshis: 1,
        tags: vec!["originator evil.com".to_string()],
        raw_tx: raw_tx3,
    });

    let found = token_crud::lookup_permission_tokens(
        wallet.as_ref(),
        PermissionType::ProtocolPermission,
        "evil.com",
        ADMIN,
        &TokenLookupFilters::default(),
    )
    .await
    .unwrap();
    assert!(
        found.is_empty(),
        "all forged/wrong-pubkey/tampered-sig tokens MUST be rejected, got {}",
        found.len()
    );
}

#[tokio::test]
async fn test_p0_01_internalize_action_blocks_admin_default_and_enforces_dbap() {
    let wallet = Arc::new(TestWallet::new());
    let mut cfg = default_config();
    cfg.require_label_access_for_actions = false; // Even when disabled, admin labels must be blocked!
    let mgr = WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), cfg);

    // Non-admin targeting admin basket -> blocked.
    let err_admin_basket = mgr
        .internalize_action(
            InternalizeActionArgs {
                tx: vec![0x01],
                outputs: vec![InternalizeOutput::BasketInsertion {
                    output_index: 0,
                    insertion: BasketInsertion {
                        basket: "admin protocol-permission".to_string(),
                        custom_instructions: None,
                        tags: vec![],
                    },
                }],
                description: "inject forged token".to_string(),
                labels: Some(vec![]),
                seek_permission: Some(true).into(),
            },
            Some("attacker.com"),
        )
        .await;
    assert!(
        err_admin_basket.is_err(),
        "non-admin internalize_action into admin basket must fail"
    );

    // Non-admin targeting `default` basket -> blocked.
    let err_default_basket = mgr
        .internalize_action(
            InternalizeActionArgs {
                tx: vec![0x01],
                outputs: vec![InternalizeOutput::BasketInsertion {
                    output_index: 0,
                    insertion: BasketInsertion {
                        basket: "default".to_string(),
                        custom_instructions: None,
                        tags: vec![],
                    },
                }],
                description: "touch default change".to_string(),
                labels: Some(vec![]),
                seek_permission: Some(true).into(),
            },
            Some("attacker.com"),
        )
        .await;
    assert!(
        err_default_basket.is_err(),
        "non-admin internalize_action into default basket must fail"
    );

    // Non-admin targeting admin label -> blocked even when require_label_access_for_actions=false.
    let err_admin_label = mgr
        .internalize_action(
            InternalizeActionArgs {
                tx: vec![0x01],
                outputs: vec![],
                description: "spoof label".to_string(),
                labels: Some(vec!["admin originator victim.com".to_string()]),
                seek_permission: Some(true).into(),
            },
            Some("attacker.com"),
        )
        .await;
    assert!(
        err_admin_label.is_err(),
        "non-admin internalize_action with admin label must fail"
    );

    // Non-admin targeting normal basket without DBAP grant -> denied.
    let err_no_dbap = mgr
        .internalize_action(
            InternalizeActionArgs {
                tx: vec![0x01],
                outputs: vec![InternalizeOutput::BasketInsertion {
                    output_index: 0,
                    insertion: BasketInsertion {
                        basket: "my-tokens".to_string(),
                        custom_instructions: Some("secret-note".to_string()),
                        tags: vec![],
                    },
                }],
                description: "deposit token".to_string(),
                labels: Some(vec![]),
                seek_permission: Some(false).into(),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        err_no_dbap.is_err(),
        "non-admin internalize_action into normal basket requires DBAP"
    );

    // Grant DBAP for "my-tokens" -> succeeds.
    token_crud::create_permission_token(
        wallet.as_ref(),
        &PermissionRequest {
            permission_type: PermissionType::BasketAccess,
            originator: "app.com".into(),
            basket_name: Some("my-tokens".into()),
            protocol: None,
            security_level: None,
            counterparty: None,
            privileged: None,
            cert_type: None,
            cert_fields: None,
            verifier: None,
            amount: None,
            description: None,
            labels: None,
            is_new_user: false,
        },
        None,
        ADMIN,
    )
    .await
    .unwrap();

    let ok = mgr
        .internalize_action(
            InternalizeActionArgs {
                tx: vec![0x01],
                outputs: vec![InternalizeOutput::BasketInsertion {
                    output_index: 0,
                    insertion: BasketInsertion {
                        basket: "my-tokens".to_string(),
                        custom_instructions: Some("secret-note".to_string()),
                        tags: vec![],
                    },
                }],
                description: "deposit token".to_string(),
                labels: Some(vec![]),
                seek_permission: Some(false).into(),
            },
            Some("app.com"),
        )
        .await;
    assert!(ok.is_ok(), "granted DBAP should allow internalize_action");
}

// ============================================================================
// P0-04: Strict BRC-73 Originator Normalization & Admin-Bypass Prevention
// ============================================================================

#[tokio::test]
async fn test_p0_04_strict_brc73_originator_validation_blocks_spoofing() {
    for bad in [
        "",
        "evil.com@admin.atlas.test/foo",
        "https://admin.atlas.test",
        "http://admin.atlas.test",
        "admin.atlas.test/path",
        "admin.atlas.test?a=1",
        "admin.atlas.test#frag",
        "admin.atlas.test:0",
        "admin.atlas.test:99999",
        "admin.atlas.test:abc",
        "127.0.0.1",
        "[::1]",
        "evil..com",
        "-bad.com",
        "bad-.com",
        "evil.com\\admin.atlas.test",
        "admin.atlas.test ",
    ] {
        assert!(
            prepare_originator(bad).is_err(),
            "malformed/spoofed originator must fail prepare_originator: {bad:?}"
        );
        assert_eq!(
            normalize_originator(bad),
            "",
            "normalize_originator must fail closed to empty string: {bad:?}"
        );
        assert!(
            !is_admin_originator(bad, ADMIN),
            "spoofed originator must NEVER match admin: {bad:?}"
        );
    }

    // Valid ports strip to canonical lowercase portless host.
    let p1 = prepare_originator("App.Example.COM:8080").unwrap();
    let p2 = prepare_originator("app.example.com:9090").unwrap();
    assert_eq!(p1.canonical, "app.example.com");
    assert_eq!(p1.canonical, p2.canonical);
    assert!(is_admin_originator("ADMIN.ATLAS.TEST:8443", ADMIN));

    // WalletPermissionsManager rejects spoofed originator on method entry.
    let wallet = Arc::new(TestWallet::new());
    let mgr = WalletPermissionsManager::new(wallet, ADMIN.to_string(), default_config());
    let err = mgr
        .encrypt(
            EncryptArgs {
                protocol_id: Protocol {
                    security_level: 0,
                    protocol: "open proto".into(),
                },
                key_id: "1".into(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                plaintext: b"hi".to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: Some(false),
            },
            Some("evil.com@admin.atlas.test/foo"),
        )
        .await;
    assert!(err.is_err(), "spoofed admin originator must be rejected");
}

// ============================================================================
// P0-05, #61, #62: DSAP Spending Cap, Fee-Only, Overflow, Concurrency, Pagination
// ============================================================================

#[tokio::test]
async fn test_p0_05_dsap_port_bypass_overflow_fee_only_and_fail_closed() {
    let wallet = Arc::new(TestWallet::new());
    let mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());

    // Mint a 1000-sat DSAP token for canonical "app.com".
    token_crud::create_permission_token(
        wallet.as_ref(),
        &PermissionRequest {
            permission_type: PermissionType::SpendingAuthorization,
            originator: "app.com".into(),
            amount: Some(1000),
            protocol: None,
            security_level: None,
            counterparty: None,
            privileged: None,
            basket_name: None,
            cert_type: None,
            cert_fields: None,
            verifier: None,
            description: None,
            labels: None,
            is_new_user: false,
        },
        Some(0),
        ADMIN,
    )
    .await
    .unwrap();

    // Spend 600 sats via "app.com:8080" -> OK.
    mgr.create_action(
        CreateActionArgs {
            description: "spend 1".into(),
            input_beef: None,
            inputs: None,
            outputs: Some(vec![CreateActionOutput {
                locking_script: Some(p2pkh_script(1)),
                satoshis: 600,
                output_description: "out 1".into(),
                basket: None,
                custom_instructions: None,
                tags: None,
            }]),
            lock_time: None,
            version: None,
            labels: None,
            options: None,
            reference: None,
        },
        Some("app.com:8080"),
    )
    .await
    .expect("600 sat spend under 1000 cap should succeed");

    // Spend 500 sats via "app.com:9090" -> MUST FAIL (same canonical "app.com", 600 + 500 > 1000).
    let over_cap = mgr
        .create_action(
            CreateActionArgs {
                description: "spend 2".into(),
                input_beef: None,
                inputs: None,
                outputs: Some(vec![CreateActionOutput {
                    locking_script: Some(p2pkh_script(2)),
                    satoshis: 500,
                    output_description: "out 2".into(),
                    basket: None,
                    custom_instructions: None,
                    tags: None,
                }]),
                lock_time: None,
                version: None,
                labels: None,
                options: None,
                reference: None,
            },
            Some("app.com:9090"),
        )
        .await;
    assert!(
        over_cap.is_err(),
        "port-switching spend bypass must fail against canonical cap"
    );

    // u64 output satoshi overflow -> MUST FAIL (never wrap!).
    let overflow = mgr
        .create_action(
            CreateActionArgs {
                description: "overflow".into(),
                input_beef: None,
                inputs: None,
                outputs: Some(vec![
                    CreateActionOutput {
                        locking_script: Some(p2pkh_script(3)),
                        satoshis: u64::MAX,
                        output_description: "o1".into(),
                        basket: None,
                        custom_instructions: None,
                        tags: None,
                    },
                    CreateActionOutput {
                        locking_script: Some(p2pkh_script(4)),
                        satoshis: 10,
                        output_description: "o2".into(),
                        basket: None,
                        custom_instructions: None,
                        tags: None,
                    },
                ]),
                lock_time: None,
                version: None,
                labels: None,
                options: None,
                reference: None,
            },
            Some("app.com"),
        )
        .await;
    assert!(
        overflow.is_err(),
        "u64 output satoshi sum overflow must fail"
    );

    // Fee-only / 0-satoshi output action when inner tx charges 500-sat fee (600 + 500 > 1000) -> MUST FAIL!
    *wallet.simulated_input_satoshis.lock().unwrap() = Some(500);
    let fee_over = mgr
        .create_action(
            CreateActionArgs {
                description: "fee-only drain".into(),
                input_beef: None,
                inputs: None,
                outputs: Some(vec![CreateActionOutput {
                    locking_script: Some(p2pkh_script(5)),
                    satoshis: 0,
                    output_description: "0-sat output".into(),
                    basket: None,
                    custom_instructions: None,
                    tags: None,
                }]),
                lock_time: None,
                version: None,
                labels: None,
                options: None,
                reference: None,
            },
            Some("app.com"),
        )
        .await;
    *wallet.simulated_input_satoshis.lock().unwrap() = None;
    assert!(
        fee_over.is_err(),
        "0-sat output with fee exceeding remaining cap must be rejected and aborted"
    );

    // Fail-closed when `list_actions` errors during `query_spent_since`!
    wallet.fail_list_actions.store(true, Ordering::SeqCst);
    let storage_err = mgr
        .create_action(
            CreateActionArgs {
                description: "spend during storage error".into(),
                input_beef: None,
                inputs: None,
                outputs: Some(vec![CreateActionOutput {
                    locking_script: Some(p2pkh_script(6)),
                    satoshis: 10,
                    output_description: "small out".into(),
                    basket: None,
                    custom_instructions: None,
                    tags: None,
                }]),
                lock_time: None,
                version: None,
                labels: None,
                options: None,
                reference: None,
            },
            Some("app.com"),
        )
        .await;
    wallet.fail_list_actions.store(false, Ordering::SeqCst);
    assert!(
        storage_err.is_err(),
        "list_actions failure must fail closed (never treat spent as 0)"
    );
}

#[tokio::test]
async fn test_p0_05_concurrent_create_action_dsap_serialized() {
    let wallet = Arc::new(TestWallet::new());
    let mgr = Arc::new(WalletPermissionsManager::new(
        wallet.clone(),
        ADMIN.to_string(),
        config_no_metadata(),
    ));

    // Mint a 1000-sat DSAP token.
    token_crud::create_permission_token(
        wallet.as_ref(),
        &PermissionRequest {
            permission_type: PermissionType::SpendingAuthorization,
            originator: "racer.com".into(),
            amount: Some(1000),
            protocol: None,
            security_level: None,
            counterparty: None,
            privileged: None,
            basket_name: None,
            cert_type: None,
            cert_fields: None,
            verifier: None,
            description: None,
            labels: None,
            is_new_user: false,
        },
        Some(0),
        ADMIN,
    )
    .await
    .unwrap();

    // Launch two concurrent 700-sat spends -> per-originator DSAP lock ensures
    // exactly 1 succeeds and 1 fails (total spend <= 1000, never 1400!).
    let m1 = mgr.clone();
    let m2 = mgr.clone();
    let (r1, r2) = tokio::join!(
        async move {
            m1.create_action(
                CreateActionArgs {
                    description: "race 1".into(),
                    input_beef: None,
                    inputs: None,
                    outputs: Some(vec![CreateActionOutput {
                        locking_script: Some(p2pkh_script(10)),
                        satoshis: 700,
                        output_description: "r1".into(),
                        basket: None,
                        custom_instructions: None,
                        tags: None,
                    }]),
                    lock_time: None,
                    version: None,
                    labels: None,
                    options: None,
                    reference: None,
                },
                Some("racer.com"),
            )
            .await
        },
        async move {
            m2.create_action(
                CreateActionArgs {
                    description: "race 2".into(),
                    input_beef: None,
                    inputs: None,
                    outputs: Some(vec![CreateActionOutput {
                        locking_script: Some(p2pkh_script(11)),
                        satoshis: 700,
                        output_description: "r2".into(),
                        basket: None,
                        custom_instructions: None,
                        tags: None,
                    }]),
                    lock_time: None,
                    version: None,
                    labels: None,
                    options: None,
                    reference: None,
                },
                Some("racer.com"),
            )
            .await
        }
    );

    let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    assert_eq!(
        ok_count, 1,
        "concurrent DSAP spends must be serialized: exactly 1 of 2 700-sat spends under 1000 cap may succeed"
    );
}

#[tokio::test]
async fn test_issue_62_query_spent_since_paginates_past_10000_actions() {
    let wallet = Arc::new(TestWallet::new());
    let now = chrono::Utc::now();
    let month_label = format!("admin month {:04}-{:02}", now.year(), now.month());
    let orig_label = "admin originator heavy.com".to_string();

    // Populate 10,050 distinct 1-sat spend actions across 2 pages (> 10,000 limit).
    let actions: Vec<StoredAction> = (0..10_050u32)
        .map(|i| StoredAction {
            txid: format!("{i:064x}"),
            labels: vec![orig_label.clone(), month_label.clone()],
            satoshis: -1,
            description: String::new(),
        })
        .collect();
    *wallet.synthetic_actions.lock().unwrap() = Some(actions);

    let spent = token_crud::query_spent_since(wallet.as_ref(), "heavy.com", ADMIN)
        .await
        .unwrap();
    assert_eq!(
        spent, 10_050,
        "query_spent_since must paginate past 10,000 items without truncating"
    );
}

// ============================================================================
// P0-06: sign_action / abort_action Cross-Originator Binding & Forced Unprocessed
// ============================================================================

#[tokio::test]
async fn test_p0_06_cross_originator_sign_and_abort_blocked_and_tamper_aborted() {
    let wallet = Arc::new(TestWallet::new());
    let mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());

    // Mint DSAP for victim.com.
    token_crud::create_permission_token(
        wallet.as_ref(),
        &PermissionRequest {
            permission_type: PermissionType::SpendingAuthorization,
            originator: "victim.com".into(),
            amount: Some(5000),
            protocol: None,
            security_level: None,
            counterparty: None,
            privileged: None,
            basket_name: None,
            cert_type: None,
            cert_fields: None,
            verifier: None,
            description: None,
            labels: None,
            is_new_user: false,
        },
        Some(0),
        ADMIN,
    )
    .await
    .unwrap();

    // Victim stages an unsigned action (`sign_and_process = false`).
    let created = mgr
        .create_action(
            CreateActionArgs {
                description: "victim staged".into(),
                input_beef: None,
                inputs: None,
                outputs: Some(vec![CreateActionOutput {
                    locking_script: Some(p2pkh_script(21)),
                    satoshis: 100,
                    output_description: "v out".into(),
                    basket: None,
                    custom_instructions: None,
                    tags: None,
                }]),
                lock_time: None,
                version: None,
                labels: None,
                options: Some(CreateActionOptions {
                    sign_and_process: Some(false).into(),
                    ..Default::default()
                }),
                reference: None,
            },
            Some("victim.com"),
        )
        .await
        .expect("victim create_action should return signable tx");

    let reference = created
        .signable_transaction
        .expect("signable_transaction expected")
        .reference;

    // Attacker tries to sign_action with victim's reference -> REJECTED.
    let hijack_sign = mgr
        .sign_action(
            SignActionArgs {
                reference: reference.clone(),
                spends: HashMap::new(),
                options: None,
            },
            Some("attacker.com"),
        )
        .await;
    assert!(
        hijack_sign.is_err(),
        "cross-originator sign_action must be rejected"
    );

    // Attacker tries to abort_action with victim's reference -> REJECTED.
    let hijack_abort = mgr
        .abort_action(
            AbortActionArgs {
                reference: reference.clone(),
            },
            Some("attacker.com"),
        )
        .await;
    assert!(
        hijack_abort.is_err(),
        "cross-originator abort_action must be rejected"
    );

    // Victim CAN sign its own reference -> SUCCEEDS.
    let ok_sign = mgr
        .sign_action(
            SignActionArgs {
                reference,
                spends: HashMap::new(),
                options: None,
            },
            Some("victim.com"),
        )
        .await;
    assert!(ok_sign.is_ok(), "victim should sign its own pending action");

    // Forced `sign_and_process = false` catches tampered outputs even when caller requests `sign_and_process = true`!
    *wallet.tamper_signable_outputs.lock().unwrap() = Some(vec![(p2pkh_script(0x99), 100)]);
    let tampered = mgr
        .create_action(
            CreateActionArgs {
                description: "victim tampered".into(),
                input_beef: None,
                inputs: None,
                outputs: Some(vec![CreateActionOutput {
                    locking_script: Some(p2pkh_script(0x22)),
                    satoshis: 100,
                    output_description: "v out".into(),
                    basket: None,
                    custom_instructions: None,
                    tags: None,
                }]),
                lock_time: None,
                version: None,
                labels: None,
                options: Some(CreateActionOptions {
                    sign_and_process: Some(true).into(),
                    ..Default::default()
                }),
                reference: None,
            },
            Some("victim.com"),
        )
        .await;
    *wallet.tamper_signable_outputs.lock().unwrap() = None;
    assert!(
        tampered.is_err(),
        "tampered output must be detected via forced sign_and_process=false"
    );
    assert!(
        !wallet.aborted_refs.lock().unwrap().is_empty(),
        "manager must abort tampered staged transaction"
    );
}

// ============================================================================
// P0-07 & #72: P-Module Multi-Word Parsing, Fail-Closed Unregistered, Callbacks
// ============================================================================

struct TestPModule {
    allow: AtomicBool,
    requests_seen: Mutex<Vec<String>>,
    responses_seen: AtomicUsize,
}

#[async_trait]
impl PermissionsModule for TestPModule {
    async fn on_request(
        &self,
        request: &PermissionRequest,
        originator: &str,
    ) -> Result<PermissionResponse, ToolboxWalletError> {
        self.requests_seen.lock().unwrap().push(format!(
            "{}:{:?}",
            originator,
            request
                .protocol
                .as_deref()
                .or(request.basket_name.as_deref())
        ));
        if !self.allow.load(Ordering::SeqCst) {
            return Ok(PermissionResponse::Deny {
                reason: "denied by P-module".into(),
            });
        }
        Ok(PermissionResponse::Grant { expiry: None })
    }

    async fn on_response(
        &self,
        _request: &PermissionRequest,
        result: serde_json::Value,
        _originator: &str,
    ) -> Result<serde_json::Value, ToolboxWalletError> {
        self.responses_seen.fetch_add(1, Ordering::SeqCst);
        Ok(result)
    }
}

#[tokio::test]
async fn test_p0_07_p_module_scheme_parsing_fail_closed_and_dispatch() {
    assert_eq!(detect_p_module_scheme("p btms mint"), Some("btms"));
    assert_eq!(detect_p_module_scheme("p btms"), Some("btms"));
    assert_eq!(detect_p_module_scheme("p   btms   mint"), Some("btms"));
    assert_eq!(detect_p_module_scheme("p "), None);
    assert_eq!(detect_p_module_scheme("p   "), None);
    assert_eq!(detect_p_module_scheme("protocol"), None);

    let wallet = Arc::new(TestWallet::new());
    let mut mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());

    // Unregistered `"p unknown mint"` fails closed even at security level 0!
    let unreg_proto = mgr
        .encrypt(
            EncryptArgs {
                protocol_id: Protocol {
                    security_level: 0,
                    protocol: "p unknown mint".into(),
                },
                key_id: "1".into(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                plaintext: b"hello".to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: Some(false),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        unreg_proto.is_err(),
        "unregistered p-module protocol must fail closed even at security level 0"
    );

    // Unregistered `"p unknown basket"` fails closed on list_outputs.
    let unreg_basket = mgr
        .list_outputs(
            ListOutputsArgs {
                basket: "p unknown basket".into(),
                tags: vec![],
                tag_query_mode: None,
                include: None,
                include_custom_instructions: Some(false).into(),
                include_tags: Some(false).into(),
                include_labels: Some(false).into(),
                limit: None,
                offset: None,
                seek_permission: Some(false).into(),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        unreg_basket.is_err(),
        "unregistered p-module basket must fail closed"
    );

    // Register a "btms" P-module that initially denies.
    let module = Arc::new(TestPModule {
        allow: AtomicBool::new(false),
        requests_seen: Mutex::new(Vec::new()),
        responses_seen: AtomicUsize::new(0),
    });
    mgr.register_module("btms".to_string(), module.clone());
    assert!(mgr.has_permission_module("btms"));

    // Multi-word `"p btms mint"` resolves to `"btms"` and invokes on_request -> denied!
    let denied = mgr
        .encrypt(
            EncryptArgs {
                protocol_id: Protocol {
                    security_level: 0,
                    protocol: "p btms mint".into(),
                },
                key_id: "1".into(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                plaintext: b"hello".to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: Some(false),
            },
            Some("app.com"),
        )
        .await;
    assert!(denied.is_err(), "P-module denial must block the operation");
    assert_eq!(module.requests_seen.lock().unwrap().len(), 1);
    assert_eq!(module.responses_seen.load(Ordering::SeqCst), 0);

    // Allow in P-module -> `"p btms mint"` now succeeds and invokes on_response!
    module.allow.store(true, Ordering::SeqCst);
    let allowed = mgr
        .encrypt(
            EncryptArgs {
                protocol_id: Protocol {
                    security_level: 0,
                    protocol: "p btms mint".into(),
                },
                key_id: "1".into(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                plaintext: b"hello".to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: Some(false),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        allowed.is_ok(),
        "P-module approval must allow multi-word p-module protocol"
    );
    assert_eq!(
        module.responses_seen.load(Ordering::SeqCst),
        1,
        "P-module on_response hook must be invoked after inner wallet call"
    );
}

// ============================================================================
// P0-09 & #35: DCAP cert_fields Subset Enforcement
// ============================================================================

#[tokio::test]
async fn test_p0_09_dcap_cert_fields_subset_enforced() {
    let wallet = Arc::new(TestWallet::new());
    let mgr = WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), default_config());

    let verifier_pk = PrivateKey::from_random()
        .unwrap()
        .to_public_key()
        .to_der_hex();

    let cert_type_bytes = [0x42u8; 32];
    let cert_type_b64 = base64::engine::general_purpose::STANDARD.encode(cert_type_bytes);

    // Grant DCAP for ONLY `["name"]`.
    token_crud::create_permission_token(
        wallet.as_ref(),
        &PermissionRequest {
            permission_type: PermissionType::CertificateAccess,
            originator: "app.com".into(),
            cert_type: Some(cert_type_b64),
            cert_fields: Some(vec!["name".into()]),
            verifier: Some(verifier_pk.clone()),
            privileged: Some(false),
            protocol: None,
            security_level: None,
            counterparty: None,
            basket_name: None,
            amount: None,
            description: None,
            labels: None,
            is_new_user: false,
        },
        None,
        ADMIN,
    )
    .await
    .unwrap();

    let verifier_pubkey =
        bsv::primitives::public_key::PublicKey::from_string(&verifier_pk).unwrap();
    let make_cert = || Certificate {
        cert_type: bsv::wallet::interfaces::CertificateType(cert_type_bytes),
        serial_number: bsv::wallet::interfaces::SerialNumber([2u8; 32]),
        subject: PrivateKey::from_random().unwrap().to_public_key(),
        certifier: PrivateKey::from_random().unwrap().to_public_key(),
        revocation_outpoint: None,
        fields: None,
        signature: None,
    };

    // Requesting `["name"]` succeeds!
    mgr.prove_certificate(
        ProveCertificateArgs {
            certificate: make_cert().into(),
            fields_to_reveal: vec!["name".into()],
            verifier: verifier_pubkey.clone(),
            privileged: Some(false).into(),
            privileged_reason: None,
        },
        Some("app.com"),
    )
    .await
    .expect("token granting ['name'] must satisfy ['name']");

    // Requesting `["name", "ssn"]` MUST BE REJECTED!
    let escalated = mgr
        .prove_certificate(
            ProveCertificateArgs {
                certificate: make_cert().into(),
                fields_to_reveal: vec!["name".into(), "ssn".into()],
                verifier: verifier_pubkey,
                privileged: Some(false).into(),
                privileged_reason: None,
            },
            Some("app.com"),
        )
        .await;
    assert!(
        escalated.is_err(),
        "token granting only ['name'] MUST NOT satisfy ['name', 'ssn']"
    );
}

// ============================================================================
// P0-10: Method-Level Gaps (list_actions, get_public_key, linkage, discover, seek_permission)
// ============================================================================

struct CountingDenyCallbacks {
    fired: Arc<AtomicUsize>,
}

#[async_trait]
impl PermissionCallbacks for CountingDenyCallbacks {
    async fn on_protocol_permission_requested(
        &self,
        _request: &PermissionRequest,
    ) -> Result<PermissionResponse, ToolboxWalletError> {
        self.fired.fetch_add(1, Ordering::SeqCst);
        Ok(PermissionResponse::Deny {
            reason: "denied by test".into(),
        })
    }

    async fn on_basket_access_requested(
        &self,
        _request: &PermissionRequest,
    ) -> Result<PermissionResponse, ToolboxWalletError> {
        self.fired.fetch_add(1, Ordering::SeqCst);
        Ok(PermissionResponse::Deny {
            reason: "denied by test".into(),
        })
    }

    async fn on_certificate_access_requested(
        &self,
        _request: &PermissionRequest,
    ) -> Result<PermissionResponse, ToolboxWalletError> {
        self.fired.fetch_add(1, Ordering::SeqCst);
        Ok(PermissionResponse::Deny {
            reason: "denied by test".into(),
        })
    }

    async fn on_spending_authorization_requested(
        &self,
        _request: &PermissionRequest,
    ) -> Result<PermissionResponse, ToolboxWalletError> {
        self.fired.fetch_add(1, Ordering::SeqCst);
        Ok(PermissionResponse::Deny {
            reason: "denied by test".into(),
        })
    }

    async fn on_grouped_permission_requested(
        &self,
        _grouped: &GroupedPermissions,
        _originator: &str,
    ) -> Result<Vec<PermissionResponse>, ToolboxWalletError> {
        self.fired.fetch_add(1, Ordering::SeqCst);
        Ok(vec![])
    }

    async fn on_counterparty_permission_requested(
        &self,
        _request: &PermissionRequest,
    ) -> Result<PermissionResponse, ToolboxWalletError> {
        self.fired.fetch_add(1, Ordering::SeqCst);
        Ok(PermissionResponse::Deny {
            reason: "denied by test".into(),
        })
    }
}

struct EphemeralThenDenyCallbacks {
    count: Arc<AtomicUsize>,
}

#[async_trait]
impl PermissionCallbacks for EphemeralThenDenyCallbacks {
    async fn on_protocol_permission_requested(
        &self,
        _request: &PermissionRequest,
    ) -> Result<PermissionResponse, ToolboxWalletError> {
        let n = self.count.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            Ok(PermissionResponse::EphemeralGrant)
        } else {
            Ok(PermissionResponse::Deny {
                reason: "denied on second call".into(),
            })
        }
    }

    async fn on_basket_access_requested(
        &self,
        _request: &PermissionRequest,
    ) -> Result<PermissionResponse, ToolboxWalletError> {
        Ok(PermissionResponse::Deny {
            reason: "denied".into(),
        })
    }

    async fn on_certificate_access_requested(
        &self,
        _request: &PermissionRequest,
    ) -> Result<PermissionResponse, ToolboxWalletError> {
        Ok(PermissionResponse::Deny {
            reason: "denied".into(),
        })
    }

    async fn on_spending_authorization_requested(
        &self,
        _request: &PermissionRequest,
    ) -> Result<PermissionResponse, ToolboxWalletError> {
        Ok(PermissionResponse::Deny {
            reason: "denied".into(),
        })
    }

    async fn on_grouped_permission_requested(
        &self,
        _grouped: &GroupedPermissions,
        _originator: &str,
    ) -> Result<Vec<PermissionResponse>, ToolboxWalletError> {
        Ok(vec![])
    }

    async fn on_counterparty_permission_requested(
        &self,
        _request: &PermissionRequest,
    ) -> Result<PermissionResponse, ToolboxWalletError> {
        Ok(PermissionResponse::Deny {
            reason: "denied".into(),
        })
    }
}

#[tokio::test]
async fn test_p0_10_method_level_permission_enforcement() {
    let wallet = Arc::new(TestWallet::new());
    let mut mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());

    // 1. list_actions with empty labels rejected for non-admin.
    let empty_list = mgr
        .list_actions(
            ListActionsArgs {
                labels: vec![],
                label_query_mode: None,
                include_labels: Some(true).into(),
                include_inputs: Some(false).into(),
                include_outputs: Some(false).into(),
                include_input_source_locking_scripts: Some(false).into(),
                include_input_unlocking_scripts: Some(false).into(),
                include_output_locking_scripts: Some(false).into(),
                limit: None,
                offset: None,
                seek_permission: Some(false).into(),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        empty_list.is_err(),
        "non-admin list_actions with empty labels must be rejected"
    );

    // 2. list_actions strips admin* labels from results for non-admin.
    wallet.push_action_raw(StoredAction {
        txid: "aa".repeat(32),
        labels: vec![
            "public-tag".to_string(),
            "admin originator secret.com".to_string(),
        ],
        satoshis: -10,
        description: "desc".to_string(),
    });
    token_crud::create_permission_token(
        wallet.as_ref(),
        &PermissionRequest {
            permission_type: PermissionType::ProtocolPermission,
            originator: "app.com".into(),
            protocol: Some("action label public-tag".into()),
            security_level: Some(1),
            counterparty: None,
            privileged: Some(false),
            basket_name: None,
            cert_type: None,
            cert_fields: None,
            verifier: None,
            amount: None,
            description: None,
            labels: None,
            is_new_user: false,
        },
        None,
        ADMIN,
    )
    .await
    .unwrap();
    let listed = mgr
        .list_actions(
            ListActionsArgs {
                labels: vec!["public-tag".into()],
                label_query_mode: None,
                include_labels: Some(true).into(),
                include_inputs: Some(false).into(),
                include_outputs: Some(false).into(),
                include_input_source_locking_scripts: Some(false).into(),
                include_input_unlocking_scripts: Some(false).into(),
                include_output_locking_scripts: Some(false).into(),
                limit: None,
                offset: None,
                seek_permission: Some(false).into(),
            },
            Some("app.com"),
        )
        .await
        .unwrap();
    assert_eq!(listed.actions.len(), 1);
    let ret_labels = listed.actions[0].labels.clone().unwrap_or_default();
    assert!(
        ret_labels.iter().all(|l| !l.starts_with("admin")),
        "admin* labels must be stripped from list_actions output: {ret_labels:?}"
    );

    // 3. get_public_key(identity_key: true) requires [1, "identity key retrieval"].
    let id_denied = mgr
        .get_public_key(
            GetPublicKeyArgs {
                identity_key: true,
                protocol_id: None,
                key_id: None,
                counterparty: None,
                privileged: false,
                privileged_reason: None,
                for_self: None,
                seek_permission: Some(false),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        id_denied.is_err(),
        "get_public_key(identity_key: true) must require DPACP"
    );

    // get_public_key(identity_key: false, protocol_id: None) fails closed.
    let no_proto = mgr
        .get_public_key(
            GetPublicKeyArgs {
                identity_key: false,
                protocol_id: None,
                key_id: None,
                counterparty: None,
                privileged: false,
                privileged_reason: None,
                for_self: None,
                seek_permission: Some(false),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        no_proto.is_err(),
        "get_public_key without identity_key or protocol_id must fail closed"
    );

    // 4. reveal_specific_key_linkage blocks admin* protocols.
    let verifier = PrivateKey::from_random().unwrap().to_public_key();
    let admin_link = mgr
        .reveal_specific_key_linkage(
            RevealSpecificKeyLinkageArgs {
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                verifier: verifier.clone(),
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "admin permission token encryption".into(),
                },
                key_id: "1".into(),
                privileged: Some(false),
                privileged_reason: None,
            },
            Some("app.com"),
        )
        .await;
    assert!(
        admin_link.is_err(),
        "reveal_specific_key_linkage must block admin protocols"
    );

    // 5. discover_by_identity_key requires DPACP [1, "identity resolution"].
    let disc_denied = mgr
        .discover_by_identity_key(
            DiscoverByIdentityKeyArgs {
                identity_key: verifier,
                limit: None,
                offset: None,
                seek_permission: Some(false),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        disc_denied.is_err(),
        "discover_by_identity_key must require identity resolution DPACP"
    );

    // Grant [1, "identity resolution"] -> discover_by_identity_key succeeds!
    token_crud::create_permission_token(
        wallet.as_ref(),
        &PermissionRequest {
            permission_type: PermissionType::ProtocolPermission,
            originator: "app.com".into(),
            protocol: Some("identity resolution".into()),
            security_level: Some(1),
            counterparty: None,
            privileged: Some(false),
            basket_name: None,
            cert_type: None,
            cert_fields: None,
            verifier: None,
            amount: None,
            description: None,
            labels: None,
            is_new_user: false,
        },
        None,
        ADMIN,
    )
    .await
    .unwrap();
    let disc_ok = mgr
        .discover_by_identity_key(
            DiscoverByIdentityKeyArgs {
                identity_key: PrivateKey::from_random().unwrap().to_public_key(),
                limit: None,
                offset: None,
                seek_permission: Some(false),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        disc_ok.is_ok(),
        "granted identity resolution DPACP should allow discover_by_identity_key"
    );

    // 6. seek_permission = false skips callbacks completely!
    let cb_fired = Arc::new(AtomicUsize::new(0));
    mgr.bind_callback(Arc::new(CountingDenyCallbacks {
        fired: cb_fired.clone(),
    }));
    let silent_deny = mgr
        .encrypt(
            EncryptArgs {
                protocol_id: Protocol {
                    security_level: 1,
                    protocol: "ungranted proto".into(),
                },
                key_id: "1".into(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                plaintext: b"x".to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: Some(false),
            },
            Some("app.com"),
        )
        .await;
    assert!(silent_deny.is_err());
    assert_eq!(
        cb_fired.load(Ordering::SeqCst),
        0,
        "seek_permission=false must NOT fire permission callback"
    );

    // 7. Admin protocol blocked even at security_level == 0!
    let admin_sec0 = mgr
        .encrypt(
            EncryptArgs {
                protocol_id: Protocol {
                    security_level: 0,
                    protocol: "admin secret".into(),
                },
                key_id: "1".into(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                plaintext: b"x".to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: Some(true),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        admin_sec0.is_err(),
        "admin protocol must be blocked even at security level 0"
    );
}

// ============================================================================
// P0-11, P1-01, #36, P1-07: On-Chain PushDrop Spend Revocation, Ephemeral Grant,
// Cache Invalidation, and Cancel-Safe Deduplication
// ============================================================================

#[tokio::test]
async fn test_p0_11_p1_01_onchain_revocation_cache_invalidation_and_ephemeral_not_cached() {
    let wallet = Arc::new(TestWallet::new());
    let mut mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());

    // Mint a persistent protocol token for app.com.
    token_crud::create_permission_token(
        wallet.as_ref(),
        &PermissionRequest {
            permission_type: PermissionType::ProtocolPermission,
            originator: "app.com".into(),
            protocol: Some("revocable proto".into()),
            security_level: Some(1),
            counterparty: None,
            privileged: Some(false),
            basket_name: None,
            cert_type: None,
            cert_fields: None,
            verifier: None,
            amount: None,
            description: None,
            labels: None,
            is_new_user: false,
        },
        None,
        ADMIN,
    )
    .await
    .unwrap();

    // First call succeeds and populates cache.
    mgr.encrypt(
        EncryptArgs {
            protocol_id: Protocol {
                security_level: 1,
                protocol: "revocable proto".into(),
            },
            key_id: "1".into(),
            counterparty: Counterparty {
                counterparty_type: CounterpartyType::Self_,
                public_key: None,
            },
            plaintext: b"hello".to_vec(),
            privileged: false,
            privileged_reason: None,
            seek_permission: Some(false),
        },
        Some("app.com"),
    )
    .await
    .expect("should succeed before revocation");

    // Revoke via on-chain PushDrop UTXO spend!
    let tokens = token_crud::list_protocol_permissions(wallet.as_ref(), "app.com", ADMIN)
        .await
        .unwrap();
    assert_eq!(tokens.len(), 1);
    mgr.revoke_permission(
        &tokens[0].txid,
        tokens[0].output_index,
        PermissionType::ProtocolPermission,
    )
    .await
    .expect("on-chain PushDrop spend revocation must succeed");

    // Must NOT have called relinquish_output!
    assert_eq!(
        wallet.relinquished_count.load(Ordering::SeqCst),
        0,
        "revocation must spend UTXO on-chain, NEVER fall back to relinquish_output"
    );

    // Immediately after revocation, cache MUST be invalidated so next call fails!
    let after_revoke = mgr
        .encrypt(
            EncryptArgs {
                protocol_id: Protocol {
                    security_level: 1,
                    protocol: "revocable proto".into(),
                },
                key_id: "1".into(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                plaintext: b"hello".to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: Some(false),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        after_revoke.is_err(),
        "revocation must immediately invalidate cache and deny subsequent calls"
    );

    // EphemeralGrant must NOT be cached across calls!
    let cb_count = Arc::new(AtomicUsize::new(0));
    mgr.bind_callback(Arc::new(EphemeralThenDenyCallbacks {
        count: cb_count.clone(),
    }));

    // 1st call gets EphemeralGrant -> succeeds.
    mgr.encrypt(
        EncryptArgs {
            protocol_id: Protocol {
                security_level: 1,
                protocol: "ephemeral proto".into(),
            },
            key_id: "1".into(),
            counterparty: Counterparty {
                counterparty_type: CounterpartyType::Self_,
                public_key: None,
            },
            plaintext: b"once".to_vec(),
            privileged: false,
            privileged_reason: None,
            seek_permission: Some(true),
        },
        Some("app.com"),
    )
    .await
    .expect("first ephemeral grant call should succeed");

    // 2nd call MUST prompt again (not served from cache!) and get denied!
    let second = mgr
        .encrypt(
            EncryptArgs {
                protocol_id: Protocol {
                    security_level: 1,
                    protocol: "ephemeral proto".into(),
                },
                key_id: "1".into(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                plaintext: b"twice".to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: Some(true),
            },
            Some("app.com"),
        )
        .await;
    assert!(
        second.is_err(),
        "ephemeral grant must NOT be cached; 2nd call must prompt and be denied"
    );
    assert_eq!(cb_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn test_p0_11_deduplication_leader_drop_wakes_waiter_without_deadlock() {
    let cache = Arc::new(PermissionCache::new());
    let key = "cancel-safe-key";

    let handle = match cache.try_deduplicate(key).await {
        DeduplicateResult::Proceed(h) => h,
        DeduplicateResult::Wait(_, _) => panic!("first caller should proceed"),
    };
    let (notify, waiter_cell) = match cache.try_deduplicate(key).await {
        DeduplicateResult::Wait(n, c) => (n, c),
        DeduplicateResult::Proceed(_) => panic!("second caller should wait"),
    };

    // Simulate cancelled/panicked leader dropping handle without calling complete_request.
    drop(handle);

    let res = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        wait_for_deduplicated_result(notify, waiter_cell),
    )
    .await
    .expect("waiter must wake immediately without deadlock");
    assert!(
        matches!(res, Some(Err(_))),
        "abandoned leader must fail waiter cleanly instead of hanging, got {res:?}"
    );
}

// ============================================================================
// P1-02: Argon2id/PBKDF2 KDF Bounds, UMP PushDrop Signatures, BRC-2 Key Wrapping
// ============================================================================

#[tokio::test]
async fn test_p1_02_kdf_bounds_ump_signature_and_brc2_key_wrapping() {
    // 1. OOM & downgrade KDF bounds rejected.
    let oom_kdf = PasswordKdf {
        algorithm: KDF_ALGORITHM_ARGON2ID.into(),
        iterations: 3,
        memory_kib: Some(10_000_000), // ~10 GiB -> OOM DoS!
        parallelism: Some(1),
        hash_length: Some(32),
    };
    assert!(validate_password_kdf(&oom_kdf).is_err());
    assert!(derive_password_key(&[1u8; 32], b"pw", Some(&oom_kdf)).is_err());

    let zero_iter_kdf = PasswordKdf {
        algorithm: KDF_ALGORITHM_ARGON2ID.into(),
        iterations: 0,
        memory_kib: Some(64),
        parallelism: Some(1),
        hash_length: Some(32),
    };
    assert!(validate_password_kdf(&zero_iter_kdf).is_err());

    let high_iter_kdf = PasswordKdf {
        algorithm: KDF_ALGORITHM_ARGON2ID.into(),
        iterations: 25,
        memory_kib: Some(64),
        parallelism: Some(1),
        hash_length: Some(32),
    };
    assert!(validate_password_kdf(&high_iter_kdf).is_err());

    let pbkdf2_zero = PasswordKdf {
        algorithm: KDF_ALGORITHM_PBKDF2.into(),
        iterations: 0,
        memory_kib: None,
        parallelism: None,
        hash_length: Some(32),
    };
    assert!(validate_password_kdf(&pbkdf2_zero).is_err());

    // 2. UMP PushDrop signature verification + wrong-pubkey rejection + tamper rejection.
    let fast_kdf = PasswordKdf {
        algorithm: KDF_ALGORITHM_ARGON2ID.into(),
        iterations: 1,
        memory_kib: Some(64),
        parallelism: Some(1),
        hash_length: Some(32),
    };
    let pres_key = [0x33u8; 32];
    let token = build_new_user_ump_token(&pres_key, b"s3cr3t!", &fast_kdf).unwrap();

    // BRC-2 admin key wrapping roundtrip!
    let root_pk = derive_root_primary_key(&token, &pres_key, b"s3cr3t!").unwrap();
    let root_priv = derive_root_privileged_key(&token, &root_pk, b"s3cr3t!").unwrap();
    let unwrapped = unwrap_key_with_privileged_key(&root_priv, &token.presentation_key_encrypted)
        .expect("BRC-2 unwrap must recover presentation key");
    assert_eq!(unwrapped, pres_key);

    // Wrong privileged key fails unwrap!
    let wrong_priv = PrivateKey::from_random().unwrap().to_bytes();
    assert!(
        unwrap_key_with_privileged_key(&wrong_priv, &token.presentation_key_encrypted).is_err()
    );

    // Direct wrap/unwrap roundtrip.
    let wrapped = wrap_key_with_privileged_key(&root_priv, b"sensitive-material").unwrap();
    assert_eq!(
        unwrap_key_with_privileged_key(&root_priv, &wrapped).unwrap(),
        b"sensitive-material"
    );

    // Signed UMP PushDrop roundtrip + tamper/wrong-pubkey rejections.
    let owner_key = PrivateKey::from_random().unwrap();
    let owner_wallet = ProtoWallet::new(owner_key);
    let fields: Vec<Vec<u8>> = vec![
        token.password_salt.clone(),
        token.password_presentation_primary.clone(),
        token.password_recovery_primary.clone(),
        token.presentation_recovery_primary.clone(),
        token.password_primary_privileged.clone(),
        token.presentation_recovery_privileged.clone(),
        token.presentation_hash.clone(),
        token.recovery_hash.clone(),
        token.presentation_key_encrypted.clone(),
        token.password_key_encrypted.clone(),
        token.recovery_key_encrypted.clone(),
        vec![UMP_VERSION_V3],
        KDF_ALGORITHM_ARGON2ID.as_bytes().to_vec(),
        br#"{"iterations":1,"memoryKiB":64,"parallelism":1,"hashLength":32}"#.to_vec(),
    ];
    let signed_script = PushDrop::new(&owner_wallet, None)
        .lock(
            fields.clone(),
            Protocol {
                security_level: UMP_PROTOCOL_SECURITY_LEVEL,
                protocol: UMP_PROTOCOL_NAME.into(),
            },
            "ump-key",
            Counterparty {
                counterparty_type: CounterpartyType::Self_,
                public_key: None,
            },
            false,
            true,
            LockPosition::Before,
        )
        .await
        .unwrap()
        .to_binary();

    let decoded = decode_authenticated_ump_script(&signed_script, None)
        .expect("valid signed UMP PushDrop must decode");
    assert_eq!(decoded.ump_version, Some(UMP_VERSION_V3));

    // Wrong expected pubkey rejected!
    let other_pub = PrivateKey::from_random().unwrap().to_public_key();
    assert!(
        decode_authenticated_ump_script(&signed_script, Some(&other_pub)).is_err(),
        "wrong expected pubkey must fail UMP authentication"
    );

    // Tampered payload rejected!
    let mut tampered = signed_script.clone();
    tampered[40] ^= 0x55;
    assert!(
        decode_authenticated_ump_script(&tampered, None).is_err(),
        "tampered UMP PushDrop must fail signature verification"
    );

    // Unsupported field count (e.g. 13) rejected!
    let bad_fields: Vec<Vec<u8>> = (0..13).map(|i| vec![i as u8; 8]).collect();
    assert!(decode_ump_token_fields(&bad_fields).is_err());
}

// ============================================================================
// P0-12 & P1-08 & P1-09: Full Auth Manager E2E (Local Loopback Mock WAB Server),
// LocalPrivilegedKeyManager, Snapshot Invariant, WABClient Transport, Faucet OOB
// ============================================================================

/// Minimal local loopback HTTP server for testing WABClient & WalletAuthenticationManager
/// with zero external crate dependencies.
async fn spawn_mock_http_server(
    handler: impl Fn(String, String) -> (u16, Vec<u8>) + Send + Sync + 'static,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let h = handler.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();

                let (status, body) = h(method, path);
                let reason = match status {
                    200 => "OK",
                    400 => "Bad Request",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                let header = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(header.as_bytes()).await;
                let _ = socket.write_all(&body).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    format!("http://127.0.0.1:{}", addr.port())
}

#[tokio::test]
async fn test_p0_12_auth_manager_existing_user_recovery_and_real_privileged_key_manager() {
    let fixed_pres_key = "ab".repeat(32); // 64 hex chars = 32 bytes
    let pres_key_for_srv = fixed_pres_key.clone();

    let server_url = spawn_mock_http_server(move |_method, path| match path.as_str() {
        "/auth/start" => (
            200,
            serde_json::to_vec(&serde_json::json!({ "success": true })).unwrap(),
        ),
        "/auth/complete" => (
            200,
            serde_json::to_vec(&serde_json::json!({
                "success": true,
                "presentationKey": pres_key_for_srv,
            }))
            .unwrap(),
        ),
        _ => (404, b"{}".to_vec()),
    })
    .await;

    let ump_store = Arc::new(InMemoryUMPTokenInteractor::new());
    let fast_kdf = PasswordKdf {
        algorithm: KDF_ALGORITHM_ARGON2ID.into(),
        iterations: 1,
        memory_kib: Some(64),
        parallelism: Some(1),
        hash_length: Some(32),
    };

    // Capture root key + PrivilegedKeyManager from wallet_builder for both runs.
    let captured_root_1 = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_pkm_1: Arc<Mutex<Option<Arc<dyn PrivilegedKeyManager>>>> =
        Arc::new(Mutex::new(None));

    let cr1 = captured_root_1.clone();
    let cp1 = captured_pkm_1.clone();
    let builder1: WalletBuilderFn = Box::new(move |root_key, pkm| {
        let cr = cr1.clone();
        let cp = cp1.clone();
        Box::pin(async move {
            *cr.lock().unwrap() = root_key;
            *cp.lock().unwrap() = Some(pkm);
            let w: Arc<dyn WalletInterface + Send + Sync> = Arc::new(TestWallet::new());
            Ok(w)
        })
    });

    let mgr1 = WalletAuthenticationManager::new(
        WABClient::try_new(&server_url).unwrap(),
        builder1,
        ADMIN.to_string(),
        None,
    )
    .unwrap()
    .with_ump_interactor(ump_store.clone())
    .with_new_user_kdf(fast_kdf.clone())
    .unwrap();

    // 1. New user auth flow.
    mgr1.start_auth(&DevConsoleInteractor, serde_json::json!({}))
        .await
        .unwrap();
    mgr1.complete_auth(
        &DevConsoleInteractor,
        serde_json::json!({ "otp": "123456" }),
        "my-strong-password",
    )
    .await
    .expect("new user complete_auth must succeed");

    assert!(mgr1.is_authenticated(None).await.unwrap().authenticated);
    assert_eq!(
        ump_store.len().await,
        1,
        "new user UMP token must be published to UMPTokenInteractor"
    );

    // Verify real LocalPrivilegedKeyManager was wired (NOT NoOpPrivilegedKeyManager!).
    let pkm1 = captured_pkm_1.lock().unwrap().clone().unwrap();
    let pk_res1 = pkm1
        .get_public_key(GetPublicKeyArgs {
            identity_key: true,
            protocol_id: None,
            key_id: None,
            counterparty: None,
            privileged: true,
            privileged_reason: None,
            for_self: None,
            seek_permission: None,
        })
        .await
        .expect("real LocalPrivilegedKeyManager must derive public key");

    // Verify encrypt/decrypt & signature work on LocalPrivilegedKeyManager!
    let enc = pkm1
        .encrypt(EncryptArgs {
            protocol_id: Protocol {
                security_level: 2,
                protocol: "priv test".into(),
            },
            key_id: "1".into(),
            counterparty: Counterparty {
                counterparty_type: CounterpartyType::Self_,
                public_key: None,
            },
            plaintext: b"top-secret".to_vec(),
            privileged: true,
            privileged_reason: None,
            seek_permission: None,
        })
        .await
        .unwrap();
    let dec = pkm1
        .decrypt(DecryptArgs {
            protocol_id: Protocol {
                security_level: 2,
                protocol: "priv test".into(),
            },
            key_id: "1".into(),
            counterparty: Counterparty {
                counterparty_type: CounterpartyType::Self_,
                public_key: None,
            },
            ciphertext: enc.ciphertext,
            privileged: true,
            privileged_reason: None,
            seek_permission: None,
        })
        .await
        .unwrap();
    assert_eq!(dec.plaintext, b"top-secret");

    // Verify destroy_key() causes subsequent operations to fail closed!
    pkm1.destroy_key().await.unwrap();
    assert!(
        pkm1.get_public_key(GetPublicKeyArgs {
            identity_key: true,
            protocol_id: None,
            key_id: None,
            counterparty: None,
            privileged: true,
            privileged_reason: None,
            for_self: None,
            seek_permission: None,
        })
        .await
        .is_err(),
        "LocalPrivilegedKeyManager must fail closed after destroy_key()"
    );

    // 2. Existing user login with WRONG password -> MUST FAIL and NOT mint/overwrite UMP token!
    let builder_wrong: WalletBuilderFn = Box::new(|_rk, _pkm| {
        Box::pin(async move {
            let w: Arc<dyn WalletInterface + Send + Sync> = Arc::new(TestWallet::new());
            Ok(w)
        })
    });
    let mgr_wrong = WalletAuthenticationManager::new(
        WABClient::try_new(&server_url).unwrap(),
        builder_wrong,
        ADMIN.to_string(),
        None,
    )
    .unwrap()
    .with_ump_interactor(ump_store.clone())
    .with_new_user_kdf(fast_kdf.clone())
    .unwrap();
    mgr_wrong
        .start_auth(&DevConsoleInteractor, serde_json::json!({}))
        .await
        .unwrap();
    let wrong_res = mgr_wrong
        .complete_auth(
            &DevConsoleInteractor,
            serde_json::json!({ "otp": "123456" }),
            "WRONG-PASSWORD",
        )
        .await;
    assert!(
        wrong_res.is_err(),
        "existing user with wrong password must fail authentication"
    );
    assert!(
        !mgr_wrong
            .is_authenticated(None)
            .await
            .unwrap()
            .authenticated
    );
    assert_eq!(
        ump_store.len().await,
        1,
        "wrong password must NOT publish/overwrite existing UMP token"
    );

    // 3. Existing user login with RIGHT password -> recovers EXACT SAME root_key & privileged key!
    let captured_root_2 = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_pkm_2: Arc<Mutex<Option<Arc<dyn PrivilegedKeyManager>>>> =
        Arc::new(Mutex::new(None));
    let cr2 = captured_root_2.clone();
    let cp2 = captured_pkm_2.clone();
    let builder2: WalletBuilderFn = Box::new(move |root_key, pkm| {
        let cr = cr2.clone();
        let cp = cp2.clone();
        Box::pin(async move {
            *cr.lock().unwrap() = root_key;
            *cp.lock().unwrap() = Some(pkm);
            let w: Arc<dyn WalletInterface + Send + Sync> = Arc::new(TestWallet::new());
            Ok(w)
        })
    });
    let mgr2 = WalletAuthenticationManager::new(
        WABClient::try_new(&server_url).unwrap(),
        builder2,
        ADMIN.to_string(),
        None,
    )
    .unwrap()
    .with_ump_interactor(ump_store.clone())
    .with_new_user_kdf(fast_kdf)
    .unwrap();
    mgr2.start_auth(&DevConsoleInteractor, serde_json::json!({}))
        .await
        .unwrap();
    mgr2.complete_auth(
        &DevConsoleInteractor,
        serde_json::json!({ "otp": "123456" }),
        "my-strong-password",
    )
    .await
    .expect("existing user with right password must succeed");

    assert_eq!(
        *captured_root_1.lock().unwrap(),
        *captured_root_2.lock().unwrap(),
        "existing user must recover the exact same root_primary_key"
    );
    let pkm2 = captured_pkm_2.lock().unwrap().clone().unwrap();
    let pk_res2 = pkm2
        .get_public_key(GetPublicKeyArgs {
            identity_key: true,
            protocol_id: None,
            key_id: None,
            counterparty: None,
            privileged: true,
            privileged_reason: None,
            for_self: None,
            seek_permission: None,
        })
        .await
        .unwrap();
    assert_eq!(
        pk_res1.public_key.to_der(),
        pk_res2.public_key.to_der(),
        "existing user must recover the exact same root_privileged_key"
    );
    assert_eq!(ump_store.len().await, 1);

    // 4. Snapshot restoration invariant: JSON snapshot claiming Authenticated never leaves
    //    AuthState::Authenticated with inner == None; binary restore_from_snapshot DOES restore!
    let json_snap = serde_json::to_vec(&StateSnapshot {
        presentation_key: Some(fixed_pres_key),
        auth_state: AuthState::Authenticated,
        profile: None,
        is_new_user: Some(false),
    })
    .unwrap();
    let builder3: WalletBuilderFn = Box::new(|_rk, _pkm| {
        Box::pin(async move {
            let w: Arc<dyn WalletInterface + Send + Sync> = Arc::new(TestWallet::new());
            Ok(w)
        })
    });
    let mgr3 = WalletAuthenticationManager::new(
        WABClient::try_new(&server_url).unwrap(),
        builder3,
        ADMIN.to_string(),
        Some(json_snap),
    )
    .unwrap();
    assert_eq!(
        mgr3.auth_state().await,
        AuthState::Unauthenticated,
        "new() must not enter AuthState::Authenticated when inner wallet is None"
    );
    assert!(!mgr3.is_authenticated(None).await.unwrap().authenticated);

    let bin_snap = save_snapshot(&[0x77u8; 32], &[0x11u8; 16], &[]).unwrap();
    let priv_bytes = PrivateKey::from_random().unwrap().to_bytes();
    mgr3.restore_from_snapshot(&bin_snap, Some(&priv_bytes))
        .await
        .expect("restore_from_snapshot should reconstruct inner wallet");
    assert_eq!(mgr3.auth_state().await, AuthState::Authenticated);
    assert!(mgr3.is_authenticated(None).await.unwrap().authenticated);
}

#[tokio::test]
async fn test_p1_08_wab_client_status_schema_size_and_https_hardening() {
    // 1. Remote plaintext HTTP rejected.
    assert!(validate_wab_server_url("http://wab.remote.example").is_err());
    assert!(WABClient::try_new("http://wab.remote.example").is_err());

    // 2. Local loopback HTTP server testing HTTP 500 on get_info, invalid schema on complete_auth,
    //    and > 1 MiB oversized response rejection!
    let server_url = spawn_mock_http_server(|_method, path| match path.as_str() {
        "/info" => (500, br#"{"serverName":"broken"}"#.to_vec()),
        "/auth/complete" => (
            200,
            br#"{"success":true,"presentationKey":"not-64-hex"}"#.to_vec(),
        ),
        "/auth/start" => {
            // > 1 MiB payload!
            let huge = format!(
                r#"{{"success":true,"message":"{}"}}"#,
                "A".repeat(1_200_000)
            );
            (200, huge.into_bytes())
        }
        _ => (404, b"{}".to_vec()),
    })
    .await;

    let client = WABClient::try_new(&server_url).unwrap();

    // get_info MUST check HTTP status and fail on 500!
    let info_err = client.get_info().await;
    assert!(
        info_err.is_err(),
        "get_info must fail on HTTP 500 even if body is valid WABInfo JSON"
    );

    // complete_auth_method MUST reject invalid presentationKey schema!
    let schema_err = client
        .complete_auth_method(&"aa".repeat(32), "DevConsole", serde_json::json!({}))
        .await;
    assert!(
        schema_err.is_err(),
        "complete_auth_method must reject non-64-hex presentationKey"
    );

    // start_auth_method MUST reject > 1 MiB response body!
    let size_err = client
        .start_auth_method(&"aa".repeat(32), "DevConsole", serde_json::json!({}))
        .await;
    assert!(
        size_err.is_err(),
        "WABClient must reject response bodies exceeding 1 MiB"
    );
}

#[tokio::test]
async fn test_p1_09_redeem_faucet_oob_vout_returns_err_instead_of_panicking() {
    // Custom wallet that returns a signable transaction whose input 0 has
    // source_output_index = 99 (out of bounds for a 1-output source transaction).
    struct OobFaucetWallet;

    #[async_trait]
    impl WalletInterface for OobFaucetWallet {
        async fn create_action(
            &self,
            _args: CreateActionArgs,
            _originator: Option<&str>,
        ) -> Result<CreateActionResult, SdkWalletError> {
            let mut src_tx = Transaction::new();
            src_tx.outputs.push(TransactionOutput {
                satoshis: Some(1000),
                locking_script: LockingScript::from_binary(&p2pkh_script(1)),
                change: false,
            });
            let src_txid = src_tx.id().unwrap();
            let mut src_raw = Vec::new();
            src_tx.to_binary(&mut src_raw).unwrap();

            let mut spend_tx = Transaction::new();
            let tx_in = TransactionInput {
                source_txid: Some(src_txid),
                source_output_index: 99, // OOB!
                ..Default::default()
            };
            spend_tx.inputs.push(tx_in);
            spend_tx.outputs.push(TransactionOutput {
                satoshis: Some(900),
                locking_script: LockingScript::from_binary(&p2pkh_script(2)),
                change: false,
            });
            let spend_txid = spend_tx.id().unwrap();
            let mut spend_raw = Vec::new();
            spend_tx.to_binary(&mut spend_raw).unwrap();

            let mut beef = Beef::new(BEEF_V1);
            beef.merge_raw_tx(&src_raw, None).unwrap();
            beef.merge_raw_tx(&spend_raw, None).unwrap();
            let atomic = beef.to_binary_atomic(&spend_txid).unwrap();

            Ok(CreateActionResult {
                txid: None,
                tx: None,
                no_send_change: None,
                send_with_results: None,
                signable_transaction: Some(SignableTransaction {
                    tx: atomic,
                    reference: b"faucet-ref".to_vec(),
                }),
            })
        }

        async fn is_authenticated(
            &self,
            _o: Option<&str>,
        ) -> Result<AuthenticatedResult, SdkWalletError> {
            Ok(AuthenticatedResult {
                authenticated: true,
            })
        }
        async fn wait_for_authentication(
            &self,
            _o: Option<&str>,
        ) -> Result<AuthenticatedResult, SdkWalletError> {
            Ok(AuthenticatedResult {
                authenticated: true,
            })
        }
        async fn get_height(&self, _o: Option<&str>) -> Result<GetHeightResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn get_header_for_height(
            &self,
            _a: GetHeaderArgs,
            _o: Option<&str>,
        ) -> Result<GetHeaderResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn get_network(&self, _o: Option<&str>) -> Result<GetNetworkResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn get_version(&self, _o: Option<&str>) -> Result<GetVersionResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn sign_action(
            &self,
            _a: SignActionArgs,
            _o: Option<&str>,
        ) -> Result<SignActionResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn abort_action(
            &self,
            _a: AbortActionArgs,
            _o: Option<&str>,
        ) -> Result<AbortActionResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn list_actions(
            &self,
            _a: ListActionsArgs,
            _o: Option<&str>,
        ) -> Result<ListActionsResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn internalize_action(
            &self,
            _a: InternalizeActionArgs,
            _o: Option<&str>,
        ) -> Result<InternalizeActionResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn list_outputs(
            &self,
            _a: ListOutputsArgs,
            _o: Option<&str>,
        ) -> Result<ListOutputsResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn relinquish_output(
            &self,
            _a: RelinquishOutputArgs,
            _o: Option<&str>,
        ) -> Result<RelinquishOutputResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn get_public_key(
            &self,
            _a: GetPublicKeyArgs,
            _o: Option<&str>,
        ) -> Result<GetPublicKeyResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            _a: RevealCounterpartyKeyLinkageArgs,
            _o: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn reveal_specific_key_linkage(
            &self,
            _a: RevealSpecificKeyLinkageArgs,
            _o: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn encrypt(
            &self,
            _a: EncryptArgs,
            _o: Option<&str>,
        ) -> Result<EncryptResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn decrypt(
            &self,
            _a: DecryptArgs,
            _o: Option<&str>,
        ) -> Result<DecryptResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn create_hmac(
            &self,
            _a: CreateHmacArgs,
            _o: Option<&str>,
        ) -> Result<CreateHmacResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn verify_hmac(
            &self,
            _a: VerifyHmacArgs,
            _o: Option<&str>,
        ) -> Result<VerifyHmacResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn create_signature(
            &self,
            _a: CreateSignatureArgs,
            _o: Option<&str>,
        ) -> Result<CreateSignatureResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn verify_signature(
            &self,
            _a: VerifySignatureArgs,
            _o: Option<&str>,
        ) -> Result<VerifySignatureResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn acquire_certificate(
            &self,
            _a: AcquireCertificateArgs,
            _o: Option<&str>,
        ) -> Result<Certificate, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn list_certificates(
            &self,
            _a: ListCertificatesArgs,
            _o: Option<&str>,
        ) -> Result<ListCertificatesResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn prove_certificate(
            &self,
            _a: ProveCertificateArgs,
            _o: Option<&str>,
        ) -> Result<ProveCertificateResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn relinquish_certificate(
            &self,
            _a: RelinquishCertificateArgs,
            _o: Option<&str>,
        ) -> Result<RelinquishCertificateResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn discover_by_identity_key(
            &self,
            _a: DiscoverByIdentityKeyArgs,
            _o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
        async fn discover_by_attributes(
            &self,
            _a: DiscoverByAttributesArgs,
            _o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, SdkWalletError> {
            Err(SdkWalletError::NotImplemented("m".into()))
        }
    }

    let builder: WalletBuilderFn = Box::new(|_rk, _pkm| {
        Box::pin(async move {
            let w: Arc<dyn WalletInterface + Send + Sync> = Arc::new(OobFaucetWallet);
            Ok(w)
        })
    });
    let mgr = WalletAuthenticationManager::new(
        WABClient::try_new("http://127.0.0.1:3000").unwrap(),
        builder,
        ADMIN.to_string(),
        None,
    )
    .unwrap();

    let oob_err = mgr
        .redeem_faucet(
            &OobFaucetWallet,
            &FaucetResponse {
                txid: Some("aa".repeat(32)),
                tx: Some("01000000".to_string()),
                k: Some("01".repeat(32)),
                success: Some(true),
                message: None,
            },
        )
        .await;
    assert!(
        oob_err.is_err(),
        "out-of-bounds faucet source_output_index must return Err instead of panicking"
    );
    let msg = oob_err.unwrap_err().to_string();
    assert!(
        msg.contains("out of bounds"),
        "expected out-of-bounds error message, got: {msg}"
    );

    // k == 0 must also fail closed!
    let zero_k = mgr
        .redeem_faucet(
            &OobFaucetWallet,
            &FaucetResponse {
                txid: Some("aa".repeat(32)),
                tx: Some("01000000".to_string()),
                k: Some("00".repeat(32)),
                success: Some(true),
                message: None,
            },
        )
        .await;
    assert!(zero_k.is_err(), "k == 0 faucet response must be rejected");
}

#[test]
fn test_local_privileged_key_manager_rejects_bad_length() {
    assert!(LocalPrivilegedKeyManager::from_bytes(&[1u8; 16]).is_err());
    assert!(LocalPrivilegedKeyManager::from_bytes(&[]).is_err());
    let valid = PrivateKey::from_random().unwrap().to_bytes();
    assert!(LocalPrivilegedKeyManager::from_bytes(&valid).is_ok());
}

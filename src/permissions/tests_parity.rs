//! Parity regression tests for the permissions subsystem.
//!
//! Each test targets a verified gap against the TypeScript
//! `WalletPermissionsManager` reference:
//!
//! * monthly spend tracking — `create_action` must stamp admin originator/month
//!   labels and `query_spent_since` must sum them, so the DSAP cap accumulates.
//! * privileged token matching — a privileged request must not be satisfied by a
//!   non-privileged token.
//! * PushDrop tokens — an emitted permission token must be a real PushDrop
//!   script (spendable, `OP_CHECKSIG`-guarded), not a length-prefixed blob.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use bsv::primitives::private_key::PrivateKey;
use bsv::script::locking_script::LockingScript;
use bsv::script::templates::push_drop::decode as decode_push_drop;
use bsv::wallet::interfaces::{
    AbortActionArgs, AbortActionResult, AcquireCertificateArgs, Action, ActionStatus,
    AuthenticatedResult, Certificate, CreateActionArgs, CreateActionResult, CreateHmacArgs,
    CreateHmacResult, CreateSignatureArgs, CreateSignatureResult, DecryptArgs, DecryptResult,
    DiscoverByAttributesArgs, DiscoverByIdentityKeyArgs, DiscoverCertificatesResult, EncryptArgs,
    EncryptResult, GetHeaderArgs, GetHeaderResult, GetHeightResult, GetNetworkResult,
    GetPublicKeyArgs, GetPublicKeyResult, GetVersionResult, InternalizeActionArgs,
    InternalizeActionResult, ListActionsArgs, ListActionsResult, ListCertificatesArgs,
    ListCertificatesResult, ListOutputsArgs, ListOutputsResult, Output, ProveCertificateArgs,
    ProveCertificateResult, RelinquishCertificateArgs, RelinquishCertificateResult,
    RelinquishOutputArgs, RelinquishOutputResult, RevealCounterpartyKeyLinkageArgs,
    RevealCounterpartyKeyLinkageResult, RevealSpecificKeyLinkageArgs,
    RevealSpecificKeyLinkageResult, SignActionArgs, SignActionResult, VerifyHmacArgs,
    VerifyHmacResult, VerifySignatureArgs, VerifySignatureResult, WalletInterface,
};

use super::config::PermissionsManagerConfig;
use super::token_crud;
use super::types::{PermissionRequest, PermissionType};
use super::WalletPermissionsManager;

// ---------------------------------------------------------------------------
// Stateful mock wallet
// ---------------------------------------------------------------------------

/// A planned set of transaction outputs as `(locking_script, satoshis)` pairs,
/// used to stage the signable transaction the mock wallet returns.
type PlannedOutputs = Vec<(Vec<u8>, u64)>;

#[derive(Clone)]
struct StoredOutput {
    basket: String,
    outpoint: String,
    script: Vec<u8>,
    satoshis: u64,
    tags: Vec<String>,
}

#[derive(Clone)]
struct StoredAction {
    labels: Vec<String>,
    /// Net satoshis for the action (negative for a spend), mirroring the wallet's
    /// `Action.satoshis` convention.
    satoshis: i64,
}

/// A minimal in-memory wallet that actually stores outputs and actions, so the
/// permission flows (token lookup, spend accumulation, PushDrop locking) can be
/// exercised end-to-end. `encrypt`/`decrypt` are the identity transform, which
/// is sufficient for round-tripping token fields in tests.
struct StatefulWallet {
    outputs: Mutex<Vec<StoredOutput>>,
    actions: Mutex<Vec<StoredAction>>,
    key: PrivateKey,
    counter: Mutex<u64>,
    /// When set, `create_action` returns a signable transaction whose Atomic
    /// BEEF encodes exactly these `(locking_script, satoshis)` outputs, standing
    /// in for whatever storage produced. Used to exercise the output-substitution
    /// defense (GHSA-36f9-7rg5-cpf8).
    signable_outputs: Mutex<Option<PlannedOutputs>>,
    /// References passed to `abort_action`, so a test can assert the manager
    /// aborted a tampered action.
    aborted_refs: Mutex<Vec<Vec<u8>>>,
}

impl StatefulWallet {
    fn new() -> Self {
        Self {
            outputs: Mutex::new(Vec::new()),
            actions: Mutex::new(Vec::new()),
            key: PrivateKey::from_random().unwrap(),
            counter: Mutex::new(0),
            signable_outputs: Mutex::new(None),
            aborted_refs: Mutex::new(Vec::new()),
        }
    }

    /// Arrange for the next `create_action` to return a signable transaction
    /// containing `outs` instead of the default txid-only result.
    fn set_signable_outputs(&self, outs: PlannedOutputs) {
        *self.signable_outputs.lock().unwrap() = Some(outs);
    }
}

/// Build Atomic BEEF bytes for a transaction carrying `outs` as its outputs, plus
/// its txid. Mirrors how the signer packages a signable transaction so the
/// permissions-layer parser (`Beef::from_binary` + `into_transaction`) round-trips
/// it exactly as it would a real one.
fn atomic_beef_with_outputs(outs: &[(Vec<u8>, u64)]) -> (Vec<u8>, Vec<u8>) {
    use bsv::transaction::beef::{Beef, BEEF_V1};
    use bsv::transaction::transaction::Transaction;
    use bsv::transaction::transaction_output::TransactionOutput;

    let mut tx = Transaction::new();
    for (script, sats) in outs {
        tx.outputs.push(TransactionOutput {
            satoshis: Some(*sats),
            locking_script: LockingScript::from_binary(script),
            change: false,
        });
    }
    let txid = tx.id().unwrap();
    let mut raw = Vec::new();
    tx.to_binary(&mut raw).unwrap();

    let mut beef = Beef::new(BEEF_V1);
    beef.merge_raw_tx(&raw, None).unwrap();
    let atomic = beef.to_binary_atomic(&txid).unwrap();
    // Reference is opaque to the manager; use the txid bytes as a stable stand-in.
    (atomic, txid.into_bytes())
}

#[async_trait]
impl WalletInterface for StatefulWallet {
    async fn is_authenticated(
        &self,
        _originator: Option<&str>,
    ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
        Ok(AuthenticatedResult {
            authenticated: true,
        })
    }

    async fn get_public_key(
        &self,
        _args: GetPublicKeyArgs,
        _originator: Option<&str>,
    ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
        Ok(GetPublicKeyResult {
            public_key: self.key.to_public_key(),
        })
    }

    async fn create_signature(
        &self,
        _args: CreateSignatureArgs,
        _originator: Option<&str>,
    ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
        // Content is irrelevant to PushDrop decoding, which only extracts data
        // pushes; a fixed-length dummy DER-shaped blob suffices.
        Ok(CreateSignatureResult {
            signature: vec![0x30u8; 71],
        })
    }

    async fn encrypt(
        &self,
        args: EncryptArgs,
        _originator: Option<&str>,
    ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
        Ok(EncryptResult {
            ciphertext: args.plaintext,
        })
    }

    async fn decrypt(
        &self,
        args: DecryptArgs,
        _originator: Option<&str>,
    ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
        Ok(DecryptResult {
            plaintext: args.ciphertext,
        })
    }

    async fn create_action(
        &self,
        args: CreateActionArgs,
        _originator: Option<&str>,
    ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
        let txid = {
            let mut c = self.counter.lock().unwrap();
            *c += 1;
            format!("{:064x}", *c)
        };

        let mut net: i64 = 0;
        {
            let mut outs = self.outputs.lock().unwrap();
            for (i, out) in args.outputs.as_deref().unwrap_or(&[]).iter().enumerate() {
                net += out.satoshis as i64;
                if let Some(script) = &out.locking_script {
                    outs.push(StoredOutput {
                        basket: out.basket.clone().unwrap_or_default(),
                        outpoint: format!("{txid}.{i}"),
                        script: script.clone(),
                        satoshis: out.satoshis,
                        tags: out.tags.clone().unwrap_or_default(),
                    });
                }
            }
        }

        // Record the action as a spend: net satoshis is negative for money out,
        // matching the wallet's `Action.satoshis` convention.
        self.actions.lock().unwrap().push(StoredAction {
            labels: args.labels.clone().unwrap_or_default(),
            satoshis: -net,
        });

        // If a signable-tx plan is set, return a signable transaction whose
        // Atomic BEEF encodes the planned outputs (standing in for storage's
        // response), rather than the default txid-only result.
        if let Some(planned) = self.signable_outputs.lock().unwrap().clone() {
            let (tx, reference) = atomic_beef_with_outputs(&planned);
            return Ok(CreateActionResult {
                txid: None,
                tx: None,
                no_send_change: None,
                send_with_results: None,
                signable_transaction: Some(bsv::wallet::interfaces::SignableTransaction {
                    tx,
                    reference,
                }),
            });
        }

        Ok(CreateActionResult {
            txid: Some(txid),
            tx: None,
            no_send_change: None,
            send_with_results: None,
            signable_transaction: None,
        })
    }

    async fn list_actions(
        &self,
        args: ListActionsArgs,
        _originator: Option<&str>,
    ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
        let actions = self.actions.lock().unwrap();
        let matched: Vec<Action> = actions
            .iter()
            .filter(|a| args.labels.iter().all(|l| a.labels.contains(l)))
            .map(|a| Action {
                txid: String::new(),
                satoshis: a.satoshis,
                status: ActionStatus::Completed,
                is_outgoing: a.satoshis < 0,
                description: String::new(),
                labels: (!a.labels.is_empty()).then_some(a.labels.clone()),
                version: 0,
                lock_time: 0,
                inputs: None,
                outputs: None,
            })
            .collect();
        Ok(ListActionsResult {
            total_actions: matched.len() as u32,
            actions: matched,
        })
    }

    async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        _originator: Option<&str>,
    ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
        // Filter by basket only (ignore tags), so the decoded-field checks in the
        // lookup — not tag filtering — are what these tests exercise.
        let outs = self.outputs.lock().unwrap();
        let matched: Vec<Output> = outs
            .iter()
            .filter(|o| o.basket == args.basket)
            .map(|o| Output {
                satoshis: o.satoshis,
                locking_script: Some(o.script.clone()),
                spendable: true,
                custom_instructions: None,
                tags: (!o.tags.is_empty()).then_some(o.tags.clone()),
                outpoint: o.outpoint.clone(),
                labels: None,
            })
            .collect();
        Ok(ListOutputsResult {
            total_outputs: matched.len() as u32,
            beef: None,
            outputs: matched,
        })
    }

    async fn relinquish_output(
        &self,
        args: RelinquishOutputArgs,
        _originator: Option<&str>,
    ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
        let mut outs = self.outputs.lock().unwrap();
        let before = outs.len();
        outs.retain(|o| !(o.basket == args.basket && o.outpoint == args.output));
        Ok(RelinquishOutputResult {
            relinquished: outs.len() < before,
        })
    }

    // --- Unused methods: not needed by these tests ---

    async fn wait_for_authentication(
        &self,
        _originator: Option<&str>,
    ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn get_height(
        &self,
        _originator: Option<&str>,
    ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn get_header_for_height(
        &self,
        _args: GetHeaderArgs,
        _originator: Option<&str>,
    ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn get_network(
        &self,
        _originator: Option<&str>,
    ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn get_version(
        &self,
        _originator: Option<&str>,
    ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn sign_action(
        &self,
        _args: SignActionArgs,
        _originator: Option<&str>,
    ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn abort_action(
        &self,
        args: AbortActionArgs,
        _originator: Option<&str>,
    ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
        self.aborted_refs.lock().unwrap().push(args.reference);
        Ok(AbortActionResult { aborted: true })
    }
    async fn internalize_action(
        &self,
        _args: InternalizeActionArgs,
        _originator: Option<&str>,
    ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn reveal_counterparty_key_linkage(
        &self,
        _args: RevealCounterpartyKeyLinkageArgs,
        _originator: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn reveal_specific_key_linkage(
        &self,
        _args: RevealSpecificKeyLinkageArgs,
        _originator: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn create_hmac(
        &self,
        _args: CreateHmacArgs,
        _originator: Option<&str>,
    ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn verify_hmac(
        &self,
        _args: VerifyHmacArgs,
        _originator: Option<&str>,
    ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn verify_signature(
        &self,
        _args: VerifySignatureArgs,
        _originator: Option<&str>,
    ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn acquire_certificate(
        &self,
        _args: AcquireCertificateArgs,
        _originator: Option<&str>,
    ) -> Result<Certificate, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn list_certificates(
        &self,
        _args: ListCertificatesArgs,
        _originator: Option<&str>,
    ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn prove_certificate(
        &self,
        _args: ProveCertificateArgs,
        _originator: Option<&str>,
    ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn relinquish_certificate(
        &self,
        _args: RelinquishCertificateArgs,
        _originator: Option<&str>,
    ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn discover_by_identity_key(
        &self,
        _args: DiscoverByIdentityKeyArgs,
        _originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
    async fn discover_by_attributes(
        &self,
        _args: DiscoverByAttributesArgs,
        _originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
        Err(bsv::wallet::error::WalletError::NotImplemented("".into()))
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const ADMIN: &str = "admin.example.com";

fn spend_output(satoshis: u64) -> bsv::wallet::interfaces::CreateActionOutput {
    bsv::wallet::interfaces::CreateActionOutput {
        locking_script: None,
        satoshis,
        output_description: "spend".to_string(),
        basket: None,
        custom_instructions: None,
        tags: None,
    }
}

fn spend_args(satoshis: u64) -> CreateActionArgs {
    CreateActionArgs {
        description: "spend".to_string(),
        input_beef: None,
        inputs: None,
        outputs: Some(vec![spend_output(satoshis)]),
        lock_time: None,
        version: None,
        labels: None,
        options: None,
        reference: None,
    }
}

fn dsap_request(originator: &str, amount: u64) -> PermissionRequest {
    PermissionRequest {
        permission_type: PermissionType::SpendingAuthorization,
        originator: originator.to_string(),
        privileged: None,
        protocol: None,
        security_level: None,
        counterparty: None,
        basket_name: None,
        cert_type: None,
        cert_fields: None,
        verifier: None,
        amount: Some(amount),
        description: None,
        labels: None,
        is_new_user: false,
    }
}

fn protocol_request(originator: &str, protocol: &str, privileged: bool) -> PermissionRequest {
    PermissionRequest {
        permission_type: PermissionType::ProtocolPermission,
        originator: originator.to_string(),
        privileged: Some(privileged),
        protocol: Some(protocol.to_string()),
        security_level: Some(1),
        counterparty: Some(String::new()),
        basket_name: None,
        cert_type: None,
        cert_fields: None,
        verifier: None,
        amount: None,
        description: None,
        labels: None,
        is_new_user: false,
    }
}

fn config_no_metadata() -> PermissionsManagerConfig {
    // Skip description metadata encryption so the tests exercise only the
    // permission/spend logic (token-field encryption is separate and stays on).
    PermissionsManagerConfig {
        encrypt_wallet_metadata: false,
        ..PermissionsManagerConfig::default()
    }
}

// ---------------------------------------------------------------------------
// #14 — monthly spend tracking
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_monthly_spend_accumulates_and_rejects_over_limit() {
    let wallet = Arc::new(StatefulWallet::new());
    // Authorize 1000 sats for app.com.
    token_crud::create_permission_token(
        wallet.as_ref(),
        &dsap_request("app.com", 1000),
        None,
        ADMIN,
    )
    .await
    .unwrap();

    let mgr = WalletPermissionsManager::new(wallet, ADMIN.to_string(), config_no_metadata());

    // Distinct amounts avoid the per-amount recent-grant cache short-circuit, so
    // every spend re-queries the accumulated monthly total.
    mgr.create_action(spend_args(300), Some("app.com"))
        .await
        .expect("first spend (300, total 300) is within the 1000 cap");
    mgr.create_action(spend_args(400), Some("app.com"))
        .await
        .expect("second spend (400, total 700) is within the 1000 cap");

    // Third spend pushes the running total to 1200 > 1000 and must be rejected.
    // Before the fix, query_spent_since always returned 0, so this wrongly passed.
    let over = mgr.create_action(spend_args(500), Some("app.com")).await;
    assert!(
        over.is_err(),
        "third spend (500, total 1200) must exceed the 1000 monthly cap"
    );
}

// ---------------------------------------------------------------------------
// #15 — privileged flag honored in token lookup
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_privileged_request_not_satisfied_by_nonprivileged_token() {
    let wallet = Arc::new(StatefulWallet::new());
    // Grant a NON-privileged protocol permission for app.com.
    token_crud::create_permission_token(
        wallet.as_ref(),
        &protocol_request("app.com", "test proto", false),
        None,
        ADMIN,
    )
    .await
    .unwrap();

    let mgr = WalletPermissionsManager::new(wallet, ADMIN.to_string(), config_no_metadata());

    // Control: a NON-privileged request is satisfied by the non-privileged token.
    super::ensure::ensure_protocol_permission(
        &mgr,
        "app.com",
        "test proto",
        1,
        "",
        false,
        "signing",
    )
    .await
    .expect("non-privileged request should be satisfied by the non-privileged token");

    // A PRIVILEGED request must NOT be satisfied by the non-privileged token.
    // Before the fix, the lookup ignored the privileged flag and wrongly granted.
    let privileged = super::ensure::ensure_protocol_permission(
        &mgr,
        "app.com",
        "test proto",
        1,
        "",
        true,
        "signing",
    )
    .await;
    assert!(
        privileged.is_err(),
        "privileged request must not be satisfied by a non-privileged token"
    );
}

// ---------------------------------------------------------------------------
// #16 — permission tokens are real PushDrop scripts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_permission_token_is_valid_pushdrop_roundtrip() {
    let wallet = Arc::new(StatefulWallet::new());
    token_crud::create_permission_token(
        wallet.as_ref(),
        &protocol_request("app.com", "test proto", false),
        None,
        ADMIN,
    )
    .await
    .unwrap();

    let tokens = token_crud::list_protocol_permissions(wallet.as_ref(), "app.com", ADMIN)
        .await
        .unwrap();
    assert_eq!(tokens.len(), 1, "exactly one protocol token expected");

    let token = &tokens[0];
    assert_eq!(token.protocol.as_deref(), Some("test proto"));
    assert_eq!(token.privileged, Some(false));
    assert_eq!(token.originator, "app.com");

    // The stored locking script must decode as a real PushDrop template. Before
    // the fix it was a length-prefixed blob, which is not a valid script.
    let script = LockingScript::from_binary(&token.output_script);
    let decoded = decode_push_drop(&script)
        .expect("permission token locking script must be a valid PushDrop");
    // First data field is the (identity-encrypted) originator domain.
    assert_eq!(decoded.fields[0], b"app.com".to_vec());
}

#[tokio::test]
async fn test_revoke_permission_removes_requested_token() {
    let wallet = Arc::new(StatefulWallet::new());
    token_crud::create_permission_token(
        wallet.as_ref(),
        &protocol_request("app.com", "test proto", false),
        None,
        ADMIN,
    )
    .await
    .unwrap();

    let tokens = token_crud::list_protocol_permissions(wallet.as_ref(), "app.com", ADMIN)
        .await
        .unwrap();
    assert_eq!(tokens.len(), 1, "precondition: one token to revoke");

    let token = &tokens[0];
    let mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());
    mgr.revoke_permission(
        &token.txid,
        token.output_index,
        PermissionType::ProtocolPermission,
    )
    .await
    .expect("the consumer-requested token should be relinquished");

    let remaining = token_crud::list_protocol_permissions(wallet.as_ref(), "app.com", ADMIN)
        .await
        .unwrap();
    assert!(
        remaining.is_empty(),
        "the revoked token must no longer be listed"
    );
}

// ---------------------------------------------------------------------------
// #17 — output-substitution defense (GHSA-36f9-7rg5-cpf8)
// ---------------------------------------------------------------------------

/// A canonical P2PKH locking script `OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY
/// OP_CHECKSIG`, distinguished by `tag` in the pubkey-hash. Canonical form so it
/// round-trips byte-for-byte through Script parse/serialize (as a real caller
/// script and the storage-echoed script both would).
fn p2pkh_script(tag: u8) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(&[tag; 20]);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

/// A caller-requested output carrying an explicit locking script (unlike
/// `spend_output`, which leaves it unset).
fn output_with_script(
    script: Vec<u8>,
    satoshis: u64,
) -> bsv::wallet::interfaces::CreateActionOutput {
    bsv::wallet::interfaces::CreateActionOutput {
        locking_script: Some(script),
        satoshis,
        output_description: "pay".to_string(),
        basket: None,
        custom_instructions: None,
        tags: None,
    }
}

fn args_with_outputs(
    outputs: Vec<bsv::wallet::interfaces::CreateActionOutput>,
) -> CreateActionArgs {
    CreateActionArgs {
        description: "pay recipients".to_string(),
        input_beef: None,
        inputs: None,
        outputs: (!outputs.is_empty()).then_some(outputs),
        lock_time: None,
        version: None,
        labels: None,
        options: None,
        reference: None,
    }
}

/// A substituted recipient script in the signable transaction must be detected:
/// the manager verifies the returned signable tx contains every caller-requested
/// output, aborts the action, and errors. Before this fix the inner result passed
/// through undetected (wave-1 baseline), so the substituted output would be signed.
///
/// Runs as ADMIN so spending-authorization is bypassed and the test isolates the
/// output-presence check itself.
#[tokio::test]
async fn test_create_action_detects_substituted_output_and_aborts() {
    let wallet = Arc::new(StatefulWallet::new());

    let recipient = p2pkh_script(0x11);
    // Storage returns a signable tx where the recipient script is swapped for an
    // attacker's, keeping the amount identical — plus a legitimate change output.
    let attacker = p2pkh_script(0x99);
    wallet.set_signable_outputs(vec![(attacker, 100), (p2pkh_script(0xcc), 40)]);

    let mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());

    let args = args_with_outputs(vec![output_with_script(recipient, 100)]);
    let result = mgr.create_action(args, Some(ADMIN)).await;

    assert!(
        result.is_err(),
        "a substituted recipient script must be detected and rejected"
    );
    // The pending, tampered action must have been aborted.
    assert_eq!(
        wallet.aborted_refs.lock().unwrap().len(),
        1,
        "the tampered action must be aborted exactly once"
    );
}

/// A dropped caller-requested output (present in the request, absent from the
/// signable tx) must likewise be detected and aborted.
#[tokio::test]
async fn test_create_action_detects_dropped_output_and_aborts() {
    let wallet = Arc::new(StatefulWallet::new());

    let a = p2pkh_script(0x11);
    let b = p2pkh_script(0x22);
    // Storage drops the second requested output, returning only the first + change.
    wallet.set_signable_outputs(vec![(a.clone(), 100), (p2pkh_script(0xcc), 40)]);

    let mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());

    let args = args_with_outputs(vec![output_with_script(a, 100), output_with_script(b, 200)]);
    let result = mgr.create_action(args, Some(ADMIN)).await;

    assert!(
        result.is_err(),
        "a dropped requested output must be detected"
    );
    assert_eq!(
        wallet.aborted_refs.lock().unwrap().len(),
        1,
        "the tampered action must be aborted exactly once"
    );
}

/// Control: when every caller-requested output is present in the signable tx
/// (alongside change/commission outputs, in randomized order), create_action
/// succeeds and returns the signable transaction without aborting.
#[tokio::test]
async fn test_create_action_passes_when_all_requested_outputs_present() {
    let wallet = Arc::new(StatefulWallet::new());

    let a = p2pkh_script(0x11);
    let b = p2pkh_script(0x22);
    let change = p2pkh_script(0xcc);
    // All requested outputs present; extra change output and reordered to mimic
    // the default output randomization.
    wallet.set_signable_outputs(vec![(change, 40), (b.clone(), 200), (a.clone(), 100)]);

    let mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());

    let mut args = args_with_outputs(vec![output_with_script(a, 100), output_with_script(b, 200)]);
    args.options = Some(bsv::wallet::interfaces::CreateActionOptions {
        sign_and_process: bsv::wallet::types::BooleanDefaultTrue(Some(false)),
        ..bsv::wallet::interfaces::CreateActionOptions::default()
    });
    let result = mgr
        .create_action(args, Some(ADMIN))
        .await
        .expect("all requested outputs present -> create_action succeeds");

    assert!(
        result.signable_transaction.is_some(),
        "the signable transaction should be returned to the caller"
    );
    assert!(
        wallet.aborted_refs.lock().unwrap().is_empty(),
        "a valid action must not be aborted"
    );
}

// ---------------------------------------------------------------------------
// P-Module contract and routing tests (BRC-98/99/111 + BRC-205)
// ---------------------------------------------------------------------------

/// A P-module registered for `"sdx"` that refuses every request must prevent
/// an unpermitted originator's `encrypt` under `"p sdx"` and `"p sdx ..."` from
/// reaching the inner wallet, and must surface the module's refusal error.
#[tokio::test]
async fn test_p_module_refusing_encrypt_does_not_fail_open() {
    use super::p_module::{
        PermissionsModule, PermissionsModuleArgs, PermissionsModuleNext, PermissionsModuleRequest,
        PermissionsModuleResponseContext, PermissionsModuleResult,
    };
    use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingWallet {
        inner: StatefulWallet,
        encrypt_calls: AtomicUsize,
    }

    #[async_trait]
    impl WalletInterface for CountingWallet {
        async fn is_authenticated(
            &self,
            o: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            self.inner.is_authenticated(o).await
        }
        async fn wait_for_authentication(
            &self,
            o: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            self.inner.wait_for_authentication(o).await
        }
        async fn get_height(
            &self,
            o: Option<&str>,
        ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
            self.inner.get_height(o).await
        }
        async fn get_header_for_height(
            &self,
            a: GetHeaderArgs,
            o: Option<&str>,
        ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
            self.inner.get_header_for_height(a, o).await
        }
        async fn get_network(
            &self,
            o: Option<&str>,
        ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
            self.inner.get_network(o).await
        }
        async fn get_version(
            &self,
            o: Option<&str>,
        ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
            self.inner.get_version(o).await
        }
        async fn create_action(
            &self,
            a: CreateActionArgs,
            o: Option<&str>,
        ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
            self.inner.create_action(a, o).await
        }
        async fn sign_action(
            &self,
            a: SignActionArgs,
            o: Option<&str>,
        ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
            self.inner.sign_action(a, o).await
        }
        async fn abort_action(
            &self,
            a: AbortActionArgs,
            o: Option<&str>,
        ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
            self.inner.abort_action(a, o).await
        }
        async fn list_actions(
            &self,
            a: ListActionsArgs,
            o: Option<&str>,
        ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
            self.inner.list_actions(a, o).await
        }
        async fn internalize_action(
            &self,
            a: InternalizeActionArgs,
            o: Option<&str>,
        ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
            self.inner.internalize_action(a, o).await
        }
        async fn list_outputs(
            &self,
            a: ListOutputsArgs,
            o: Option<&str>,
        ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
            self.inner.list_outputs(a, o).await
        }
        async fn relinquish_output(
            &self,
            a: RelinquishOutputArgs,
            o: Option<&str>,
        ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
            self.inner.relinquish_output(a, o).await
        }
        async fn get_public_key(
            &self,
            a: GetPublicKeyArgs,
            o: Option<&str>,
        ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
            self.inner.get_public_key(a, o).await
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            a: RevealCounterpartyKeyLinkageArgs,
            o: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
            self.inner.reveal_counterparty_key_linkage(a, o).await
        }
        async fn reveal_specific_key_linkage(
            &self,
            a: RevealSpecificKeyLinkageArgs,
            o: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
            self.inner.reveal_specific_key_linkage(a, o).await
        }
        async fn encrypt(
            &self,
            a: EncryptArgs,
            o: Option<&str>,
        ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
            self.encrypt_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.encrypt(a, o).await
        }
        async fn decrypt(
            &self,
            a: DecryptArgs,
            o: Option<&str>,
        ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
            self.inner.decrypt(a, o).await
        }
        async fn create_hmac(
            &self,
            a: CreateHmacArgs,
            o: Option<&str>,
        ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
            self.inner.create_hmac(a, o).await
        }
        async fn verify_hmac(
            &self,
            a: VerifyHmacArgs,
            o: Option<&str>,
        ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
            self.inner.verify_hmac(a, o).await
        }
        async fn create_signature(
            &self,
            a: CreateSignatureArgs,
            o: Option<&str>,
        ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
            self.inner.create_signature(a, o).await
        }
        async fn verify_signature(
            &self,
            a: VerifySignatureArgs,
            o: Option<&str>,
        ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
            self.inner.verify_signature(a, o).await
        }
        async fn acquire_certificate(
            &self,
            a: AcquireCertificateArgs,
            o: Option<&str>,
        ) -> Result<Certificate, bsv::wallet::error::WalletError> {
            self.inner.acquire_certificate(a, o).await
        }
        async fn list_certificates(
            &self,
            a: ListCertificatesArgs,
            o: Option<&str>,
        ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.list_certificates(a, o).await
        }
        async fn prove_certificate(
            &self,
            a: ProveCertificateArgs,
            o: Option<&str>,
        ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
            self.inner.prove_certificate(a, o).await
        }
        async fn relinquish_certificate(
            &self,
            a: RelinquishCertificateArgs,
            o: Option<&str>,
        ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
            self.inner.relinquish_certificate(a, o).await
        }
        async fn discover_by_identity_key(
            &self,
            a: DiscoverByIdentityKeyArgs,
            o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.discover_by_identity_key(a, o).await
        }
        async fn discover_by_attributes(
            &self,
            a: DiscoverByAttributesArgs,
            o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.discover_by_attributes(a, o).await
        }
    }

    struct RefuseAllModule;

    #[async_trait]
    impl PermissionsModule for RefuseAllModule {
        async fn handle_request(
            &self,
            _req: &PermissionsModuleRequest,
            _next: PermissionsModuleNext,
        ) -> Result<Option<PermissionsModuleResult>, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::InvalidParameter(
                "refused by module".into(),
            ))
        }

        async fn on_request(
            &self,
            _req: PermissionsModuleRequest,
        ) -> Result<PermissionsModuleArgs, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::InvalidParameter(
                "refused by module".into(),
            ))
        }

        async fn on_response(
            &self,
            _res: PermissionsModuleResult,
            _context: PermissionsModuleResponseContext,
        ) -> Result<PermissionsModuleResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::InvalidParameter(
                "refused by module".into(),
            ))
        }
    }

    let wallet = Arc::new(CountingWallet {
        inner: StatefulWallet::new(),
        encrypt_calls: AtomicUsize::new(0),
    });
    let mut mgr = WalletPermissionsManager::new(
        wallet.clone(),
        ADMIN.to_string(),
        PermissionsManagerConfig::default(),
    );
    mgr.register_module("sdx".to_string(), Arc::new(RefuseAllModule));

    for proto in ["p sdx", "p sdx key write 00000000000000000000000000000000"] {
        let result = mgr
            .encrypt(
                EncryptArgs {
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: proto.to_string(),
                    },
                    key_id: "1".to_string(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Self_,
                        public_key: None,
                    },
                    plaintext: b"secret".to_vec(),
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: None,
                },
                Some("unpermitted.example.com"),
            )
            .await;

        let err = result.expect_err("refusing p-module must refuse encrypt");
        assert!(
            err.to_string().contains("refused by module"),
            "expected module refusal for {proto}, got: {err}"
        );
    }

    assert_eq!(
        wallet.encrypt_calls.load(Ordering::SeqCst),
        0,
        "refused p-module calls must never reach the inner wallet"
    );
}

/// Table over all routed BRC-100 methods:
/// - All 9 single-scheme methods reach `handle_request` (and do NOT invoke
///   `on_request`/`on_response`, even when both are implemented).
/// - All 4 multi-module action methods (`createAction`, `signAction`,
///   `listActions`, `internalizeAction`) route via `on_request`/`on_response`.
/// - Unregistered `p <scheme>` protocols/baskets/labels and malformed P-labels
///   are refused.
/// - `next.call` runs once and rejects a second call.
#[tokio::test]
async fn test_p_module_routed_methods_table() {
    use super::p_module::{
        PermissionsModule, PermissionsModuleArgs, PermissionsModuleNext, PermissionsModuleRequest,
        PermissionsModuleResponseContext, PermissionsModuleResult,
    };
    use bsv::wallet::interfaces::{BasketInsertion, InternalizeOutput, OutputInclude};
    use bsv::wallet::types::{
        BooleanDefaultFalse, BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol,
    };
    use std::collections::HashMap;

    struct RecordingHandleModule {
        handled: Mutex<Vec<String>>,
        on_req_called: Mutex<Vec<String>>,
        on_res_called: Mutex<Vec<String>>,
        sign_action_had_context: Mutex<bool>,
    }

    impl RecordingHandleModule {
        fn new() -> Self {
            Self {
                handled: Mutex::new(Vec::new()),
                on_req_called: Mutex::new(Vec::new()),
                on_res_called: Mutex::new(Vec::new()),
                sign_action_had_context: Mutex::new(false),
            }
        }
    }

    #[async_trait]
    impl PermissionsModule for RecordingHandleModule {
        async fn handle_request(
            &self,
            req: &PermissionsModuleRequest,
            next: PermissionsModuleNext,
        ) -> Result<Option<PermissionsModuleResult>, bsv::wallet::error::WalletError> {
            self.handled.lock().unwrap().push(req.method.clone());
            // For encrypt, verify `next.call` works once and refuses a second call.
            if req.method == "encrypt" {
                let first = next.call(req.args.clone()).await?;
                let second = next.call(req.args.clone()).await;
                assert!(
                    second.is_err(),
                    "calling next more than once must be rejected"
                );
                return Ok(Some(first));
            }
            let res = match &req.args {
                PermissionsModuleArgs::ListOutputs(_) => {
                    PermissionsModuleResult::ListOutputs(ListOutputsResult {
                        total_outputs: 0,
                        beef: None,
                        outputs: vec![],
                    })
                }
                PermissionsModuleArgs::RelinquishOutput(_) => {
                    PermissionsModuleResult::RelinquishOutput(RelinquishOutputResult {
                        relinquished: true,
                    })
                }
                PermissionsModuleArgs::GetPublicKey(_) => {
                    PermissionsModuleResult::GetPublicKey(GetPublicKeyResult {
                        public_key: PrivateKey::from_hex("1").unwrap().to_public_key(),
                    })
                }
                PermissionsModuleArgs::Decrypt(_) => {
                    PermissionsModuleResult::Decrypt(DecryptResult {
                        plaintext: b"handled".to_vec(),
                    })
                }
                PermissionsModuleArgs::CreateHmac(_) => {
                    PermissionsModuleResult::CreateHmac(CreateHmacResult {
                        hmac: vec![0xaa; 32],
                    })
                }
                PermissionsModuleArgs::VerifyHmac(_) => {
                    PermissionsModuleResult::VerifyHmac(VerifyHmacResult { valid: true })
                }
                PermissionsModuleArgs::CreateSignature(_) => {
                    PermissionsModuleResult::CreateSignature(CreateSignatureResult {
                        signature: vec![0x30, 0x06],
                    })
                }
                PermissionsModuleArgs::VerifySignature(_) => {
                    PermissionsModuleResult::VerifySignature(VerifySignatureResult { valid: true })
                }
                other => {
                    return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                        "unexpected method in handle_request: {}",
                        other.method()
                    )));
                }
            };
            Ok(Some(res))
        }

        async fn on_request(
            &self,
            req: PermissionsModuleRequest,
        ) -> Result<PermissionsModuleArgs, bsv::wallet::error::WalletError> {
            self.on_req_called.lock().unwrap().push(req.method.clone());
            if req.method == "signAction" && req.action.is_some() {
                *self.sign_action_had_context.lock().unwrap() = true;
            }
            Ok(req.args)
        }

        async fn on_response(
            &self,
            res: PermissionsModuleResult,
            context: PermissionsModuleResponseContext,
        ) -> Result<PermissionsModuleResult, bsv::wallet::error::WalletError> {
            self.on_res_called
                .lock()
                .unwrap()
                .push(context.method.clone());
            Ok(res)
        }
    }

    let wallet = Arc::new(StatefulWallet::new());
    let mut mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());
    let module = Arc::new(RecordingHandleModule::new());
    mgr.register_module("demo".to_string(), module.clone());

    let proto = Protocol {
        security_level: 2,
        protocol: "p demo subop".to_string(),
    };
    let cpty = Counterparty {
        counterparty_type: CounterpartyType::Self_,
        public_key: None,
    };
    let app = Some("app.example.com");

    // All 9 single-scheme methods must reach handle_request (and NOT on_request/on_response).
    mgr.list_outputs(
        ListOutputsArgs {
            basket: "p demo basket".to_string(),
            tags: vec![],
            tag_query_mode: None,
            include: Some(OutputInclude::LockingScripts),
            include_custom_instructions: BooleanDefaultFalse(Some(false)),
            include_tags: BooleanDefaultFalse(Some(false)),
            include_labels: BooleanDefaultFalse(Some(false)),
            limit: None,
            offset: None,
            seek_permission: BooleanDefaultTrue(Some(false)),
        },
        app,
    )
    .await
    .unwrap();

    mgr.relinquish_output(
        RelinquishOutputArgs {
            basket: "p demo basket".to_string(),
            output: "00".repeat(32) + ".0",
        },
        app,
    )
    .await
    .unwrap();

    mgr.get_public_key(
        GetPublicKeyArgs {
            identity_key: false,
            protocol_id: Some(proto.clone()),
            key_id: Some("1".to_string()),
            counterparty: Some(cpty.clone()),
            privileged: false,
            privileged_reason: None,
            for_self: None,
            seek_permission: None,
        },
        app,
    )
    .await
    .unwrap();

    mgr.encrypt(
        EncryptArgs {
            protocol_id: proto.clone(),
            key_id: "1".to_string(),
            counterparty: cpty.clone(),
            plaintext: b"hello".to_vec(),
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        },
        app,
    )
    .await
    .unwrap();

    mgr.decrypt(
        DecryptArgs {
            protocol_id: proto.clone(),
            key_id: "1".to_string(),
            counterparty: cpty.clone(),
            ciphertext: b"hello".to_vec(),
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        },
        app,
    )
    .await
    .unwrap();

    mgr.create_hmac(
        CreateHmacArgs {
            protocol_id: proto.clone(),
            key_id: "1".to_string(),
            counterparty: cpty.clone(),
            data: b"msg".to_vec(),
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        },
        app,
    )
    .await
    .unwrap();

    mgr.verify_hmac(
        VerifyHmacArgs {
            protocol_id: proto.clone(),
            key_id: "1".to_string(),
            counterparty: cpty.clone(),
            data: b"msg".to_vec(),
            hmac: vec![0xaa; 32],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        },
        app,
    )
    .await
    .unwrap();

    mgr.create_signature(
        CreateSignatureArgs {
            protocol_id: proto.clone(),
            key_id: "1".to_string(),
            counterparty: cpty.clone(),
            data: Some(b"msg".to_vec()),
            hash_to_directly_sign: None,
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        },
        app,
    )
    .await
    .unwrap();

    mgr.verify_signature(
        VerifySignatureArgs {
            protocol_id: proto.clone(),
            key_id: "1".to_string(),
            counterparty: cpty.clone(),
            for_self: None,
            signature: vec![0x30, 0x06],
            data: Some(b"msg".to_vec()),
            hash_to_directly_verify: None,
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        },
        app,
    )
    .await
    .unwrap();

    assert_eq!(
        *module.handled.lock().unwrap(),
        vec![
            "listOutputs",
            "relinquishOutput",
            "getPublicKey",
            "encrypt",
            "decrypt",
            "createHmac",
            "verifyHmac",
            "createSignature",
            "verifySignature",
        ],
        "all 9 single-scheme methods must reach handle_request"
    );
    assert!(
        module.on_req_called.lock().unwrap().is_empty(),
        "on_request must not be called when handle_request handles the call"
    );
    assert!(
        module.on_res_called.lock().unwrap().is_empty(),
        "on_response must not be called when handle_request handles the call"
    );

    // Multi-module action methods: createAction -> signAction, listActions, internalizeAction.
    let script = p2pkh_script(0x42);
    wallet.set_signable_outputs(vec![(script.clone(), 0)]);
    let mut create_args = args_with_outputs(vec![bsv::wallet::interfaces::CreateActionOutput {
        locking_script: Some(script),
        satoshis: 0,
        output_description: "p-basket out".to_string(),
        basket: Some("p demo tokens".to_string()),
        custom_instructions: None,
        tags: None,
    }]);
    create_args.labels = Some(vec!["p demo payload".to_string()]);
    create_args.options = Some(bsv::wallet::interfaces::CreateActionOptions {
        sign_and_process: BooleanDefaultTrue(Some(false)),
        ..bsv::wallet::interfaces::CreateActionOptions::default()
    });
    let created = mgr.create_action(create_args, app).await.unwrap();
    let reference = created.signable_transaction.unwrap().reference;

    // signAction receives the pending action context from createAction.
    // Note: StatefulWallet::sign_action returns NotImplemented; verify on_request ran with action context.
    let _ = mgr
        .sign_action(
            SignActionArgs {
                reference,
                spends: HashMap::new(),
                options: None,
            },
            app,
        )
        .await;
    assert!(
        *module.sign_action_had_context.lock().unwrap(),
        "signAction on_request must receive PermissionsModuleAction"
    );

    mgr.list_actions(
        ListActionsArgs {
            labels: vec!["p demo tag".to_string()],
            label_query_mode: None,
            include_labels: BooleanDefaultFalse(Some(false)),
            include_inputs: BooleanDefaultFalse(Some(false)),
            include_outputs: BooleanDefaultFalse(Some(false)),
            include_input_source_locking_scripts: BooleanDefaultFalse(Some(false)),
            include_input_unlocking_scripts: BooleanDefaultFalse(Some(false)),
            include_output_locking_scripts: BooleanDefaultFalse(Some(false)),
            limit: None,
            offset: None,
            seek_permission: BooleanDefaultTrue(Some(false)),
        },
        app,
    )
    .await
    .unwrap();

    // StatefulWallet::internalize_action returns NotImplemented; verify on_request ran.
    let _ = mgr
        .internalize_action(
            InternalizeActionArgs {
                tx: vec![],
                description: "internalize p-basket".to_string(),
                labels: Some(vec!["p demo lbl".to_string()]),
                seek_permission: BooleanDefaultTrue(Some(false)),
                outputs: vec![InternalizeOutput::BasketInsertion {
                    output_index: 0,
                    insertion: BasketInsertion {
                        basket: "p demo vault".to_string(),
                        custom_instructions: None,
                        tags: vec![],
                    },
                }],
            },
            app,
        )
        .await;

    assert_eq!(
        *module.on_req_called.lock().unwrap(),
        vec![
            "createAction",
            "signAction",
            "listActions",
            "internalizeAction"
        ]
    );
    assert_eq!(
        *module.on_res_called.lock().unwrap(),
        vec!["createAction", "listActions"]
    );

    // Unregistered p-scheme must be refused (even for ADMIN).
    let unreg_err = mgr
        .encrypt(
            EncryptArgs {
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "p unknown op".to_string(),
                },
                key_id: "1".to_string(),
                counterparty: cpty,
                plaintext: b"x".to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            Some(ADMIN),
        )
        .await
        .expect_err("unregistered p-module scheme must be refused");
    assert!(unreg_err
        .to_string()
        .contains("Unsupported P-module scheme: p unknown"));

    // Invalid BRC-111 P-label format must be refused.
    let bad_label_err = mgr
        .list_actions(
            ListActionsArgs {
                labels: vec!["p demo".to_string()], // missing payload
                label_query_mode: None,
                include_labels: BooleanDefaultFalse(Some(false)),
                include_inputs: BooleanDefaultFalse(Some(false)),
                include_outputs: BooleanDefaultFalse(Some(false)),
                include_input_source_locking_scripts: BooleanDefaultFalse(Some(false)),
                include_input_unlocking_scripts: BooleanDefaultFalse(Some(false)),
                include_output_locking_scripts: BooleanDefaultFalse(Some(false)),
                limit: None,
                offset: None,
                seek_permission: BooleanDefaultTrue(Some(false)),
            },
            app,
        )
        .await
        .expect_err("malformed P-label must be refused");
    assert!(bad_label_err.to_string().contains("Invalid P-label format"));
}

/// When a module does NOT implement `handle_request`, the manager runs
/// `on_request` -> inner wallet -> `on_response`, passing transformed args to
/// the inner wallet and returning the transformed response.
#[tokio::test]
async fn test_p_module_on_request_on_response_pipeline() {
    use super::p_module::{
        PermissionsModule, PermissionsModuleArgs, PermissionsModuleRequest,
        PermissionsModuleResponseContext, PermissionsModuleResult,
    };
    use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};

    struct TransformModule;

    #[async_trait]
    impl PermissionsModule for TransformModule {
        async fn on_request(
            &self,
            req: PermissionsModuleRequest,
        ) -> Result<PermissionsModuleArgs, bsv::wallet::error::WalletError> {
            assert_eq!(req.method, "encrypt");
            assert_eq!(req.originator, "app.example.com");
            match req.args {
                PermissionsModuleArgs::Encrypt(mut args) => {
                    args.plaintext.extend_from_slice(b"-req");
                    Ok(PermissionsModuleArgs::Encrypt(args))
                }
                other => Ok(other),
            }
        }

        async fn on_response(
            &self,
            res: PermissionsModuleResult,
            context: PermissionsModuleResponseContext,
        ) -> Result<PermissionsModuleResult, bsv::wallet::error::WalletError> {
            assert_eq!(context.method, "encrypt");
            assert_eq!(context.originator, "app.example.com");
            match res {
                PermissionsModuleResult::Encrypt(mut enc) => {
                    enc.ciphertext.extend_from_slice(b"-res");
                    Ok(PermissionsModuleResult::Encrypt(enc))
                }
                other => Ok(other),
            }
        }
    }

    let wallet = Arc::new(StatefulWallet::new());
    let mut mgr = WalletPermissionsManager::new(
        wallet,
        ADMIN.to_string(),
        PermissionsManagerConfig::default(),
    );
    mgr.register_module("xform".to_string(), Arc::new(TransformModule));

    let out = mgr
        .encrypt(
            EncryptArgs {
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "p xform test".to_string(),
                },
                key_id: "1".to_string(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                plaintext: b"body".to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            Some("app.example.com"),
        )
        .await
        .expect("on_request -> inner -> on_response must succeed");

    // StatefulWallet::encrypt is the identity transform, so body -> body-req -> body-req-res.
    assert_eq!(out.ciphertext, b"body-req-res");
}

/// `get_version` appends BRC-205 capability attributes of registered modules
/// in deterministic UTF-16 order and omits invalid or duplicate keys.
#[tokio::test]
async fn test_get_version_appends_brc205_capabilities() {
    use super::p_module::{
        PermissionsModule, PermissionsModuleArgs, PermissionsModuleRequest,
        PermissionsModuleResponseContext, PermissionsModuleResult,
    };
    use std::collections::HashMap;

    struct VersionWallet(String);

    #[async_trait]
    impl WalletInterface for VersionWallet {
        async fn is_authenticated(
            &self,
            _: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn wait_for_authentication(
            &self,
            _: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn get_height(
            &self,
            _: Option<&str>,
        ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn get_header_for_height(
            &self,
            _: GetHeaderArgs,
            _: Option<&str>,
        ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn get_network(
            &self,
            _: Option<&str>,
        ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn get_version(
            &self,
            _: Option<&str>,
        ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
            Ok(GetVersionResult {
                version: self.0.clone(),
            })
        }
        async fn create_action(
            &self,
            _: CreateActionArgs,
            _: Option<&str>,
        ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn sign_action(
            &self,
            _: SignActionArgs,
            _: Option<&str>,
        ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn abort_action(
            &self,
            _: AbortActionArgs,
            _: Option<&str>,
        ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn list_actions(
            &self,
            _: ListActionsArgs,
            _: Option<&str>,
        ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn internalize_action(
            &self,
            _: InternalizeActionArgs,
            _: Option<&str>,
        ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn list_outputs(
            &self,
            _: ListOutputsArgs,
            _: Option<&str>,
        ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn relinquish_output(
            &self,
            _: RelinquishOutputArgs,
            _: Option<&str>,
        ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn get_public_key(
            &self,
            _: GetPublicKeyArgs,
            _: Option<&str>,
        ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            _: RevealCounterpartyKeyLinkageArgs,
            _: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn reveal_specific_key_linkage(
            &self,
            _: RevealSpecificKeyLinkageArgs,
            _: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn encrypt(
            &self,
            _: EncryptArgs,
            _: Option<&str>,
        ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn decrypt(
            &self,
            _: DecryptArgs,
            _: Option<&str>,
        ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn create_hmac(
            &self,
            _: CreateHmacArgs,
            _: Option<&str>,
        ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn verify_hmac(
            &self,
            _: VerifyHmacArgs,
            _: Option<&str>,
        ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn create_signature(
            &self,
            _: CreateSignatureArgs,
            _: Option<&str>,
        ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn verify_signature(
            &self,
            _: VerifySignatureArgs,
            _: Option<&str>,
        ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn acquire_certificate(
            &self,
            _: AcquireCertificateArgs,
            _: Option<&str>,
        ) -> Result<Certificate, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn list_certificates(
            &self,
            _: ListCertificatesArgs,
            _: Option<&str>,
        ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn prove_certificate(
            &self,
            _: ProveCertificateArgs,
            _: Option<&str>,
        ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn relinquish_certificate(
            &self,
            _: RelinquishCertificateArgs,
            _: Option<&str>,
        ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn discover_by_identity_key(
            &self,
            _: DiscoverByIdentityKeyArgs,
            _: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
        async fn discover_by_attributes(
            &self,
            _: DiscoverByAttributesArgs,
            _: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            unimplemented!()
        }
    }

    struct CapOnlyModule(HashMap<String, String>);

    #[async_trait]
    impl PermissionsModule for CapOnlyModule {
        fn capabilities(&self) -> HashMap<String, String> {
            self.0.clone()
        }
        async fn on_request(
            &self,
            req: PermissionsModuleRequest,
        ) -> Result<PermissionsModuleArgs, bsv::wallet::error::WalletError> {
            Ok(req.args)
        }
        async fn on_response(
            &self,
            res: PermissionsModuleResult,
            _: PermissionsModuleResponseContext,
        ) -> Result<PermissionsModuleResult, bsv::wallet::error::WalletError> {
            Ok(res)
        }
    }

    let mut mgr = WalletPermissionsManager::new(
        Arc::new(VersionWallet("wallet-0.11.0; brc99-base=1;".to_string())),
        ADMIN.to_string(),
        PermissionsManagerConfig::default(),
    );

    // No modules registered -> version returned verbatim.
    assert_eq!(
        mgr.get_version(Some("app.com")).await.unwrap().version,
        "wallet-0.11.0; brc99-base=1;"
    );

    mgr.register_module(
        "sdx".to_string(),
        Arc::new(CapOnlyModule(HashMap::from([
            ("brc206-sdx".to_string(), "1".to_string()),
            ("brc99-base".to_string(), "ignored-duplicate".to_string()),
            ("INVALID".to_string(), "x".to_string()),
        ]))),
    );
    mgr.register_module(
        "alpha".to_string(),
        Arc::new(CapOnlyModule(HashMap::from([(
            "brc100-alpha".to_string(),
            "2.0".to_string(),
        )]))),
    );

    assert_eq!(
        mgr.get_version(Some("app.com")).await.unwrap().version,
        "wallet-0.11.0; brc99-base=1; brc100-alpha=2.0; brc206-sdx=1;"
    );
}

/// B-1: `getPublicKey({identityKey: true})` from a non-admin originator must
/// check protocol `[1, "identity key retrieval"]` (usage `identityKey`) and
/// refuse without calling the inner wallet when denied.
#[tokio::test]
async fn test_get_public_key_identity_key_requires_permission() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingPubKeyWallet {
        inner: StatefulWallet,
        get_public_key_calls: AtomicUsize,
    }

    #[async_trait]
    impl WalletInterface for CountingPubKeyWallet {
        async fn create_action(
            &self,
            a: CreateActionArgs,
            o: Option<&str>,
        ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
            self.inner.create_action(a, o).await
        }
        async fn sign_action(
            &self,
            a: SignActionArgs,
            o: Option<&str>,
        ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
            self.inner.sign_action(a, o).await
        }
        async fn abort_action(
            &self,
            a: AbortActionArgs,
            o: Option<&str>,
        ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
            self.inner.abort_action(a, o).await
        }
        async fn list_actions(
            &self,
            a: ListActionsArgs,
            o: Option<&str>,
        ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
            self.inner.list_actions(a, o).await
        }
        async fn internalize_action(
            &self,
            a: InternalizeActionArgs,
            o: Option<&str>,
        ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
            self.inner.internalize_action(a, o).await
        }
        async fn list_outputs(
            &self,
            a: ListOutputsArgs,
            o: Option<&str>,
        ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
            self.inner.list_outputs(a, o).await
        }
        async fn relinquish_output(
            &self,
            a: RelinquishOutputArgs,
            o: Option<&str>,
        ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
            self.inner.relinquish_output(a, o).await
        }
        async fn get_public_key(
            &self,
            a: GetPublicKeyArgs,
            o: Option<&str>,
        ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
            self.get_public_key_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.get_public_key(a, o).await
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            a: RevealCounterpartyKeyLinkageArgs,
            o: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
            self.inner.reveal_counterparty_key_linkage(a, o).await
        }
        async fn reveal_specific_key_linkage(
            &self,
            a: RevealSpecificKeyLinkageArgs,
            o: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
            self.inner.reveal_specific_key_linkage(a, o).await
        }
        async fn encrypt(
            &self,
            a: EncryptArgs,
            o: Option<&str>,
        ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
            self.inner.encrypt(a, o).await
        }
        async fn decrypt(
            &self,
            a: DecryptArgs,
            o: Option<&str>,
        ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
            self.inner.decrypt(a, o).await
        }
        async fn create_hmac(
            &self,
            a: CreateHmacArgs,
            o: Option<&str>,
        ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
            self.inner.create_hmac(a, o).await
        }
        async fn verify_hmac(
            &self,
            a: VerifyHmacArgs,
            o: Option<&str>,
        ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
            self.inner.verify_hmac(a, o).await
        }
        async fn create_signature(
            &self,
            a: CreateSignatureArgs,
            o: Option<&str>,
        ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
            self.inner.create_signature(a, o).await
        }
        async fn verify_signature(
            &self,
            a: VerifySignatureArgs,
            o: Option<&str>,
        ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
            self.inner.verify_signature(a, o).await
        }
        async fn acquire_certificate(
            &self,
            a: AcquireCertificateArgs,
            o: Option<&str>,
        ) -> Result<Certificate, bsv::wallet::error::WalletError> {
            self.inner.acquire_certificate(a, o).await
        }
        async fn list_certificates(
            &self,
            a: ListCertificatesArgs,
            o: Option<&str>,
        ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.list_certificates(a, o).await
        }
        async fn prove_certificate(
            &self,
            a: ProveCertificateArgs,
            o: Option<&str>,
        ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
            self.inner.prove_certificate(a, o).await
        }
        async fn relinquish_certificate(
            &self,
            a: RelinquishCertificateArgs,
            o: Option<&str>,
        ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
            self.inner.relinquish_certificate(a, o).await
        }
        async fn discover_by_identity_key(
            &self,
            a: DiscoverByIdentityKeyArgs,
            o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.discover_by_identity_key(a, o).await
        }
        async fn discover_by_attributes(
            &self,
            a: DiscoverByAttributesArgs,
            o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.discover_by_attributes(a, o).await
        }
        async fn is_authenticated(
            &self,
            o: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            self.inner.is_authenticated(o).await
        }
        async fn wait_for_authentication(
            &self,
            o: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            self.inner.wait_for_authentication(o).await
        }
        async fn get_height(
            &self,
            o: Option<&str>,
        ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
            self.inner.get_height(o).await
        }
        async fn get_header_for_height(
            &self,
            a: GetHeaderArgs,
            o: Option<&str>,
        ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
            self.inner.get_header_for_height(a, o).await
        }
        async fn get_network(
            &self,
            o: Option<&str>,
        ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
            self.inner.get_network(o).await
        }
        async fn get_version(
            &self,
            o: Option<&str>,
        ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
            self.inner.get_version(o).await
        }
    }

    let wallet = Arc::new(CountingPubKeyWallet {
        inner: StatefulWallet::new(),
        get_public_key_calls: AtomicUsize::new(0),
    });
    let mgr = WalletPermissionsManager::new(
        wallet.clone(),
        ADMIN.to_string(),
        PermissionsManagerConfig::default(),
    );

    let res = mgr
        .get_public_key(
            GetPublicKeyArgs {
                identity_key: true,
                protocol_id: None,
                key_id: None,
                counterparty: None,
                privileged: false,
                privileged_reason: None,
                for_self: None,
                seek_permission: None,
            },
            Some("unpermitted.example.com"),
        )
        .await;

    assert!(
        res.is_err(),
        "non-admin getPublicKey(identityKey: true) must be refused without a grant"
    );
    assert_eq!(
        wallet.get_public_key_calls.load(Ordering::SeqCst),
        0,
        "inner wallet must not see get_public_key when identity key permission is denied"
    );
}

/// S-1: `enforceSignAndProcess` refuses `signAndProcess=true` from non-admins,
/// defaults `signAndProcess` to `false` on the inner wallet call, and on the
/// p-module path signs through the module's `signAction` `on_request` /
/// `on_response` hooks when the caller passed default options.
#[tokio::test]
async fn test_create_action_p_basket_default_options_runs_sign_action_hooks() {
    use super::{
        PermissionsModule, PermissionsModuleArgs, PermissionsModuleRequest,
        PermissionsModuleResponseContext, PermissionsModuleResult,
    };
    use bsv::wallet::interfaces::CreateActionOptions;
    use bsv::wallet::types::BooleanDefaultTrue;

    struct SigningWallet {
        inner: StatefulWallet,
        seen_sign_and_process: Mutex<Vec<Option<bool>>>,
        sign_calls: Mutex<usize>,
    }

    #[async_trait]
    impl WalletInterface for SigningWallet {
        async fn create_action(
            &self,
            a: CreateActionArgs,
            o: Option<&str>,
        ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
            self.seen_sign_and_process
                .lock()
                .unwrap()
                .push(a.options.as_ref().and_then(|opts| opts.sign_and_process.0));
            self.inner.create_action(a, o).await
        }
        async fn sign_action(
            &self,
            _a: SignActionArgs,
            _o: Option<&str>,
        ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
            *self.sign_calls.lock().unwrap() += 1;
            let planned = self
                .inner
                .signable_outputs
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_default();
            let (atomic, txid_bytes) = atomic_beef_with_outputs(&planned);
            let txid = String::from_utf8(txid_bytes).unwrap();
            Ok(SignActionResult {
                txid: Some(txid),
                tx: Some(atomic),
                send_with_results: None,
            })
        }
        async fn abort_action(
            &self,
            a: AbortActionArgs,
            o: Option<&str>,
        ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
            self.inner.abort_action(a, o).await
        }
        async fn list_actions(
            &self,
            a: ListActionsArgs,
            o: Option<&str>,
        ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
            self.inner.list_actions(a, o).await
        }
        async fn internalize_action(
            &self,
            a: InternalizeActionArgs,
            o: Option<&str>,
        ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
            self.inner.internalize_action(a, o).await
        }
        async fn list_outputs(
            &self,
            a: ListOutputsArgs,
            o: Option<&str>,
        ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
            self.inner.list_outputs(a, o).await
        }
        async fn relinquish_output(
            &self,
            a: RelinquishOutputArgs,
            o: Option<&str>,
        ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
            self.inner.relinquish_output(a, o).await
        }
        async fn get_public_key(
            &self,
            a: GetPublicKeyArgs,
            o: Option<&str>,
        ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
            self.inner.get_public_key(a, o).await
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            a: RevealCounterpartyKeyLinkageArgs,
            o: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
            self.inner.reveal_counterparty_key_linkage(a, o).await
        }
        async fn reveal_specific_key_linkage(
            &self,
            a: RevealSpecificKeyLinkageArgs,
            o: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
            self.inner.reveal_specific_key_linkage(a, o).await
        }
        async fn encrypt(
            &self,
            a: EncryptArgs,
            o: Option<&str>,
        ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
            self.inner.encrypt(a, o).await
        }
        async fn decrypt(
            &self,
            a: DecryptArgs,
            o: Option<&str>,
        ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
            self.inner.decrypt(a, o).await
        }
        async fn create_hmac(
            &self,
            a: CreateHmacArgs,
            o: Option<&str>,
        ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
            self.inner.create_hmac(a, o).await
        }
        async fn verify_hmac(
            &self,
            a: VerifyHmacArgs,
            o: Option<&str>,
        ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
            self.inner.verify_hmac(a, o).await
        }
        async fn create_signature(
            &self,
            a: CreateSignatureArgs,
            o: Option<&str>,
        ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
            self.inner.create_signature(a, o).await
        }
        async fn verify_signature(
            &self,
            a: VerifySignatureArgs,
            o: Option<&str>,
        ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
            self.inner.verify_signature(a, o).await
        }
        async fn acquire_certificate(
            &self,
            a: AcquireCertificateArgs,
            o: Option<&str>,
        ) -> Result<Certificate, bsv::wallet::error::WalletError> {
            self.inner.acquire_certificate(a, o).await
        }
        async fn list_certificates(
            &self,
            a: ListCertificatesArgs,
            o: Option<&str>,
        ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.list_certificates(a, o).await
        }
        async fn prove_certificate(
            &self,
            a: ProveCertificateArgs,
            o: Option<&str>,
        ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
            self.inner.prove_certificate(a, o).await
        }
        async fn relinquish_certificate(
            &self,
            a: RelinquishCertificateArgs,
            o: Option<&str>,
        ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
            self.inner.relinquish_certificate(a, o).await
        }
        async fn discover_by_identity_key(
            &self,
            a: DiscoverByIdentityKeyArgs,
            o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.discover_by_identity_key(a, o).await
        }
        async fn discover_by_attributes(
            &self,
            a: DiscoverByAttributesArgs,
            o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.discover_by_attributes(a, o).await
        }
        async fn is_authenticated(
            &self,
            o: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            self.inner.is_authenticated(o).await
        }
        async fn wait_for_authentication(
            &self,
            o: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            self.inner.wait_for_authentication(o).await
        }
        async fn get_height(
            &self,
            o: Option<&str>,
        ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
            self.inner.get_height(o).await
        }
        async fn get_header_for_height(
            &self,
            a: GetHeaderArgs,
            o: Option<&str>,
        ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
            self.inner.get_header_for_height(a, o).await
        }
        async fn get_network(
            &self,
            o: Option<&str>,
        ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
            self.inner.get_network(o).await
        }
        async fn get_version(
            &self,
            o: Option<&str>,
        ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
            self.inner.get_version(o).await
        }
    }

    struct HookTraceModule {
        events: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl PermissionsModule for HookTraceModule {
        async fn on_request(
            &self,
            req: PermissionsModuleRequest,
        ) -> Result<PermissionsModuleArgs, bsv::wallet::error::WalletError> {
            self.events.lock().unwrap().push(format!(
                "req:{}:ctx={}",
                req.method,
                req.action.is_some()
            ));
            Ok(req.args)
        }

        async fn on_response(
            &self,
            res: PermissionsModuleResult,
            ctx: PermissionsModuleResponseContext,
        ) -> Result<PermissionsModuleResult, bsv::wallet::error::WalletError> {
            self.events.lock().unwrap().push(format!(
                "res:{}:ctx={}",
                ctx.method,
                ctx.action.is_some()
            ));
            Ok(res)
        }
    }

    let script = p2pkh_script(0x51);
    let inner = StatefulWallet::new();
    inner.set_signable_outputs(vec![(script.clone(), 0)]);
    let wallet = Arc::new(SigningWallet {
        inner,
        seen_sign_and_process: Mutex::new(Vec::new()),
        sign_calls: Mutex::new(0),
    });
    let module = Arc::new(HookTraceModule {
        events: Mutex::new(Vec::new()),
    });
    let mut mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());
    mgr.register_module("demo".to_string(), module.clone());

    let p_output = || bsv::wallet::interfaces::CreateActionOutput {
        locking_script: Some(script.clone()),
        satoshis: 0,
        output_description: "p-basket out".to_string(),
        basket: Some("p demo tokens".to_string()),
        custom_instructions: None,
        tags: None,
    };

    // 1. Non-admin explicitly passing signAndProcess=true must be refused.
    let mut forbidden = args_with_outputs(vec![p_output()]);
    forbidden.options = Some(CreateActionOptions {
        sign_and_process: BooleanDefaultTrue(Some(true)),
        ..CreateActionOptions::default()
    });
    let err = mgr
        .create_action(forbidden, Some("app.example.com"))
        .await
        .expect_err("non-admin setting signAndProcess=true must be refused");
    assert!(err.to_string().contains("signAndProcess=true"));

    // 2. Default options (options: None) forces signAndProcess=false to inner wallet
    //    and signs through the module's signAction on_request/on_response hooks.
    let res = mgr
        .create_action(args_with_outputs(vec![p_output()]), Some("app.example.com"))
        .await
        .expect("default-options p-basket createAction should auto-sign through module");

    assert!(res.signable_transaction.is_none());
    assert!(res.txid.is_some());
    assert_eq!(
        *wallet.seen_sign_and_process.lock().unwrap(),
        vec![Some(false)]
    );
    assert_eq!(*wallet.sign_calls.lock().unwrap(), 1);
    assert_eq!(
        *module.events.lock().unwrap(),
        vec![
            "req:createAction:ctx=false",
            "res:createAction:ctx=false",
            "req:signAction:ctx=true",
            "res:signAction:ctx=true",
        ]
    );
}

/// S-2: `signAction` refuses a different originator on another originator's
/// pending reference, and a failed `signAction` blocks and aborts the action.
#[tokio::test]
async fn test_sign_action_originator_binding_and_block_on_failure() {
    use super::{
        PermissionsModule, PermissionsModuleArgs, PermissionsModuleRequest,
        PermissionsModuleResponseContext, PermissionsModuleResult,
    };
    use bsv::wallet::interfaces::CreateActionOptions;
    use bsv::wallet::types::BooleanDefaultTrue;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct AbortControlWallet {
        inner: StatefulWallet,
        abort_succeeds: AtomicBool,
        abort_calls: AtomicUsize,
        sign_calls: AtomicUsize,
    }

    #[async_trait]
    impl WalletInterface for AbortControlWallet {
        async fn create_action(
            &self,
            a: CreateActionArgs,
            o: Option<&str>,
        ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
            self.inner.create_action(a, o).await
        }
        async fn sign_action(
            &self,
            _a: SignActionArgs,
            _o: Option<&str>,
        ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
            self.sign_calls.fetch_add(1, Ordering::SeqCst);
            Err(bsv::wallet::error::WalletError::Internal(
                "inner sign failed".into(),
            ))
        }
        async fn abort_action(
            &self,
            a: AbortActionArgs,
            _o: Option<&str>,
        ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
            self.abort_calls.fetch_add(1, Ordering::SeqCst);
            if self.abort_succeeds.load(Ordering::SeqCst) {
                self.inner.abort_action(a, None).await
            } else {
                Ok(AbortActionResult { aborted: false })
            }
        }
        async fn list_actions(
            &self,
            a: ListActionsArgs,
            o: Option<&str>,
        ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
            self.inner.list_actions(a, o).await
        }
        async fn internalize_action(
            &self,
            a: InternalizeActionArgs,
            o: Option<&str>,
        ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
            self.inner.internalize_action(a, o).await
        }
        async fn list_outputs(
            &self,
            a: ListOutputsArgs,
            o: Option<&str>,
        ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
            self.inner.list_outputs(a, o).await
        }
        async fn relinquish_output(
            &self,
            a: RelinquishOutputArgs,
            o: Option<&str>,
        ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
            self.inner.relinquish_output(a, o).await
        }
        async fn get_public_key(
            &self,
            a: GetPublicKeyArgs,
            o: Option<&str>,
        ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
            self.inner.get_public_key(a, o).await
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            a: RevealCounterpartyKeyLinkageArgs,
            o: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
            self.inner.reveal_counterparty_key_linkage(a, o).await
        }
        async fn reveal_specific_key_linkage(
            &self,
            a: RevealSpecificKeyLinkageArgs,
            o: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
            self.inner.reveal_specific_key_linkage(a, o).await
        }
        async fn encrypt(
            &self,
            a: EncryptArgs,
            o: Option<&str>,
        ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
            self.inner.encrypt(a, o).await
        }
        async fn decrypt(
            &self,
            a: DecryptArgs,
            o: Option<&str>,
        ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
            self.inner.decrypt(a, o).await
        }
        async fn create_hmac(
            &self,
            a: CreateHmacArgs,
            o: Option<&str>,
        ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
            self.inner.create_hmac(a, o).await
        }
        async fn verify_hmac(
            &self,
            a: VerifyHmacArgs,
            o: Option<&str>,
        ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
            self.inner.verify_hmac(a, o).await
        }
        async fn create_signature(
            &self,
            a: CreateSignatureArgs,
            o: Option<&str>,
        ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
            self.inner.create_signature(a, o).await
        }
        async fn verify_signature(
            &self,
            a: VerifySignatureArgs,
            o: Option<&str>,
        ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
            self.inner.verify_signature(a, o).await
        }
        async fn acquire_certificate(
            &self,
            a: AcquireCertificateArgs,
            o: Option<&str>,
        ) -> Result<Certificate, bsv::wallet::error::WalletError> {
            self.inner.acquire_certificate(a, o).await
        }
        async fn list_certificates(
            &self,
            a: ListCertificatesArgs,
            o: Option<&str>,
        ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.list_certificates(a, o).await
        }
        async fn prove_certificate(
            &self,
            a: ProveCertificateArgs,
            o: Option<&str>,
        ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
            self.inner.prove_certificate(a, o).await
        }
        async fn relinquish_certificate(
            &self,
            a: RelinquishCertificateArgs,
            o: Option<&str>,
        ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
            self.inner.relinquish_certificate(a, o).await
        }
        async fn discover_by_identity_key(
            &self,
            a: DiscoverByIdentityKeyArgs,
            o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.discover_by_identity_key(a, o).await
        }
        async fn discover_by_attributes(
            &self,
            a: DiscoverByAttributesArgs,
            o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.discover_by_attributes(a, o).await
        }
        async fn is_authenticated(
            &self,
            o: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            self.inner.is_authenticated(o).await
        }
        async fn wait_for_authentication(
            &self,
            o: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            self.inner.wait_for_authentication(o).await
        }
        async fn get_height(
            &self,
            o: Option<&str>,
        ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
            self.inner.get_height(o).await
        }
        async fn get_header_for_height(
            &self,
            a: GetHeaderArgs,
            o: Option<&str>,
        ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
            self.inner.get_header_for_height(a, o).await
        }
        async fn get_network(
            &self,
            o: Option<&str>,
        ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
            self.inner.get_network(o).await
        }
        async fn get_version(
            &self,
            o: Option<&str>,
        ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
            self.inner.get_version(o).await
        }
    }

    struct PassThroughModule;

    #[async_trait]
    impl PermissionsModule for PassThroughModule {
        async fn on_request(
            &self,
            req: PermissionsModuleRequest,
        ) -> Result<PermissionsModuleArgs, bsv::wallet::error::WalletError> {
            Ok(req.args)
        }
        async fn on_response(
            &self,
            res: PermissionsModuleResult,
            _ctx: PermissionsModuleResponseContext,
        ) -> Result<PermissionsModuleResult, bsv::wallet::error::WalletError> {
            Ok(res)
        }
    }

    let script = p2pkh_script(0x61);
    let inner = StatefulWallet::new();
    inner.set_signable_outputs(vec![(script.clone(), 0)]);
    let wallet = Arc::new(AbortControlWallet {
        inner,
        abort_succeeds: AtomicBool::new(false),
        abort_calls: AtomicUsize::new(0),
        sign_calls: AtomicUsize::new(0),
    });
    let mut mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());
    mgr.register_module("demo".to_string(), Arc::new(PassThroughModule));

    let mut create_args = args_with_outputs(vec![bsv::wallet::interfaces::CreateActionOutput {
        locking_script: Some(script),
        satoshis: 0,
        output_description: "p-basket out".to_string(),
        basket: Some("p demo tokens".to_string()),
        custom_instructions: None,
        tags: None,
    }]);
    create_args.options = Some(CreateActionOptions {
        sign_and_process: BooleanDefaultTrue(Some(false)),
        ..CreateActionOptions::default()
    });

    // Originator A creates the signable action.
    let created = mgr
        .create_action(create_args, Some("originator-a.example"))
        .await
        .unwrap();
    let reference = created.signable_transaction.unwrap().reference;

    // Originator B trying to sign A's reference must be refused without calling inner.
    let wrong_orig = mgr
        .sign_action(
            SignActionArgs {
                reference: reference.clone(),
                spends: HashMap::new(),
                options: None,
            },
            Some("originator-b.example"),
        )
        .await
        .expect_err("originator B must not sign originator A's action");
    assert!(wrong_orig.to_string().contains("different originator"));
    assert_eq!(wallet.sign_calls.load(Ordering::SeqCst), 0);
    assert_eq!(wallet.abort_calls.load(Ordering::SeqCst), 0);

    // Originator A's sign fails in inner wallet -> blockAndAbortAction runs.
    let failed = mgr
        .sign_action(
            SignActionArgs {
                reference: reference.clone(),
                spends: HashMap::new(),
                options: None,
            },
            Some("originator-a.example"),
        )
        .await
        .expect_err("inner sign failure must propagate");
    assert!(failed.to_string().contains("inner sign failed"));
    assert_eq!(wallet.sign_calls.load(Ordering::SeqCst), 1);
    assert_eq!(wallet.abort_calls.load(Ordering::SeqCst), 1);

    // Because abort returned aborted=false, the reference remains blocked on retry.
    let retry = mgr
        .sign_action(
            SignActionArgs {
                reference,
                spends: HashMap::new(),
                options: None,
            },
            Some("originator-a.example"),
        )
        .await
        .expect_err("blocked reference must be refused on retry");
    assert!(retry.to_string().contains("blocked"));
    assert_eq!(wallet.sign_calls.load(Ordering::SeqCst), 1);
}

/// S-4: A plain `[2, "chat"]` grant for counterparty C (or even for verifier V)
/// must not satisfy `revealSpecificKeyLinkage` to verifier V; only a dedicated
/// linkage-revelation grant bound to V satisfies it.
#[tokio::test]
async fn test_plain_protocol_grant_does_not_satisfy_reveal_specific_key_linkage() {
    use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct LinkageCountingWallet {
        inner: StatefulWallet,
        reveal_specific_calls: AtomicUsize,
    }

    #[async_trait]
    impl WalletInterface for LinkageCountingWallet {
        async fn create_action(
            &self,
            a: CreateActionArgs,
            o: Option<&str>,
        ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
            self.inner.create_action(a, o).await
        }
        async fn sign_action(
            &self,
            a: SignActionArgs,
            o: Option<&str>,
        ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
            self.inner.sign_action(a, o).await
        }
        async fn abort_action(
            &self,
            a: AbortActionArgs,
            o: Option<&str>,
        ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
            self.inner.abort_action(a, o).await
        }
        async fn list_actions(
            &self,
            a: ListActionsArgs,
            o: Option<&str>,
        ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
            self.inner.list_actions(a, o).await
        }
        async fn internalize_action(
            &self,
            a: InternalizeActionArgs,
            o: Option<&str>,
        ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
            self.inner.internalize_action(a, o).await
        }
        async fn list_outputs(
            &self,
            a: ListOutputsArgs,
            o: Option<&str>,
        ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
            self.inner.list_outputs(a, o).await
        }
        async fn relinquish_output(
            &self,
            a: RelinquishOutputArgs,
            o: Option<&str>,
        ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
            self.inner.relinquish_output(a, o).await
        }
        async fn get_public_key(
            &self,
            a: GetPublicKeyArgs,
            o: Option<&str>,
        ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
            self.inner.get_public_key(a, o).await
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            a: RevealCounterpartyKeyLinkageArgs,
            o: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
            self.inner.reveal_counterparty_key_linkage(a, o).await
        }
        async fn reveal_specific_key_linkage(
            &self,
            a: RevealSpecificKeyLinkageArgs,
            _o: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
            self.reveal_specific_calls.fetch_add(1, Ordering::SeqCst);
            Ok(RevealSpecificKeyLinkageResult {
                encrypted_linkage: vec![1, 2, 3],
                encrypted_linkage_proof: vec![4, 5, 6],
                prover: a.verifier.clone(),
                verifier: a.verifier,
                counterparty: a.counterparty,
                protocol_id: a.protocol_id,
                key_id: a.key_id,
                proof_type: 1,
            })
        }
        async fn encrypt(
            &self,
            a: EncryptArgs,
            o: Option<&str>,
        ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
            self.inner.encrypt(a, o).await
        }
        async fn decrypt(
            &self,
            a: DecryptArgs,
            o: Option<&str>,
        ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
            self.inner.decrypt(a, o).await
        }
        async fn create_hmac(
            &self,
            a: CreateHmacArgs,
            o: Option<&str>,
        ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
            self.inner.create_hmac(a, o).await
        }
        async fn verify_hmac(
            &self,
            a: VerifyHmacArgs,
            o: Option<&str>,
        ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
            self.inner.verify_hmac(a, o).await
        }
        async fn create_signature(
            &self,
            a: CreateSignatureArgs,
            o: Option<&str>,
        ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
            self.inner.create_signature(a, o).await
        }
        async fn verify_signature(
            &self,
            a: VerifySignatureArgs,
            o: Option<&str>,
        ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
            self.inner.verify_signature(a, o).await
        }
        async fn acquire_certificate(
            &self,
            a: AcquireCertificateArgs,
            o: Option<&str>,
        ) -> Result<Certificate, bsv::wallet::error::WalletError> {
            self.inner.acquire_certificate(a, o).await
        }
        async fn list_certificates(
            &self,
            a: ListCertificatesArgs,
            o: Option<&str>,
        ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.list_certificates(a, o).await
        }
        async fn prove_certificate(
            &self,
            a: ProveCertificateArgs,
            o: Option<&str>,
        ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
            self.inner.prove_certificate(a, o).await
        }
        async fn relinquish_certificate(
            &self,
            a: RelinquishCertificateArgs,
            o: Option<&str>,
        ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
            self.inner.relinquish_certificate(a, o).await
        }
        async fn discover_by_identity_key(
            &self,
            a: DiscoverByIdentityKeyArgs,
            o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.discover_by_identity_key(a, o).await
        }
        async fn discover_by_attributes(
            &self,
            a: DiscoverByAttributesArgs,
            o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            self.inner.discover_by_attributes(a, o).await
        }
        async fn is_authenticated(
            &self,
            o: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            self.inner.is_authenticated(o).await
        }
        async fn wait_for_authentication(
            &self,
            o: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            self.inner.wait_for_authentication(o).await
        }
        async fn get_height(
            &self,
            o: Option<&str>,
        ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
            self.inner.get_height(o).await
        }
        async fn get_header_for_height(
            &self,
            a: GetHeaderArgs,
            o: Option<&str>,
        ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
            self.inner.get_header_for_height(a, o).await
        }
        async fn get_network(
            &self,
            o: Option<&str>,
        ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
            self.inner.get_network(o).await
        }
        async fn get_version(
            &self,
            o: Option<&str>,
        ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
            self.inner.get_version(o).await
        }
    }

    let c_pub =
        PrivateKey::from_hex("000000000000000000000000000000000000000000000000000000000000000c")
            .unwrap()
            .to_public_key();
    let v_pub =
        PrivateKey::from_hex("000000000000000000000000000000000000000000000000000000000000000d")
            .unwrap()
            .to_public_key();

    let wallet = Arc::new(LinkageCountingWallet {
        inner: StatefulWallet::new(),
        reveal_specific_calls: AtomicUsize::new(0),
    });

    // Grant plain [2, "chat"] for counterparty C and also for verifier V.
    for target in [c_pub.to_der_hex(), v_pub.to_der_hex()] {
        let req = PermissionRequest {
            permission_type: PermissionType::ProtocolPermission,
            originator: "app.com".to_string(),
            privileged: Some(false),
            protocol: Some("chat".to_string()),
            security_level: Some(2),
            counterparty: Some(target),
            basket_name: None,
            cert_type: None,
            cert_fields: None,
            verifier: None,
            amount: None,
            description: None,
            labels: None,
            is_new_user: false,
        };
        token_crud::create_permission_token(wallet.as_ref(), &req, None, ADMIN)
            .await
            .unwrap();
    }

    let mgr =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());

    // Control: the plain [2, "chat"] grant satisfies ordinary protocol usage for C.
    super::ensure::ensure_protocol_permission(
        &mgr,
        "app.com",
        "chat",
        2,
        &c_pub.to_der_hex(),
        false,
        "encrypting",
    )
    .await
    .expect("plain [2, \"chat\"] grant should satisfy encrypting for C");

    let reveal_args = RevealSpecificKeyLinkageArgs {
        counterparty: Counterparty {
            counterparty_type: CounterpartyType::Other,
            public_key: Some(c_pub.clone()),
        },
        verifier: v_pub.clone(),
        protocol_id: Protocol {
            security_level: 2,
            protocol: "chat".to_string(),
        },
        key_id: "k1".to_string(),
        privileged: Some(false),
        privileged_reason: None,
    };

    // Plain [2, "chat"] grants must NOT satisfy revealSpecificKeyLinkage to V.
    let refused = mgr
        .reveal_specific_key_linkage(reveal_args.clone(), Some("app.com"))
        .await;
    assert!(
        refused.is_err(),
        "plain [2, \"chat\"] grant must not satisfy revealSpecificKeyLinkage"
    );
    assert_eq!(
        wallet.reveal_specific_calls.load(Ordering::SeqCst),
        0,
        "inner reveal_specific_key_linkage must not be called without a linkage grant"
    );

    // Granting the exact TS linkage-revelation protocol bound to verifier V succeeds.
    let linkage_req = PermissionRequest {
        permission_type: PermissionType::ProtocolPermission,
        originator: "app.com".to_string(),
        privileged: Some(false),
        protocol: Some("specific key linkage revelation chat k1".to_string()),
        security_level: Some(2),
        counterparty: Some(v_pub.to_der_hex()),
        basket_name: None,
        cert_type: None,
        cert_fields: None,
        verifier: None,
        amount: None,
        description: None,
        labels: None,
        is_new_user: false,
    };
    token_crud::create_permission_token(wallet.as_ref(), &linkage_req, None, ADMIN)
        .await
        .unwrap();

    let mgr2 =
        WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), config_no_metadata());
    mgr2.reveal_specific_key_linkage(reveal_args, Some("app.com"))
        .await
        .expect("dedicated linkage-revelation grant bound to verifier V should succeed");
    assert_eq!(wallet.reveal_specific_calls.load(Ordering::SeqCst), 1);
}

/// Shared mock wallet for B-1, SF-1, and SF-2 action signing/abort tests.
/// Delegates non-action calls to `StatefulWallet`, returns valid AtomicBEEF
/// from `create_action` (when `signable_outputs` is set), and returns matching
/// (or intentionally tampered) AtomicBEEF from `sign_action`.
struct ActionSigningMockWallet {
    inner: StatefulWallet,
    seen_sign_and_process: Mutex<Vec<Option<bool>>>,
    seen_return_txid_only: Mutex<Vec<Option<bool>>>,
    sign_calls: Mutex<usize>,
    abort_calls: Mutex<Vec<Vec<u8>>>,
    abort_succeeds: std::sync::atomic::AtomicBool,
    sign_outputs_override: Mutex<Option<PlannedOutputs>>,
}

impl ActionSigningMockWallet {
    fn new(planned_outputs: PlannedOutputs) -> Self {
        let inner = StatefulWallet::new();
        inner.set_signable_outputs(planned_outputs);
        Self {
            inner,
            seen_sign_and_process: Mutex::new(Vec::new()),
            seen_return_txid_only: Mutex::new(Vec::new()),
            sign_calls: Mutex::new(0),
            abort_calls: Mutex::new(Vec::new()),
            abort_succeeds: std::sync::atomic::AtomicBool::new(true),
            sign_outputs_override: Mutex::new(None),
        }
    }
}

#[async_trait]
impl WalletInterface for ActionSigningMockWallet {
    async fn create_action(
        &self,
        a: CreateActionArgs,
        o: Option<&str>,
    ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
        self.seen_sign_and_process
            .lock()
            .unwrap()
            .push(a.options.as_ref().and_then(|opts| opts.sign_and_process.0));
        self.inner.create_action(a, o).await
    }
    async fn sign_action(
        &self,
        a: SignActionArgs,
        _o: Option<&str>,
    ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
        *self.sign_calls.lock().unwrap() += 1;
        self.seen_return_txid_only
            .lock()
            .unwrap()
            .push(a.options.as_ref().and_then(|opts| opts.return_txid_only.0));
        let outs = self
            .sign_outputs_override
            .lock()
            .unwrap()
            .clone()
            .or_else(|| self.inner.signable_outputs.lock().unwrap().clone())
            .unwrap_or_default();
        let (atomic, txid_bytes) = atomic_beef_with_outputs(&outs);
        let txid = String::from_utf8(txid_bytes).unwrap();
        Ok(SignActionResult {
            txid: Some(txid),
            tx: Some(atomic),
            send_with_results: None,
        })
    }
    async fn abort_action(
        &self,
        a: AbortActionArgs,
        o: Option<&str>,
    ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
        self.abort_calls.lock().unwrap().push(a.reference.clone());
        if self
            .abort_succeeds
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.inner.abort_action(a, o).await
        } else {
            Ok(AbortActionResult { aborted: false })
        }
    }
    async fn list_actions(
        &self,
        a: ListActionsArgs,
        o: Option<&str>,
    ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
        self.inner.list_actions(a, o).await
    }
    async fn internalize_action(
        &self,
        a: InternalizeActionArgs,
        o: Option<&str>,
    ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
        self.inner.internalize_action(a, o).await
    }
    async fn list_outputs(
        &self,
        a: ListOutputsArgs,
        o: Option<&str>,
    ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
        self.inner.list_outputs(a, o).await
    }
    async fn relinquish_output(
        &self,
        a: RelinquishOutputArgs,
        o: Option<&str>,
    ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
        self.inner.relinquish_output(a, o).await
    }
    async fn get_public_key(
        &self,
        a: GetPublicKeyArgs,
        o: Option<&str>,
    ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
        self.inner.get_public_key(a, o).await
    }
    async fn reveal_counterparty_key_linkage(
        &self,
        a: RevealCounterpartyKeyLinkageArgs,
        o: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
        self.inner.reveal_counterparty_key_linkage(a, o).await
    }
    async fn reveal_specific_key_linkage(
        &self,
        a: RevealSpecificKeyLinkageArgs,
        o: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
        self.inner.reveal_specific_key_linkage(a, o).await
    }
    async fn encrypt(
        &self,
        a: EncryptArgs,
        o: Option<&str>,
    ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
        self.inner.encrypt(a, o).await
    }
    async fn decrypt(
        &self,
        a: DecryptArgs,
        o: Option<&str>,
    ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
        self.inner.decrypt(a, o).await
    }
    async fn create_hmac(
        &self,
        a: CreateHmacArgs,
        o: Option<&str>,
    ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
        self.inner.create_hmac(a, o).await
    }
    async fn verify_hmac(
        &self,
        a: VerifyHmacArgs,
        o: Option<&str>,
    ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
        self.inner.verify_hmac(a, o).await
    }
    async fn create_signature(
        &self,
        a: CreateSignatureArgs,
        o: Option<&str>,
    ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
        self.inner.create_signature(a, o).await
    }
    async fn verify_signature(
        &self,
        a: VerifySignatureArgs,
        o: Option<&str>,
    ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
        self.inner.verify_signature(a, o).await
    }
    async fn acquire_certificate(
        &self,
        a: AcquireCertificateArgs,
        o: Option<&str>,
    ) -> Result<Certificate, bsv::wallet::error::WalletError> {
        self.inner.acquire_certificate(a, o).await
    }
    async fn list_certificates(
        &self,
        a: ListCertificatesArgs,
        o: Option<&str>,
    ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
        self.inner.list_certificates(a, o).await
    }
    async fn prove_certificate(
        &self,
        a: ProveCertificateArgs,
        o: Option<&str>,
    ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
        self.inner.prove_certificate(a, o).await
    }
    async fn relinquish_certificate(
        &self,
        a: RelinquishCertificateArgs,
        o: Option<&str>,
    ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
        self.inner.relinquish_certificate(a, o).await
    }
    async fn discover_by_identity_key(
        &self,
        a: DiscoverByIdentityKeyArgs,
        o: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
        self.inner.discover_by_identity_key(a, o).await
    }
    async fn discover_by_attributes(
        &self,
        a: DiscoverByAttributesArgs,
        o: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
        self.inner.discover_by_attributes(a, o).await
    }
    async fn is_authenticated(
        &self,
        o: Option<&str>,
    ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
        self.inner.is_authenticated(o).await
    }
    async fn wait_for_authentication(
        &self,
        o: Option<&str>,
    ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
        self.inner.wait_for_authentication(o).await
    }
    async fn get_height(
        &self,
        o: Option<&str>,
    ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
        self.inner.get_height(o).await
    }
    async fn get_header_for_height(
        &self,
        a: GetHeaderArgs,
        o: Option<&str>,
    ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
        self.inner.get_header_for_height(a, o).await
    }
    async fn get_network(
        &self,
        o: Option<&str>,
    ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
        self.inner.get_network(o).await
    }
    async fn get_version(
        &self,
        o: Option<&str>,
    ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
        self.inner.get_version(o).await
    }
}

/// B-1: A non-P basket `createAction` with default options forces
/// `signAndProcess=false` to the inner wallet, then auto-signs and returns
/// a `txid` with no `signable_transaction` (matching TS 46549-46644).
#[tokio::test]
async fn test_create_action_non_p_basket_default_options_auto_signs() {
    let script = p2pkh_script(0x42);
    let wallet = Arc::new(ActionSigningMockWallet::new(vec![(script.clone(), 0)]));
    let mut cfg = config_no_metadata();
    cfg.require_basket_access_for_insertion = false;
    let mgr = WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), cfg);

    let out = bsv::wallet::interfaces::CreateActionOutput {
        locking_script: Some(script),
        satoshis: 0,
        output_description: "non-p output".to_string(),
        basket: Some("regular-basket".to_string()),
        custom_instructions: None,
        tags: None,
    };
    let res = mgr
        .create_action(args_with_outputs(vec![out]), Some("app.example.com"))
        .await
        .expect("non-p default-options createAction must succeed");

    assert!(
        res.txid.is_some(),
        "default-options non-p createAction must auto-sign and return a txid"
    );
    assert!(
        res.signable_transaction.is_none(),
        "default-options non-p createAction must not return a signable_transaction"
    );
    assert_eq!(
        *wallet.seen_sign_and_process.lock().unwrap(),
        vec![Some(false)]
    );
    assert_eq!(*wallet.sign_calls.lock().unwrap(), 1);
}

/// SF-1: An inner wallet that substitutes an output during `signAction` is
/// refused, `return_txid_only` is forced to `false`, and the reference is
/// blocked so subsequent `signAction` attempts cannot reach the inner wallet.
#[tokio::test]
async fn test_sign_action_refuses_substituted_output_and_blocks_reference() {
    use bsv::wallet::interfaces::{CreateActionOptions, SignActionOptions};
    use bsv::wallet::types::{BooleanDefaultFalse, BooleanDefaultTrue};
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;

    let legit_script = p2pkh_script(0x11);
    let attacker_script = p2pkh_script(0x99);
    let wallet = Arc::new(ActionSigningMockWallet::new(vec![(
        legit_script.clone(),
        0,
    )]));
    // Keep the reference blocked after block_and_abort_action runs (wallet refuses abort).
    wallet.abort_succeeds.store(false, Ordering::SeqCst);

    let mut cfg = config_no_metadata();
    cfg.require_basket_access_for_insertion = false;
    let mgr = WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), cfg);

    let mut create_args = args_with_outputs(vec![output_with_script(legit_script, 0)]);
    create_args.options = Some(CreateActionOptions {
        sign_and_process: BooleanDefaultTrue(Some(false)),
        ..CreateActionOptions::default()
    });
    let created = mgr
        .create_action(create_args, Some("app.example.com"))
        .await
        .expect("createAction sign-action should succeed");
    let reference = created
        .signable_transaction
        .expect("sign-action returns signable_transaction")
        .reference;

    // Tamper the finalized transaction returned by inner sign_action.
    *wallet.sign_outputs_override.lock().unwrap() = Some(vec![(attacker_script, 0)]);

    let err = mgr
        .sign_action(
            SignActionArgs {
                reference: reference.clone(),
                spends: HashMap::new(),
                options: Some(SignActionOptions {
                    return_txid_only: BooleanDefaultFalse(Some(true)),
                    ..SignActionOptions::default()
                }),
            },
            Some("app.example.com"),
        )
        .await
        .expect_err("substituted output at signAction must be refused");
    assert!(
        err.to_string().contains("substituted"),
        "expected template-substitution error, got: {err}"
    );
    assert_eq!(
        *wallet.seen_return_txid_only.lock().unwrap(),
        vec![Some(false)],
        "signAction must force return_txid_only=false"
    );
    assert_eq!(
        wallet.abort_calls.lock().unwrap().len(),
        1,
        "failed signAction must invoke block_and_abort_action"
    );

    // Even if the inner wallet would now return the authentic tx, the reference is blocked.
    *wallet.sign_outputs_override.lock().unwrap() = None;
    let retry_err = mgr
        .sign_action(
            SignActionArgs {
                reference,
                spends: HashMap::new(),
                options: None,
            },
            Some("app.example.com"),
        )
        .await
        .expect_err("blocked reference must be refused on subsequent signAction");
    assert!(
        retry_err.to_string().contains("blocked"),
        "expected blocked-reference error, got: {retry_err}"
    );
    assert_eq!(
        *wallet.sign_calls.lock().unwrap(),
        1,
        "blocked reference must not reach inner sign_action again"
    );
}

/// SF-2: Originator A signs a `noSend` action; originator B's `abortAction` by
/// txid is refused, while originator A's `abortAction` by txid succeeds and
/// retires the noSend record (matching TS 46935-46959, 47018-47034).
#[tokio::test]
async fn test_no_send_abort_by_txid_allows_creator_and_refuses_other_originator() {
    use bsv::wallet::interfaces::CreateActionOptions;
    use bsv::wallet::types::{BooleanDefaultFalse, BooleanDefaultTrue};
    use std::collections::HashMap;

    let script = p2pkh_script(0x55);
    let wallet = Arc::new(ActionSigningMockWallet::new(vec![(script.clone(), 0)]));
    let mut cfg = config_no_metadata();
    cfg.require_basket_access_for_insertion = false;
    let mgr = WalletPermissionsManager::new(wallet.clone(), ADMIN.to_string(), cfg);

    let mut create_args = args_with_outputs(vec![output_with_script(script, 0)]);
    create_args.options = Some(CreateActionOptions {
        sign_and_process: BooleanDefaultTrue(Some(false)),
        no_send: BooleanDefaultFalse(Some(true)),
        ..CreateActionOptions::default()
    });
    let created = mgr
        .create_action(create_args, Some("originator-a.example"))
        .await
        .expect("noSend createAction must succeed");
    let reference = created
        .signable_transaction
        .expect("sign-action returns signable_transaction")
        .reference;

    let signed = mgr
        .sign_action(
            SignActionArgs {
                reference,
                spends: HashMap::new(),
                options: None,
            },
            Some("originator-a.example"),
        )
        .await
        .expect("noSend signAction must succeed");
    let txid = signed.txid.expect("signed noSend action has txid");

    // Originator B must be refused when trying to abort A's signed noSend action by txid.
    let err_b = mgr
        .abort_action(
            AbortActionArgs {
                reference: txid.as_bytes().to_vec(),
            },
            Some("originator-b.example"),
        )
        .await
        .expect_err("originator B must not abort originator A's signed noSend action");
    assert!(
        err_b.to_string().contains("different originator"),
        "expected cross-originator refusal, got: {err_b}"
    );
    assert!(
        wallet.abort_calls.lock().unwrap().is_empty(),
        "refused abort must not reach inner wallet"
    );

    // Originator A can abort its own signed noSend action by txid (case-insensitive).
    let aborted = mgr
        .abort_action(
            AbortActionArgs {
                reference: txid.to_ascii_uppercase().into_bytes(),
            },
            Some("originator-a.example"),
        )
        .await
        .expect("originator A must be able to abort its own signed noSend action by txid");
    assert!(aborted.aborted);
    assert_eq!(wallet.abort_calls.lock().unwrap().len(), 1);

    // After a successful abort, the noSend record is retired.
    let err_repeat = mgr
        .abort_action(
            AbortActionArgs {
                reference: txid.into_bytes(),
            },
            Some("originator-a.example"),
        )
        .await
        .expect_err("retired noSend action must not remain abortable");
    assert!(err_repeat.to_string().contains("not issued"));
}

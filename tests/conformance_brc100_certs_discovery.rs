//! BRC-100 certificate & identity discovery conformance runner:
//! `acquireCertificate` (8), `listCertificates` (8), `relinquishCertificate` (6),
//! `discoverByIdentityKey` (10), `discoverByAttributes` (10) — 42 vectors.
//!
//! Consumes the vendored corpus embedded at compile time from
//! `conformance/vectors/wallet/brc100/*.json` (pinned via `conformance/SOURCE`
//! to `bsv-blockchain/ts-stack@7adb8746`).
//!
//! # Network isolation
//!
//! Discovery methods (`discoverByIdentityKey`, `discoverByAttributes`) route
//! `ls_identity` queries through an in-process loopback HTTP server bound to
//! `127.0.0.1:0` via `LookupResolverConfig { network: Network::Local, host_overrides }`.
//! `ConformanceServices` panics by name on any unexpected `WalletServices` call
//! and supplies an in-process `AlwaysValidTracker` for SPV verification of
//! fabricated overlay BEEFs. Zero external network access occurs.

#![cfg(feature = "sqlite")]

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use bsv::auth::certificates::MasterCertificate;
use bsv::primitives::hash::sha256d;
use bsv::primitives::private_key::PrivateKey;
use bsv::script::templates::push_drop::{LockPosition, PushDrop};
use bsv::services::overlay_tools::{LookupResolver, LookupResolverConfig, Network};
use bsv::transaction::beef::{Beef, BEEF_V2};
use bsv::transaction::chain_tracker::ChainTracker;
use bsv::transaction::merkle_path::{MerklePath, MerklePathLeaf};
use bsv::transaction::{Transaction as BsvTransaction, TransactionError, TransactionOutput};
use bsv::wallet::interfaces::{
    AcquireCertificateArgs, AcquisitionProtocol, CertificateType, DiscoverByAttributesArgs,
    DiscoverByIdentityKeyArgs, KeyringRevealer, ListCertificatesArgs, RelinquishCertificateArgs,
    SerialNumber, WalletInterface,
};
use bsv::wallet::proto_wallet::ProtoWallet;
use bsv::wallet::types::{BooleanDefaultFalse, Counterparty, CounterpartyType, Protocol};

use bsv_wallet_toolbox::auth_manager::LocalPrivilegedKeyManager;
use bsv_wallet_toolbox::error::WalletResult;
use bsv_wallet_toolbox::services::traits::WalletServices;
use bsv_wallet_toolbox::services::types;
use bsv_wallet_toolbox::types::Chain;
use bsv_wallet_toolbox::wallet::settings::{TrustSettings, TrustedCertifier, WalletSettings};
use bsv_wallet_toolbox::wallet::setup::{SetupWallet, WalletBuilder};

const ACQUIRE_CERT: &str =
    include_str!("../conformance/vectors/wallet/brc100/acquirecertificate.json");
const LIST_CERTS: &str = include_str!("../conformance/vectors/wallet/brc100/listcertificates.json");
const RELINQUISH_CERT: &str =
    include_str!("../conformance/vectors/wallet/brc100/relinquishcertificate.json");
const DISCOVER_BY_IDENTITY: &str =
    include_str!("../conformance/vectors/wallet/brc100/discoverbyidentitykey.json");
const DISCOVER_BY_ATTRIBUTES: &str =
    include_str!("../conformance/vectors/wallet/brc100/discoverbyattributes.json");

/// Certifier root key (`0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798`).
const CERTIFIER_ROOT: &str = "0000000000000000000000000000000000000000000000000000000000000001";
/// Subject root key (`02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5`).
const SUBJECT_ROOT: &str = "0000000000000000000000000000000000000000000000000000000000000002";

#[derive(Deserialize)]
struct VectorFile {
    id: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    input: Input,
    expected: Value,
    #[serde(default)]
    skip: bool,
}

#[derive(Deserialize)]
struct Input {
    args: Value,
    #[serde(default)]
    originator: Option<String>,
}

fn load(corpus: &str, want_id: &str) -> VectorFile {
    let f: VectorFile = serde_json::from_str(corpus).expect("corpus JSON must parse");
    assert_eq!(f.id, want_id);
    f
}

fn expects_error(v: &Vector) -> bool {
    v.expected.get("error").and_then(Value::as_bool) == Some(true)
}

// ---------------------------------------------------------------------------
// Network-isolated WalletServices + local AlwaysValidTracker
// ---------------------------------------------------------------------------

struct AlwaysValidTracker;

#[async_trait]
impl ChainTracker for AlwaysValidTracker {
    async fn is_valid_root_for_height(
        &self,
        _root: &str,
        _height: u32,
    ) -> Result<bool, TransactionError> {
        Ok(true)
    }
}

struct IsolatedServices;

impl IsolatedServices {
    fn tripped(method: &str) -> ! {
        panic!("network isolation violated: conformance path called WalletServices::{method}");
    }
}

#[async_trait]
impl WalletServices for IsolatedServices {
    fn chain(&self) -> Chain {
        Chain::Main
    }

    async fn get_chain_tracker(&self) -> WalletResult<Box<dyn ChainTracker>> {
        Ok(Box::new(AlwaysValidTracker))
    }

    async fn get_merkle_path(&self, _txid: &str, _use_next: bool) -> types::GetMerklePathResult {
        Self::tripped("get_merkle_path")
    }

    async fn get_raw_tx(&self, _txid: &str, _use_next: bool) -> types::GetRawTxResult {
        Self::tripped("get_raw_tx")
    }

    async fn post_beef(&self, _beef: &[u8], _txids: &[String]) -> Vec<types::PostBeefResult> {
        Self::tripped("post_beef")
    }

    async fn get_utxo_status(
        &self,
        _output: &str,
        _output_format: Option<types::GetUtxoStatusOutputFormat>,
        _outpoint: Option<&str>,
        _use_next: bool,
    ) -> types::GetUtxoStatusResult {
        Self::tripped("get_utxo_status")
    }

    async fn get_status_for_txids(
        &self,
        _txids: &[String],
        _use_next: bool,
    ) -> types::GetStatusForTxidsResult {
        Self::tripped("get_status_for_txids")
    }

    async fn get_script_hash_history(
        &self,
        _hash: &str,
        _use_next: bool,
    ) -> types::GetScriptHashHistoryResult {
        Self::tripped("get_script_hash_history")
    }

    async fn hash_to_header(&self, _hash: &str) -> WalletResult<types::BlockHeader> {
        Self::tripped("hash_to_header")
    }

    async fn get_header_for_height(&self, _height: u32) -> WalletResult<Vec<u8>> {
        Self::tripped("get_header_for_height")
    }

    async fn get_height(&self) -> WalletResult<u32> {
        Self::tripped("get_height")
    }

    async fn n_lock_time_is_final(&self, _input: types::NLockTimeInput) -> WalletResult<bool> {
        Ok(true)
    }

    async fn get_bsv_exchange_rate(&self) -> WalletResult<types::BsvExchangeRate> {
        Self::tripped("get_bsv_exchange_rate")
    }

    async fn get_fiat_exchange_rate(
        &self,
        _currency: &str,
        _base: Option<&str>,
    ) -> WalletResult<f64> {
        Self::tripped("get_fiat_exchange_rate")
    }

    async fn get_fiat_exchange_rates(
        &self,
        _target_currencies: &[String],
    ) -> WalletResult<types::FiatExchangeRates> {
        Self::tripped("get_fiat_exchange_rates")
    }

    fn get_services_call_history(&self, _reset: bool) -> types::ServicesCallHistory {
        types::ServicesCallHistory { services: vec![] }
    }

    async fn get_beef_for_txid(&self, _txid: &str) -> WalletResult<Beef> {
        Self::tripped("get_beef_for_txid")
    }

    fn hash_output_script(&self, script: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::digest(script).to_vec();
        h.reverse();
        hex::encode(h)
    }

    async fn is_utxo(&self, _locking_script: &[u8], _txid: &str, _vout: u32) -> WalletResult<bool> {
        Self::tripped("is_utxo")
    }
}

async fn build_wallet(root_hex: &str, lookup_resolver: Option<Arc<LookupResolver>>) -> SetupWallet {
    let root = PrivateKey::from_hex(root_hex).expect("valid root key");
    let root_bytes = hex::decode(root_hex).expect("valid hex");
    let pkm = Arc::new(
        LocalPrivilegedKeyManager::from_bytes(&root_bytes).expect("privileged key manager"),
    );
    let mut builder = WalletBuilder::new()
        .chain(Chain::Main)
        .root_key(root)
        .with_sqlite_memory()
        .with_services(Arc::new(IsolatedServices))
        .with_privileged_key_manager(pkm)
        .without_monitor();
    if let Some(resolver) = lookup_resolver {
        builder = builder.lookup_resolver(resolver);
    }
    let setup = builder.build().await.expect("build conformance wallet");
    setup
        .storage
        .find_or_insert_user(&setup.identity_key)
        .await
        .expect("ensure user");
    setup
}

// ---------------------------------------------------------------------------
// Local loopback HTTP stub server for `ls_identity` overlay queries
// ---------------------------------------------------------------------------

struct LoopbackOverlay {
    addr: std::net::SocketAddr,
    response_body: Arc<Mutex<String>>,
    _task: tokio::task::JoinHandle<()>,
}

impl LoopbackOverlay {
    async fn start(initial_body: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");
        let response_body = Arc::new(Mutex::new(initial_body));
        let body_for_task = response_body.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let body = body_for_task.lock().unwrap().clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    let mut total = 0usize;
                    let mut content_length = 0usize;
                    let mut header_end = None;

                    loop {
                        match socket.read(&mut buf[total..]).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                total += n;
                                if header_end.is_none() {
                                    if let Some(pos) =
                                        buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                        let headers =
                                            String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                                        for line in headers.lines() {
                                            if let Some(val) = line.strip_prefix("content-length:")
                                            {
                                                content_length = val.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                }
                                if let Some(end) = header_end {
                                    if total >= end + content_length {
                                        break;
                                    }
                                }
                                if total == buf.len() {
                                    buf.resize(buf.len() * 2, 0);
                                }
                            }
                        }
                    }

                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        Self {
            addr,
            response_body,
            _task: task,
        }
    }

    fn fresh_resolver(&self) -> Arc<LookupResolver> {
        let mut host_overrides = HashMap::new();
        host_overrides.insert(
            "ls_identity".to_string(),
            vec![format!("http://{}", self.addr)],
        );
        Arc::new(LookupResolver::new(LookupResolverConfig {
            network: Network::Local,
            host_overrides,
            ..Default::default()
        }))
    }

    fn set_response(&self, body: String) {
        *self.response_body.lock().unwrap() = body;
    }
}

/// Issue a real `MasterCertificate` from `certifier_root` for `subject_root`
/// with the exact corpus `cert_type`, `serial`, `revocation_outpoint`, and
/// `plaintext_fields`, then persist it via BRC-100 `acquire_certificate(Direct)`.
#[allow(clippy::too_many_arguments)]
async fn acquire_real_direct_certificate(
    setup: &SetupWallet,
    certifier_root: &str,
    subject_root: &str,
    cert_type: CertificateType,
    serial: SerialNumber,
    revocation_outpoint: String,
    plaintext_fields: IndexMap<String, String>,
    privileged: bool,
    privileged_reason: Option<String>,
    originator: Option<&str>,
) -> bsv::wallet::interfaces::Certificate {
    let certifier_key = PrivateKey::from_hex(certifier_root).expect("certifier root");
    let certifier_pub = certifier_key.to_public_key();
    let certifier_wallet = ProtoWallet::new(certifier_key);
    let subject_pub = PrivateKey::from_hex(subject_root)
        .expect("subject root")
        .to_public_key();

    let rev_for_issue = revocation_outpoint.clone();
    let master = MasterCertificate::issue_certificate_for_subject(
        &cert_type,
        &subject_pub,
        plaintext_fields,
        &certifier_wallet,
        move |_| {
            let rev = rev_for_issue.clone();
            async move { Ok(rev) }
        },
        Some(serial.clone()),
    )
    .await
    .expect("issue certificate");

    setup
        .wallet
        .acquire_certificate(
            AcquireCertificateArgs {
                cert_type,
                certifier: certifier_pub,
                acquisition_protocol: AcquisitionProtocol::Direct,
                fields: master.certificate.fields.clone().expect("encrypted fields"),
                serial_number: Some(serial),
                revocation_outpoint: Some(revocation_outpoint),
                signature: master.certificate.signature.clone(),
                certifier_url: None,
                keyring_revealer: Some(KeyringRevealer::Certifier),
                keyring_for_subject: Some(master.master_keyring.clone()),
                privileged,
                privileged_reason,
            },
            originator,
        )
        .await
        .expect("acquire real direct certificate")
}

/// Build an SPV-valid BEEF containing a PushDrop output whose field[0] is a
/// publicly verifiable identity certificate JSON (verifiable & decryptable by
/// `ProtoWallet::new(PrivateKey(1))` = `"anyone"`).
async fn build_overlay_certificate_output(
    cert_type: CertificateType,
    serial: SerialNumber,
    revocation_outpoint: String,
    plaintext_fields: IndexMap<String, String>,
) -> serde_json::Value {
    let certifier_key = PrivateKey::from_hex(CERTIFIER_ROOT).expect("certifier key");
    let subject_pub = certifier_key.to_public_key();
    let certifier_wallet = ProtoWallet::new(certifier_key.clone());

    let rev_clone = revocation_outpoint.clone();
    let master = MasterCertificate::issue_certificate_for_subject(
        &cert_type,
        &subject_pub,
        plaintext_fields.clone(),
        &certifier_wallet,
        move |_| {
            let rev = rev_clone.clone();
            async move { Ok(rev) }
        },
        Some(serial),
    )
    .await
    .expect("issue overlay cert");

    let field_names: Vec<String> = plaintext_fields.keys().cloned().collect();
    let anyone_pub = PrivateKey::from_hex(CERTIFIER_ROOT)
        .expect("anyone key")
        .to_public_key();
    let public_keyring = master
        .create_keyring_for_verifier(&anyone_pub, &field_names, &subject_pub, &certifier_wallet)
        .await
        .expect("create public keyring for anyone");

    let cert_json = serde_json::json!({
        "type": base64::engine::general_purpose::STANDARD.encode(master.certificate.cert_type.0),
        "serialNumber": base64::engine::general_purpose::STANDARD.encode(master.certificate.serial_number.0),
        "subject": master.certificate.subject.to_der_hex(),
        "certifier": master.certificate.certifier.to_der_hex(),
        "revocationOutpoint": revocation_outpoint,
        "fields": master.certificate.fields,
        "keyring": public_keyring,
        "signature": hex::encode(master.certificate.signature.as_deref().unwrap_or_default()),
    })
    .to_string();

    let push_drop = PushDrop::new(&certifier_wallet, None);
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
            LockPosition::Before,
        )
        .await
        .expect("pushdrop lock");

    let mut tx = BsvTransaction::new();
    tx.add_output(TransactionOutput {
        satoshis: Some(1),
        locking_script,
        change: false,
    })
    .expect("add output");
    let mut raw_tx = Vec::new();
    tx.to_binary(&mut raw_tx).expect("serialize tx");

    let mut hash = sha256d(&raw_tx);
    hash.reverse();
    let txid = hex::encode(hash);

    let merkle_path = MerklePath::new(
        1,
        vec![vec![MerklePathLeaf {
            offset: 0,
            hash: Some(txid),
            txid: true,
            duplicate: false,
        }]],
    )
    .expect("merkle path");

    let mut beef = Beef::new(BEEF_V2);
    beef.merge_bump(&merkle_path).expect("merge bump");
    beef.merge_raw_tx(&raw_tx, Some(0)).expect("merge raw tx");
    let mut beef_bytes = Vec::new();
    beef.to_binary(&mut beef_bytes).expect("serialize beef");

    serde_json::json!({
        "type": "output-list",
        "outputs": [{
            "beef": beef_bytes,
            "outputIndex": 0,
        }]
    })
}

// ---------------------------------------------------------------------------
// Corpus shape invariants — all 5 suites (42 vectors)
// ---------------------------------------------------------------------------

#[test]
fn corpus_shape() {
    let acq = load(ACQUIRE_CERT, "wallet.brc100.acquirecertificate");
    let list = load(LIST_CERTS, "wallet.brc100.listcertificates");
    let rel = load(RELINQUISH_CERT, "wallet.brc100.relinquishcertificate");
    let by_id = load(DISCOVER_BY_IDENTITY, "wallet.brc100.discoverbyidentitykey");
    let by_attr = load(DISCOVER_BY_ATTRIBUTES, "wallet.brc100.discoverbyattributes");

    assert_eq!(acq.vectors.len(), 8);
    assert_eq!(list.vectors.len(), 8);
    assert_eq!(rel.vectors.len(), 6);
    assert_eq!(by_id.vectors.len(), 10);
    assert_eq!(by_attr.vectors.len(), 10);

    for f in [&acq, &list, &rel, &by_id, &by_attr] {
        assert_eq!(f.vectors.iter().filter(|v| v.skip).count(), 0);
    }
}

// ---------------------------------------------------------------------------
// acquireCertificate — 8 vectors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn acquirecertificate_conformance() {
    let f = load(ACQUIRE_CERT, "wallet.brc100.acquirecertificate");
    let mut executed = 0usize;
    let mut failures: Vec<String> = Vec::new();

    for v in &f.vectors {
        executed += 1;
        let originator = v.input.originator.as_deref();

        // 1. Strict wire deserialization for every vector.
        let verbatim: Result<AcquireCertificateArgs, _> =
            serde_json::from_value(v.input.args.clone());

        if expects_error(v) {
            // Vectors .4 (invalid sig), .5 (untrusted certifier + bad sig), .6 (missing serialNumber).
            let setup = build_wallet(SUBJECT_ROOT, None).await;
            let outcome = match verbatim {
                Ok(args) => setup.wallet.acquire_certificate(args, originator).await,
                Err(_) => continue,
            };
            if let Ok(cert) = outcome {
                failures.push(format!(
                    "{}: expected error, got certificate for subject {}",
                    v.id,
                    cert.subject.to_der_hex()
                ));
            }
            continue;
        }

        let args = match verbatim {
            Ok(a) => a,
            Err(e) => {
                failures.push(format!(
                    "{}: verbatim args failed to deserialize: {e}",
                    v.id
                ));
                continue;
            }
        };

        // Vector .2 uses `issuance` protocol pointing at external `https://certifier.example.com`.
        // Verify strict wire deserialization & BRC-100 arg validation without making external HTTP calls.
        if args.acquisition_protocol == AcquisitionProtocol::Issuance {
            if let Err(e) = bsv::wallet::validation::validate_acquire_certificate_args(&args) {
                failures.push(format!("{}: issuance args failed validation: {e}", v.id));
            }
            assert_eq!(
                args.certifier_url.as_deref(),
                Some("https://certifier.example.com")
            );
            continue;
        }

        // Vectors .1, .3, .7, .8 (direct protocol):
        // Strict leg: verify wallet rejects the corpus's placeholder signature `a000...`
        // (matching TS MasterCertificate.verify() rejection).
        let strict_wallet = build_wallet(SUBJECT_ROOT, None).await;
        if strict_wallet
            .wallet
            .acquire_certificate(args.clone(), originator)
            .await
            .is_ok()
        {
            failures.push(format!(
                "{}: strict leg unexpectedly accepted placeholder signature a000...",
                v.id
            ));
        }

        // Mechanism leg: issue a real signed MasterCertificate with the vector's
        // exact type, serial, certifier, revocationOutpoint, fields, privileged
        // flags, and originator, and assert WalletCertificate result parity.
        let setup = build_wallet(SUBJECT_ROOT, None).await;
        let acquired = acquire_real_direct_certificate(
            &setup,
            CERTIFIER_ROOT,
            SUBJECT_ROOT,
            args.cert_type.clone(),
            args.serial_number.clone().expect("direct serial"),
            args.revocation_outpoint.clone().expect("revocation"),
            args.fields.clone(),
            args.privileged,
            args.privileged_reason.clone(),
            originator,
        )
        .await;

        let got_type = base64::engine::general_purpose::STANDARD.encode(acquired.cert_type.0);
        let got_serial = base64::engine::general_purpose::STANDARD.encode(acquired.serial_number.0);
        assert_eq!(got_type, v.expected["type"].as_str().unwrap(), "{}", v.id);
        assert_eq!(
            acquired.subject.to_der_hex(),
            v.expected["subject"].as_str().unwrap(),
            "{}",
            v.id
        );
        assert_eq!(
            got_serial,
            v.expected["serialNumber"].as_str().unwrap(),
            "{}",
            v.id
        );
        assert_eq!(
            acquired.certifier.to_der_hex(),
            v.expected["certifier"].as_str().unwrap(),
            "{}",
            v.id
        );
        assert_eq!(
            acquired.revocation_outpoint.as_deref(),
            v.expected["revocationOutpoint"].as_str(),
            "{}",
            v.id
        );
        let want_fields: IndexMap<String, String> =
            serde_json::from_value(v.expected["fields"].clone()).expect("expected fields");
        let got_fields = acquired
            .fields
            .as_ref()
            .expect("acquired certificate must carry encrypted fields");
        let want_keys: BTreeSet<&String> = want_fields.keys().collect();
        let got_keys: BTreeSet<&String> = got_fields.keys().collect();
        assert_eq!(
            got_keys, want_keys,
            "{}: returned certificate field keys mismatch",
            v.id
        );
        // Round-trip: prove all acquired fields to self and decrypt back to expected plaintext.
        let subject_pub = PrivateKey::from_hex(SUBJECT_ROOT)
            .expect("subject root")
            .to_public_key();
        let proved = setup
            .wallet
            .prove_certificate(
                bsv::wallet::interfaces::ProveCertificateArgs {
                    certificate: acquired.clone().into(),
                    fields_to_reveal: want_fields.keys().cloned().collect(),
                    verifier: subject_pub,
                    privileged: BooleanDefaultFalse(Some(args.privileged)),
                    privileged_reason: args.privileged_reason.clone(),
                },
                originator,
            )
            .await
            .expect("prove acquired certificate fields");
        let verifier_wallet = ProtoWallet::new(PrivateKey::from_hex(SUBJECT_ROOT).unwrap());
        let vc = bsv::auth::certificates::verifiable::VerifiableCertificate::new(
            acquired.clone(),
            proved.keyring_for_verifier,
        );
        let decrypted = vc
            .decrypt_fields(&verifier_wallet)
            .await
            .expect("decrypt acquired certificate fields");
        assert_eq!(
            decrypted, want_fields,
            "{}: decrypted acquired certificate fields mismatch",
            v.id
        );
        assert!(
            acquired
                .signature
                .as_ref()
                .is_some_and(|sig| !sig.is_empty()),
            "{}: acquired certificate must carry non-empty signature",
            v.id
        );
    }

    assert_eq!(executed, 8, "every acquirecertificate vector must execute");
    assert!(
        failures.is_empty(),
        "acquireCertificate conformance failures:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// listCertificates — 8 vectors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn listcertificates_conformance() {
    let f = load(LIST_CERTS, "wallet.brc100.listcertificates");
    let fresh = build_wallet(SUBJECT_ROOT, None).await;
    let mut executed = 0usize;
    let mut failures: Vec<String> = Vec::new();

    for v in &f.vectors {
        executed += 1;
        let originator = v.input.originator.as_deref();
        let args: ListCertificatesArgs = match serde_json::from_value(v.input.args.clone()) {
            Ok(a) => a,
            Err(e) => {
                failures.push(format!("{}: args failed to deserialize: {e}", v.id));
                continue;
            }
        };

        let want_total = v.expected["totalCertificates"]
            .as_u64()
            .unwrap_or_else(|| panic!("{}: expected.totalCertificates missing", v.id));

        if want_total == 0 {
            match fresh.wallet.list_certificates(args, originator).await {
                Ok(res) => {
                    if u64::from(res.total_certificates) != 0 || !res.certificates.is_empty() {
                        failures.push(format!(
                            "{}: expected 0 certificates, got total={} len={}",
                            v.id,
                            res.total_certificates,
                            res.certificates.len()
                        ));
                    }
                }
                Err(e) => failures.push(format!("{}: expected empty list, got error {e}", v.id)),
            }
            continue;
        }

        // Vector .5 expects 1 stored certificate; seed via acquire_certificate
        // and verify list_certificates returns it with matching fields.
        let seeded = build_wallet(SUBJECT_ROOT, None).await;
        let want_cert = &v.expected["certificates"][0];
        let cert_type: CertificateType =
            serde_json::from_value(want_cert["type"].clone()).expect("type");
        let serial: SerialNumber =
            serde_json::from_value(want_cert["serialNumber"].clone()).expect("serial");
        let revocation = want_cert["revocationOutpoint"]
            .as_str()
            .expect("revocationOutpoint")
            .to_string();
        let plaintext_fields: IndexMap<String, String> =
            serde_json::from_value(want_cert["fields"].clone()).expect("fields");

        acquire_real_direct_certificate(
            &seeded,
            CERTIFIER_ROOT,
            SUBJECT_ROOT,
            cert_type,
            serial,
            revocation.clone(),
            plaintext_fields.clone(),
            false,
            None,
            None,
        )
        .await;

        match seeded.wallet.list_certificates(args, originator).await {
            Ok(res) => {
                if u64::from(res.total_certificates) != want_total
                    || res.certificates.len() as u64 != want_total
                {
                    failures.push(format!(
                        "{}: expected {want_total} cert, got total={} len={}",
                        v.id,
                        res.total_certificates,
                        res.certificates.len()
                    ));
                    continue;
                }
                let got = &res.certificates[0];
                let got_type =
                    base64::engine::general_purpose::STANDARD.encode(got.certificate.cert_type.0);
                let got_serial = base64::engine::general_purpose::STANDARD
                    .encode(got.certificate.serial_number.0);
                assert_eq!(got_type, want_cert["type"].as_str().unwrap());
                assert_eq!(got_serial, want_cert["serialNumber"].as_str().unwrap());
                assert_eq!(
                    got.certificate.subject.to_der_hex(),
                    want_cert["subject"].as_str().unwrap()
                );
                assert_eq!(
                    got.certificate.certifier.to_der_hex(),
                    want_cert["certifier"].as_str().unwrap()
                );
                assert_eq!(
                    got.certificate.revocation_outpoint.as_deref(),
                    Some(revocation.as_str())
                );
                assert!(got.certificate.fields.is_some());
                assert!(got.keyring.is_some());
            }
            Err(e) => failures.push(format!("{}: seeded listCertificates failed: {e}", v.id)),
        }
    }

    assert_eq!(executed, 8, "every listcertificates vector must execute");
    assert!(
        failures.is_empty(),
        "listCertificates conformance failures:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// relinquishCertificate — 6 vectors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn relinquishcertificate_conformance() {
    let f = load(RELINQUISH_CERT, "wallet.brc100.relinquishcertificate");
    let mut executed: BTreeSet<String> = BTreeSet::new();
    let mut failures: Vec<String> = Vec::new();

    for v in &f.vectors {
        executed.insert(v.id.clone());
        let originator = v.input.originator.as_deref();

        if expects_error(v) {
            // Vector .3 (not found; also non-canonical trailing base64 bits on serialNumber)
            // and vector .5 (wrong certifier).
            let setup = build_wallet(SUBJECT_ROOT, None).await;

            // For .5 (wrong certifier), also seed a real cert under CERTIFIER_ROOT
            // so the wallet genuinely has a cert with that type & serial, just a
            // different certifier!
            if v.id == "wallet.brc100.relinquishcertificate.5" {
                let cert_type: CertificateType =
                    serde_json::from_value(v.input.args["type"].clone()).expect("type");
                let serial: SerialNumber =
                    serde_json::from_value(v.input.args["serialNumber"].clone()).expect("serial");
                let mut fields = IndexMap::new();
                fields.insert("name".to_string(), "Alice".to_string());
                acquire_real_direct_certificate(
                    &setup,
                    CERTIFIER_ROOT,
                    SUBJECT_ROOT,
                    cert_type,
                    serial,
                    format!("{}.0", "a".repeat(64)),
                    fields,
                    false,
                    None,
                    None,
                )
                .await;
            }

            let outcome =
                match serde_json::from_value::<RelinquishCertificateArgs>(v.input.args.clone()) {
                    Ok(args) => setup.wallet.relinquish_certificate(args, originator).await,
                    Err(_) => continue, // rejected at wire deserialization
                };
            if let Ok(res) = outcome {
                failures.push(format!(
                    "{}: expected error, got relinquished={}",
                    v.id, res.relinquished
                ));
            }
            continue;
        }

        // Vector .6 carries a 37-byte placeholder certificate type
        // (`AnotherCertTypeAAAAAAAAAAAAAAAAAAAAAA`), violating BRC-52's 32-byte
        // `CertificateType([u8; 32])`. Assert the strict wire rejection, then
        // run the seeded mechanism leg with the 32-byte truncated type so
        // relinquish behavior for the second cert type + serial is still proven.
        let args: RelinquishCertificateArgs = if v.id == "wallet.brc100.relinquishcertificate.6" {
            let raw_type_b64 = v.input.args["type"].as_str().expect("type");
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(raw_type_b64)
                .expect("base64 type");
            assert_eq!(
                decoded.len(),
                37,
                "corpus relinquishcertificate.6 cert type length changed — drop accommodation if fixed to 32 bytes"
            );
            assert!(
                serde_json::from_value::<RelinquishCertificateArgs>(v.input.args.clone()).is_err(),
                "37-byte cert type must fail strict BRC-52 [u8; 32] deserialization"
            );
            let mut fixed = [0u8; 32];
            fixed.copy_from_slice(&decoded[..32]);
            let mut patched = v.input.args.clone();
            patched["type"] =
                Value::String(base64::engine::general_purpose::STANDARD.encode(fixed));
            serde_json::from_value(patched).expect("patched relinquish args")
        } else {
            match serde_json::from_value(v.input.args.clone()) {
                Ok(a) => a,
                Err(e) => {
                    failures.push(format!(
                        "{}: verbatim args failed to deserialize: {e}",
                        v.id
                    ));
                    continue;
                }
            }
        };

        let setup = build_wallet(SUBJECT_ROOT, None).await;
        let mut fields = IndexMap::new();
        fields.insert("name".to_string(), "Alice".to_string());
        acquire_real_direct_certificate(
            &setup,
            CERTIFIER_ROOT,
            SUBJECT_ROOT,
            args.cert_type.clone(),
            args.serial_number.clone(),
            format!("{}.0", "a".repeat(64)),
            fields,
            false,
            None,
            None,
        )
        .await;

        match setup
            .wallet
            .relinquish_certificate(args.clone(), originator)
            .await
        {
            Ok(res) => {
                let got_json =
                    serde_json::to_value(&res).expect("serialize RelinquishCertificateResult");
                if got_json != v.expected {
                    failures.push(format!("{}: expected {}, got {got_json}", v.id, v.expected));
                }
                // Confirm certificate was soft-deleted and no longer appears in listCertificates.
                let after = setup
                    .wallet
                    .list_certificates(
                        ListCertificatesArgs {
                            certifiers: vec![args.certifier.clone()],
                            types: vec![args.cert_type.clone()],
                            limit: None,
                            offset: None,
                            privileged: BooleanDefaultFalse(None),
                            privileged_reason: None,
                            partial: None,
                        },
                        None,
                    )
                    .await
                    .expect("listCertificates after relinquish");
                if after.total_certificates != 0 || !after.certificates.is_empty() {
                    failures.push(format!(
                        "{}: relinquished certificate still listed (total={})",
                        v.id, after.total_certificates
                    ));
                }
                // Confirm a second relinquish fails cleanly.
                if setup
                    .wallet
                    .relinquish_certificate(args, originator)
                    .await
                    .is_ok()
                {
                    failures.push(format!(
                        "{}: second relinquishCertificate unexpectedly succeeded",
                        v.id
                    ));
                }
            }
            Err(e) => failures.push(format!(
                "{}: expected {{ relinquished: true }}, got error: {e}",
                v.id
            )),
        }
    }

    assert_eq!(
        executed.len(),
        6,
        "every relinquishcertificate vector must execute"
    );
    assert!(
        failures.is_empty(),
        "relinquishCertificate conformance failures:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// discoverByIdentityKey — 10 vectors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn discoverbyidentitykey_conformance() {
    let f = load(DISCOVER_BY_IDENTITY, "wallet.brc100.discoverbyidentitykey");
    let overlay =
        LoopbackOverlay::start(r#"{"type":"output-list","outputs":[]}"#.to_string()).await;

    let mut executed = 0usize;
    let mut failures: Vec<String> = Vec::new();

    for v in &f.vectors {
        executed += 1;
        let originator = v.input.originator.as_deref();
        let setup = build_wallet(SUBJECT_ROOT, Some(overlay.fresh_resolver())).await;

        if expects_error(v) {
            // Vector .10: invalid identityKey pubkey string.
            let parsed = serde_json::from_value::<DiscoverByIdentityKeyArgs>(v.input.args.clone());
            if let Ok(args) = parsed {
                if let Ok(res) = setup
                    .wallet
                    .discover_by_identity_key(args, originator)
                    .await
                {
                    failures.push(format!(
                        "{}: expected error, got totalCertificates={}",
                        v.id, res.total_certificates
                    ));
                }
            }
            continue;
        }

        let args: DiscoverByIdentityKeyArgs = match serde_json::from_value(v.input.args.clone()) {
            Ok(a) => a,
            Err(e) => {
                failures.push(format!("{}: args failed to deserialize: {e}", v.id));
                continue;
            }
        };

        let want_total = v.expected["totalCertificates"]
            .as_u64()
            .unwrap_or_else(|| panic!("{}: missing totalCertificates", v.id));

        if want_total == 0 {
            overlay.set_response(r#"{"type":"output-list","outputs":[]}"#.to_string());
            match setup
                .wallet
                .discover_by_identity_key(args, originator)
                .await
            {
                Ok(res) => {
                    if res.total_certificates != 0 || !res.certificates.is_empty() {
                        failures.push(format!(
                            "{}: expected 0 certificates, got {}",
                            v.id, res.total_certificates
                        ));
                    }
                }
                Err(e) => failures.push(format!("{}: unexpected error: {e}", v.id)),
            }
            continue;
        }

        // Non-empty overlay vectors (.5, .6): configure matching TrustSettings
        // and serve a real SPV-valid PushDrop BEEF with a signed, publicly
        // decryptable VerifiableCertificate from the local loopback overlay.
        let want_cert = &v.expected["certificates"][0];
        let want_info = &want_cert["certifierInfo"];
        let cert_type: CertificateType =
            serde_json::from_value(want_cert["type"].clone()).expect("type");
        let serial: SerialNumber =
            serde_json::from_value(want_cert["serialNumber"].clone()).expect("serial");
        let revocation = want_cert["revocationOutpoint"]
            .as_str()
            .expect("revocationOutpoint")
            .to_string();
        let plaintext_fields: IndexMap<String, String> =
            serde_json::from_value(want_cert["decryptedFields"].clone()).expect("decryptedFields");

        setup
            .wallet
            .settings_manager
            .set(WalletSettings {
                trust_settings: TrustSettings {
                    trust_level: 1,
                    trusted_certifiers: vec![TrustedCertifier {
                        name: want_info["name"].as_str().unwrap().to_string(),
                        description: want_info["description"].as_str().unwrap().to_string(),
                        identity_key: want_cert["certifier"].as_str().unwrap().to_string(),
                        trust: want_info["trust"].as_u64().unwrap() as u32,
                        icon_url: Some(want_info["iconUrl"].as_str().unwrap().to_string()),
                        base_url: None,
                    }],
                },
                theme: None,
                currency: None,
                permission_mode: None,
            })
            .await
            .expect("set trust settings");

        let response = build_overlay_certificate_output(
            cert_type,
            serial,
            revocation.clone(),
            plaintext_fields.clone(),
        )
        .await;
        overlay.set_response(response.to_string());

        match setup
            .wallet
            .discover_by_identity_key(args, originator)
            .await
        {
            Ok(res) => {
                if u64::from(res.total_certificates) != want_total
                    || res.certificates.len() as u64 != want_total
                {
                    failures.push(format!(
                        "{}: expected {want_total} discovered cert, got total={} len={}",
                        v.id,
                        res.total_certificates,
                        res.certificates.len()
                    ));
                    continue;
                }
                let got = &res.certificates[0];
                assert_eq!(
                    base64::engine::general_purpose::STANDARD.encode(got.certificate.cert_type.0),
                    want_cert["type"].as_str().unwrap()
                );
                assert_eq!(
                    got.certificate.subject.to_der_hex(),
                    want_cert["subject"].as_str().unwrap()
                );
                assert_eq!(
                    got.certificate.certifier.to_der_hex(),
                    want_cert["certifier"].as_str().unwrap()
                );
                assert_eq!(
                    got.certificate.revocation_outpoint.as_deref(),
                    Some(revocation.as_str())
                );
                assert_eq!(got.certifier_info.name, want_info["name"].as_str().unwrap());
                assert_eq!(
                    got.certifier_info.icon_url,
                    want_info["iconUrl"].as_str().unwrap()
                );
                assert_eq!(
                    got.certifier_info.description,
                    want_info["description"].as_str().unwrap()
                );
                assert_eq!(
                    u64::from(got.certifier_info.trust),
                    want_info["trust"].as_u64().unwrap()
                );
                assert_eq!(got.decrypted_fields, plaintext_fields);
                assert!(got.publicly_revealed_keyring.contains_key("name"));
            }
            Err(e) => failures.push(format!("{}: overlay discovery failed: {e}", v.id)),
        }
    }

    assert_eq!(
        executed, 10,
        "every discoverbyidentitykey vector must execute"
    );
    assert!(
        failures.is_empty(),
        "discoverByIdentityKey conformance failures:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// discoverByAttributes — 10 vectors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn discoverbyattributes_conformance() {
    let f = load(DISCOVER_BY_ATTRIBUTES, "wallet.brc100.discoverbyattributes");
    let overlay =
        LoopbackOverlay::start(r#"{"type":"output-list","outputs":[]}"#.to_string()).await;

    let mut executed = 0usize;
    let mut failures: Vec<String> = Vec::new();

    for v in &f.vectors {
        executed += 1;
        let originator = v.input.originator.as_deref();
        let setup = build_wallet(SUBJECT_ROOT, Some(overlay.fresh_resolver())).await;

        if expects_error(v) {
            // Vector .7: empty attributes `{}` -> must return error.
            let args: DiscoverByAttributesArgs = serde_json::from_value(v.input.args.clone())
                .unwrap_or_else(|e| panic!("{}: error vector args must parse: {e}", v.id));
            if let Ok(res) = setup.wallet.discover_by_attributes(args, originator).await {
                failures.push(format!(
                    "{}: expected error for empty attributes, got totalCertificates={}",
                    v.id, res.total_certificates
                ));
            }
            continue;
        }

        let args: DiscoverByAttributesArgs = match serde_json::from_value(v.input.args.clone()) {
            Ok(a) => a,
            Err(e) => {
                failures.push(format!("{}: args failed to deserialize: {e}", v.id));
                continue;
            }
        };

        let want_total = v.expected["totalCertificates"]
            .as_u64()
            .unwrap_or_else(|| panic!("{}: missing totalCertificates", v.id));

        if want_total == 0 {
            overlay.set_response(r#"{"type":"output-list","outputs":[]}"#.to_string());
            match setup.wallet.discover_by_attributes(args, originator).await {
                Ok(res) => {
                    if res.total_certificates != 0 || !res.certificates.is_empty() {
                        failures.push(format!(
                            "{}: expected 0 certificates, got {}",
                            v.id, res.total_certificates
                        ));
                    }
                }
                Err(e) => failures.push(format!("{}: unexpected error: {e}", v.id)),
            }
            continue;
        }

        // Vector .6 (non-empty overlay result): serve a real PushDrop BEEF
        // matching the vector's certifierInfo + decryptedFields.
        let want_cert = &v.expected["certificates"][0];
        let want_info = &want_cert["certifierInfo"];
        let cert_type: CertificateType =
            serde_json::from_value(want_cert["type"].clone()).expect("type");
        let serial: SerialNumber =
            serde_json::from_value(want_cert["serialNumber"].clone()).expect("serial");
        let revocation = want_cert["revocationOutpoint"]
            .as_str()
            .expect("revocationOutpoint")
            .to_string();
        let plaintext_fields: IndexMap<String, String> =
            serde_json::from_value(want_cert["decryptedFields"].clone()).expect("decryptedFields");

        setup
            .wallet
            .settings_manager
            .set(WalletSettings {
                trust_settings: TrustSettings {
                    trust_level: 1,
                    trusted_certifiers: vec![TrustedCertifier {
                        name: want_info["name"].as_str().unwrap().to_string(),
                        description: want_info["description"].as_str().unwrap().to_string(),
                        identity_key: want_cert["certifier"].as_str().unwrap().to_string(),
                        trust: want_info["trust"].as_u64().unwrap() as u32,
                        icon_url: Some(want_info["iconUrl"].as_str().unwrap().to_string()),
                        base_url: None,
                    }],
                },
                theme: None,
                currency: None,
                permission_mode: None,
            })
            .await
            .expect("set trust settings");

        let response = build_overlay_certificate_output(
            cert_type,
            serial,
            revocation.clone(),
            plaintext_fields.clone(),
        )
        .await;
        overlay.set_response(response.to_string());

        match setup.wallet.discover_by_attributes(args, originator).await {
            Ok(res) => {
                if u64::from(res.total_certificates) != want_total
                    || res.certificates.len() as u64 != want_total
                {
                    failures.push(format!(
                        "{}: expected {want_total} discovered cert, got total={} len={}",
                        v.id,
                        res.total_certificates,
                        res.certificates.len()
                    ));
                    continue;
                }
                let got = &res.certificates[0];
                assert_eq!(
                    base64::engine::general_purpose::STANDARD.encode(got.certificate.cert_type.0),
                    want_cert["type"].as_str().unwrap()
                );
                assert_eq!(
                    got.certificate.subject.to_der_hex(),
                    want_cert["subject"].as_str().unwrap()
                );
                assert_eq!(
                    got.certificate.certifier.to_der_hex(),
                    want_cert["certifier"].as_str().unwrap()
                );
                assert_eq!(
                    got.certificate.revocation_outpoint.as_deref(),
                    Some(revocation.as_str())
                );
                assert_eq!(got.certifier_info.name, want_info["name"].as_str().unwrap());
                assert_eq!(
                    got.certifier_info.icon_url,
                    want_info["iconUrl"].as_str().unwrap()
                );
                assert_eq!(
                    got.certifier_info.description,
                    want_info["description"].as_str().unwrap()
                );
                assert_eq!(
                    u64::from(got.certifier_info.trust),
                    want_info["trust"].as_u64().unwrap()
                );
                assert_eq!(got.decrypted_fields, plaintext_fields);
                assert!(got.publicly_revealed_keyring.contains_key("name"));
            }
            Err(e) => failures.push(format!("{}: overlay discovery failed: {e}", v.id)),
        }
    }

    assert_eq!(
        executed, 10,
        "every discoverbyattributes vector must execute"
    );
    assert!(
        failures.is_empty(),
        "discoverByAttributes conformance failures:\n{}",
        failures.join("\n")
    );
}

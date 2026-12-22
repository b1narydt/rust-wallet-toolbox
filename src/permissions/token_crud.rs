//! Permission token CRUD operations via inner wallet's `WalletInterface`.
//!
//! All operations use `admin_originator` to bypass permission checks on the
//! inner wallet. Every token loaded from storage is cryptographically
//! authenticated (PushDrop locking key + ECDSA DER signature + fail-closed
//! decryption + strict canonical parsing + decrypted-field filter matching)
//! before being trusted.

use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use chrono::Utc;

use bsv::primitives::public_key::PublicKey;
use bsv::primitives::signature::Signature;
use bsv::script::locking_script::LockingScript;
use bsv::script::templates::push_drop::{decode as decode_push_drop, LockPosition, PushDrop};
use bsv::script::templates::ScriptTemplateUnlock;
use bsv::transaction::beef::Beef;
use bsv::wallet::interfaces::{
    AbortActionArgs, CreateActionArgs, CreateActionInput, CreateActionOptions, CreateActionOutput,
    DecryptArgs, EncryptArgs, GetPublicKeyArgs, ListActionsArgs, ListOutputsArgs, OutputInclude,
    QueryMode, SignActionArgs, SignActionOptions, SignActionSpend, WalletInterface,
};
use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};

use super::originator::{build_originator_lookup_values, normalize_originator, prepare_originator};
use super::types::{
    GroupedPermissions, PermissionRequest, PermissionResponse, PermissionToken, PermissionType,
    BASKET_DBAP, BASKET_DCAP, BASKET_DPACP, BASKET_DSAP,
};

// ---------------------------------------------------------------------------
// Constants & bounds
// ---------------------------------------------------------------------------

/// Maximum total satoshis (21M BSV = 2.1e15 satoshis).
pub const MAX_SATOSHIS: u64 = 2_100_000_000_000_000;

/// Maximum byte length of a single PushDrop field (1 MiB, matching TS).
const MAX_PUSH_DROP_FIELD_BYTES: usize = 1_048_576;

/// Maximum total byte length of all PushDrop fields in one token (4 MiB).
const MAX_PUSH_DROP_TOTAL_BYTES: usize = 4_194_304;

/// Maximum number of certificate fields in a DCAP token.
const MAX_CERT_FIELDS: usize = 256;

/// Maximum UTF-8 byte length of a single certificate field name.
const MAX_CERT_FIELD_BYTES: usize = 50;

/// Page size for paginated wallet queries (`list_outputs` / `list_actions`).
const QUERY_PAGE_SIZE: u32 = 10_000;

/// Protocol used for encrypting and signing permission tokens.
pub(crate) fn perm_token_encryption_protocol() -> Protocol {
    Protocol {
        security_level: 2,
        protocol: "admin permission token encryption".to_string(),
    }
}

/// Counterparty::Self_ for token operations.
pub(crate) fn self_counterparty() -> Counterparty {
    Counterparty {
        counterparty_type: CounterpartyType::Self_,
        public_key: None,
    }
}

/// Expected number of encrypted data fields (excluding the trailing PushDrop
/// ECDSA signature) for each permission token type.
fn expected_data_field_count(pt: PermissionType) -> usize {
    match pt {
        PermissionType::ProtocolPermission => 6,
        PermissionType::BasketAccess => 3,
        PermissionType::CertificateAccess => 6,
        PermissionType::SpendingAuthorization => 2,
    }
}

// ---------------------------------------------------------------------------
// Strict canonical parsers (fail-closed)
// ---------------------------------------------------------------------------

/// Parse a strict canonical unsigned 64-bit decimal integer (no whitespace, no
/// sign, no leading zeros except `"0"` itself).
fn parse_canonical_u64(s: &str) -> Result<u64, bsv::wallet::error::WalletError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
            "invalid unsigned integer token field: {s:?}"
        )));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
            "non-canonical leading zero in token field: {s:?}"
        )));
    }
    s.parse::<u64>().map_err(|_| {
        bsv::wallet::error::WalletError::InvalidParameter(format!(
            "integer overflow in token field: {s:?}"
        ))
    })
}

/// Parse a strict canonical unsigned 8-bit decimal integer.
fn parse_canonical_u8(s: &str) -> Result<u8, bsv::wallet::error::WalletError> {
    let val = parse_canonical_u64(s)?;
    u8::try_from(val).map_err(|_| {
        bsv::wallet::error::WalletError::InvalidParameter(format!(
            "u8 overflow in token field: {s:?}"
        ))
    })
}

/// Parse a strict boolean string (`"true"` or `"false"` only).
fn parse_strict_bool(s: &str) -> Result<bool, bsv::wallet::error::WalletError> {
    match s {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
            "invalid boolean token field: {s:?}"
        ))),
    }
}

/// Strictly parse an outpoint string `<64-hex-txid>.<u32>`.
fn parse_strict_outpoint(outpoint: &str) -> Option<(String, u32)> {
    let (txid, idx_str) = outpoint.split_once('.')?;
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let idx = parse_canonical_u64(idx_str).ok()?;
    let idx_u32 = u32::try_from(idx).ok()?;
    Some((txid.to_ascii_lowercase(), idx_u32))
}

/// Validate a DCAP certificate fields list against count and byte-length bounds.
fn validate_cert_fields(fields: &[String]) -> Result<(), bsv::wallet::error::WalletError> {
    if fields.len() > MAX_CERT_FIELDS {
        return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
            "certificate field count {} exceeds maximum {}",
            fields.len(),
            MAX_CERT_FIELDS
        )));
    }
    for f in fields {
        if f.is_empty() || f.len() > MAX_CERT_FIELD_BYTES {
            return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                "invalid certificate field length: {f:?}"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Token field encryption / fail-closed decryption
// ---------------------------------------------------------------------------

/// Encrypt a single token field using the admin permission token encryption protocol.
async fn encrypt_token_field(
    inner: &(dyn WalletInterface + Send + Sync),
    plaintext: &str,
    admin_originator: &str,
) -> Result<Vec<u8>, bsv::wallet::error::WalletError> {
    let result = inner
        .encrypt(
            EncryptArgs {
                protocol_id: perm_token_encryption_protocol(),
                key_id: "1".to_string(),
                counterparty: self_counterparty(),
                plaintext: plaintext.as_bytes().to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: Some(false),
            },
            Some(admin_originator),
        )
        .await?;
    Ok(result.ciphertext)
}

/// Decrypt a single token field using the admin permission token encryption protocol.
///
/// Fails closed on any decryption error or invalid UTF-8 plaintext — never
/// falls back to interpreting raw ciphertext as plaintext.
async fn decrypt_token_field(
    inner: &(dyn WalletInterface + Send + Sync),
    ciphertext: &[u8],
    admin_originator: &str,
) -> Result<String, bsv::wallet::error::WalletError> {
    let result = inner
        .decrypt(
            DecryptArgs {
                protocol_id: perm_token_encryption_protocol(),
                key_id: "1".to_string(),
                counterparty: self_counterparty(),
                ciphertext: ciphertext.to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: Some(false),
            },
            Some(admin_originator),
        )
        .await?;
    String::from_utf8(result.plaintext).map_err(|_| {
        bsv::wallet::error::WalletError::Internal(
            "decrypted permission token field is not valid UTF-8".to_string(),
        )
    })
}

/// Retrieve the wallet's expected PushDrop locking public key for permission tokens.
async fn expected_token_locking_pubkey(
    inner: &(dyn WalletInterface + Send + Sync),
    admin_originator: &str,
) -> Result<PublicKey, bsv::wallet::error::WalletError> {
    let res = inner
        .get_public_key(
            GetPublicKeyArgs {
                identity_key: false,
                protocol_id: Some(perm_token_encryption_protocol()),
                key_id: Some("1".to_string()),
                counterparty: Some(self_counterparty()),
                privileged: false,
                privileged_reason: None,
                for_self: Some(true),
                seek_permission: Some(false),
            },
            Some(admin_originator),
        )
        .await?;
    Ok(res.public_key)
}

/// Cryptographically authenticate a PushDrop permission token locking script.
///
/// Verifies:
/// 1. Strict PushDrop decoding (no legacy raw fallback).
/// 2. Exact field count: `expected_data_fields + 1` (trailing DER signature).
/// 3. Per-field (1 MiB) and total payload (4 MiB) bounds.
/// 4. `locking_public_key` matches the wallet's derived admin token key.
/// 5. Trailing field is a valid DER ECDSA signature over `data_fields.concat()`
///    by `expected_pubkey`.
///
/// Returns ONLY the authenticated data fields (excluding the signature).
fn authenticate_pushdrop_script(
    script_bytes: &[u8],
    expected_data_fields: usize,
    expected_pubkey: &PublicKey,
) -> Option<Vec<Vec<u8>>> {
    let pd = decode_push_drop(&LockingScript::from_binary(script_bytes)).ok()?;

    if pd.fields.len() != expected_data_fields + 1 {
        return None;
    }

    let mut total_bytes = 0usize;
    for field in &pd.fields {
        if field.len() > MAX_PUSH_DROP_FIELD_BYTES {
            return None;
        }
        total_bytes = total_bytes.checked_add(field.len())?;
        if total_bytes > MAX_PUSH_DROP_TOTAL_BYTES {
            return None;
        }
    }

    // Verify locking public key matches this wallet's derived permission token key.
    if pd.locking_public_key.to_der() != expected_pubkey.to_der() {
        return None;
    }

    let data_fields = &pd.fields[..expected_data_fields];
    let sig_bytes = &pd.fields[expected_data_fields];
    let sig = Signature::from_der(sig_bytes).ok()?;

    let mut signed_payload = Vec::new();
    for f in data_fields {
        signed_payload.extend_from_slice(f);
    }

    match expected_pubkey.verify(&signed_payload, &sig) {
        Ok(true) => Some(data_fields.to_vec()),
        _ => None,
    }
}

/// Resolve and authenticate the output script & satoshis against BEEF (if
/// present) or the output metadata.
///
/// Rejects any output whose satoshis != 1 or whose BEEF does not match the
/// outpoint's txid, vout, satoshis, and locking script.
fn resolve_authenticated_output_script(
    output: &bsv::wallet::interfaces::Output,
    beef_bytes: Option<&[u8]>,
) -> Option<(String, u32, Vec<u8>)> {
    let (txid, output_index) = parse_strict_outpoint(&output.outpoint)?;
    if output.satoshis != 1 {
        return None;
    }

    if let Some(beef_raw) = beef_bytes {
        if beef_raw.is_empty() {
            return None;
        }
        let beef = Beef::from_binary(&mut Cursor::new(beef_raw)).ok()?;
        let beef_tx = beef.find_txid(&txid)?;
        let tx = beef_tx.tx.as_ref()?;
        // Verify computed txid matches declared outpoint txid.
        let computed_txid = tx.id().ok()?.to_ascii_lowercase();
        if computed_txid != txid {
            return None;
        }
        let tx_out = tx.outputs.get(output_index as usize)?;
        if tx_out.satoshis != Some(1) {
            return None;
        }
        let script_from_tx = tx_out.locking_script.to_binary();
        if let Some(ref declared_script) = output.locking_script {
            if *declared_script != script_from_tx {
                return None;
            }
        }
        return Some((txid, output_index, script_from_tx));
    }

    // Fallback when a test mock omits BEEF: still requires locking_script +
    // full PushDrop pubkey + ECDSA signature verification in caller.
    let script = output.locking_script.clone()?;
    Some((txid, output_index, script))
}

// ---------------------------------------------------------------------------
// Token lookup filters
// ---------------------------------------------------------------------------

/// Filters for looking up permission tokens.
#[derive(Debug, Clone, Default)]
pub struct TokenLookupFilters {
    /// Protocol name filter for DPACP tokens.
    pub protocol: Option<String>,
    /// Security level filter for DPACP tokens.
    pub security_level: Option<u8>,
    /// Counterparty filter for DPACP tokens.
    pub counterparty: Option<String>,
    /// Basket name filter for DBAP tokens.
    pub basket_name: Option<String>,
    /// Certificate type filter for DCAP tokens.
    pub cert_type: Option<String>,
    /// Required certificate fields subset for DCAP tokens.
    pub cert_fields: Option<Vec<String>>,
    /// Verifier public key filter for DCAP tokens.
    pub verifier: Option<String>,
    /// Whether this is a privileged operation (for DPACP/DCAP).
    pub privileged: Option<bool>,
    /// Whether to include expired tokens.
    pub include_expired: bool,
}

// ---------------------------------------------------------------------------
// Helper: basket name from permission type
// ---------------------------------------------------------------------------

/// Get the admin basket name for a given permission type.
pub(crate) fn basket_for_type(pt: PermissionType) -> &'static str {
    match pt {
        PermissionType::ProtocolPermission => BASKET_DPACP,
        PermissionType::BasketAccess => BASKET_DBAP,
        PermissionType::CertificateAccess => BASKET_DCAP,
        PermissionType::SpendingAuthorization => BASKET_DSAP,
    }
}

/// Check if a token's expiry timestamp means it is expired.
fn is_token_expired(expiry: u64) -> bool {
    if expiry == 0 {
        return false; // 0 means never expires
    }
    let now = Utc::now().timestamp().max(0) as u64;
    expiry < now
}

// ---------------------------------------------------------------------------
// Token creation
// ---------------------------------------------------------------------------

/// Create an on-chain permission token as an encrypted, signed PushDrop UTXO.
///
/// Uses the inner wallet's `create_action` to store the token in the
/// appropriate admin basket with originator and type-specific tags.
pub async fn create_permission_token(
    inner: &(dyn WalletInterface + Send + Sync),
    request: &PermissionRequest,
    expiry: Option<u64>,
    admin_originator: &str,
) -> Result<(), bsv::wallet::error::WalletError> {
    let prepared_orig = prepare_originator(&request.originator)?;
    let mut normalized_req = request.clone();
    normalized_req.originator = prepared_orig.canonical;

    // Validate permission-type-specific bounds before minting.
    match normalized_req.permission_type {
        PermissionType::SpendingAuthorization => {
            if let Some(exp) = expiry {
                if exp != 0 {
                    return Err(bsv::wallet::error::WalletError::InvalidParameter(
                        "DSAP spending authorization tokens must not have a non-zero expiry"
                            .to_string(),
                    ));
                }
            }
            let amount = normalized_req.amount.unwrap_or(0);
            if amount > MAX_SATOSHIS {
                return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                    "DSAP authorized amount {amount} exceeds MAX_SATOSHIS ({MAX_SATOSHIS})"
                )));
            }
        }
        PermissionType::CertificateAccess => {
            if let Some(ref f) = normalized_req.cert_fields {
                validate_cert_fields(f)?;
            }
        }
        PermissionType::ProtocolPermission => {
            if let Some(sec) = normalized_req.security_level {
                if sec > 2 {
                    return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                        "invalid protocol security level: {sec}"
                    )));
                }
            }
        }
        PermissionType::BasketAccess => {}
    }

    let expiry_val = expiry.unwrap_or(0);
    let basket = basket_for_type(normalized_req.permission_type).to_string();

    // Build encrypted PushDrop fields based on permission type.
    let fields =
        build_pushdrop_fields(inner, &normalized_req, expiry_val, admin_originator).await?;

    // Build tags for token lookup.
    let tags = build_tags_for_request(&normalized_req);

    // Lock the fields into a real PushDrop script with an embedded ECDSA signature.
    let locking_script = PushDrop::new(inner, Some(admin_originator.to_string()))
        .lock(
            fields,
            perm_token_encryption_protocol(),
            "1",
            self_counterparty(),
            true,
            true,
            LockPosition::Before,
        )
        .await
        .map_err(|e| {
            bsv::wallet::error::WalletError::Internal(format!(
                "Failed to build permission token locking script: {e}"
            ))
        })?;
    let script_data = locking_script.to_binary();

    inner
        .create_action(
            CreateActionArgs {
                description: format!(
                    "Grant {} permission",
                    permission_type_label(normalized_req.permission_type)
                ),
                input_beef: None,
                inputs: None,
                outputs: Some(vec![CreateActionOutput {
                    locking_script: Some(script_data),
                    satoshis: 1,
                    output_description: format!(
                        "{} permission token for {}",
                        permission_type_label(normalized_req.permission_type),
                        normalized_req.originator
                    ),
                    basket: Some(basket),
                    custom_instructions: None,
                    tags: (!tags.is_empty()).then_some(tags),
                }]),
                lock_time: None,
                version: None,
                labels: None,
                options: Some(CreateActionOptions {
                    accept_delayed_broadcast: Some(true).into(),
                    ..Default::default()
                }),
                reference: None,
            },
            Some(admin_originator),
        )
        .await?;

    Ok(())
}

/// Human-readable label for a permission type.
fn permission_type_label(pt: PermissionType) -> &'static str {
    match pt {
        PermissionType::ProtocolPermission => "protocol",
        PermissionType::BasketAccess => "basket",
        PermissionType::CertificateAccess => "certificate",
        PermissionType::SpendingAuthorization => "spending",
    }
}

/// Build encrypted PushDrop fields for a permission request.
async fn build_pushdrop_fields(
    inner: &(dyn WalletInterface + Send + Sync),
    request: &PermissionRequest,
    expiry: u64,
    admin_originator: &str,
) -> Result<Vec<Vec<u8>>, bsv::wallet::error::WalletError> {
    match request.permission_type {
        PermissionType::ProtocolPermission => {
            let protocol = request.protocol.as_deref().unwrap_or("");
            let sec_level = request.security_level.unwrap_or(0);
            let counterparty = if sec_level == 2 {
                request.counterparty.as_deref().unwrap_or("self")
            } else {
                ""
            };
            let privileged = request.privileged.unwrap_or(false);
            Ok(vec![
                encrypt_token_field(inner, &request.originator, admin_originator).await?,
                encrypt_token_field(inner, &expiry.to_string(), admin_originator).await?,
                encrypt_token_field(
                    inner,
                    if privileged { "true" } else { "false" },
                    admin_originator,
                )
                .await?,
                encrypt_token_field(inner, &sec_level.to_string(), admin_originator).await?,
                encrypt_token_field(inner, protocol, admin_originator).await?,
                encrypt_token_field(inner, counterparty, admin_originator).await?,
            ])
        }
        PermissionType::BasketAccess => {
            let basket = request.basket_name.as_deref().unwrap_or("");
            Ok(vec![
                encrypt_token_field(inner, &request.originator, admin_originator).await?,
                encrypt_token_field(inner, &expiry.to_string(), admin_originator).await?,
                encrypt_token_field(inner, basket, admin_originator).await?,
            ])
        }
        PermissionType::CertificateAccess => {
            let cert_type = request.cert_type.as_deref().unwrap_or("");
            let fields_json = match &request.cert_fields {
                Some(f) => serde_json::to_string(f).map_err(|e| {
                    bsv::wallet::error::WalletError::InvalidParameter(format!(
                        "Failed to serialize cert_fields: {e}"
                    ))
                })?,
                None => "[]".to_string(),
            };
            let verifier = request.verifier.as_deref().unwrap_or("");
            let privileged = request.privileged.unwrap_or(false);
            Ok(vec![
                encrypt_token_field(inner, &request.originator, admin_originator).await?,
                encrypt_token_field(inner, &expiry.to_string(), admin_originator).await?,
                encrypt_token_field(
                    inner,
                    if privileged { "true" } else { "false" },
                    admin_originator,
                )
                .await?,
                encrypt_token_field(inner, cert_type, admin_originator).await?,
                encrypt_token_field(inner, &fields_json, admin_originator).await?,
                encrypt_token_field(inner, verifier, admin_originator).await?,
            ])
        }
        PermissionType::SpendingAuthorization => {
            let amount = request.amount.unwrap_or(0);
            Ok(vec![
                encrypt_token_field(inner, &request.originator, admin_originator).await?,
                encrypt_token_field(inner, &amount.to_string(), admin_originator).await?,
            ])
        }
    }
}

/// Build tags for a permission request (used during creation and lookup).
fn build_tags_for_request(request: &PermissionRequest) -> Vec<String> {
    let mut tags = vec![format!("originator {}", request.originator)];

    match request.permission_type {
        PermissionType::ProtocolPermission => {
            let privileged = request.privileged.unwrap_or(false);
            tags.push(format!("privileged {privileged}"));
            if let Some(ref proto) = request.protocol {
                tags.push(format!("protocolName {proto}"));
            }
            if let Some(sec) = request.security_level {
                tags.push(format!("protocolSecurityLevel {sec}"));
                if sec == 2 {
                    let cpty = request.counterparty.as_deref().unwrap_or("self");
                    tags.push(format!("counterparty {cpty}"));
                }
            }
        }
        PermissionType::BasketAccess => {
            if let Some(ref basket) = request.basket_name {
                tags.push(format!("basket {basket}"));
            }
        }
        PermissionType::CertificateAccess => {
            let privileged = request.privileged.unwrap_or(false);
            tags.push(format!("privileged {privileged}"));
            if let Some(ref ct) = request.cert_type {
                tags.push(format!("type {ct}"));
            }
            if let Some(ref v) = request.verifier {
                tags.push(format!("verifier {v}"));
            }
        }
        PermissionType::SpendingAuthorization => {
            // Only originator tag needed.
        }
    }

    tags
}

// ---------------------------------------------------------------------------
// Token lookup (authenticated, fail-closed, paginated)
// ---------------------------------------------------------------------------

/// Look up cryptographically authenticated permission tokens of a given type
/// for an originator, applying all filters against decrypted fields (never
/// trusting storage tags alone).
pub async fn lookup_permission_tokens(
    inner: &(dyn WalletInterface + Send + Sync),
    permission_type: PermissionType,
    originator: &str,
    admin_originator: &str,
    filters: &TokenLookupFilters,
) -> Result<Vec<PermissionToken>, bsv::wallet::error::WalletError> {
    let prepared = prepare_originator(originator)?;
    let normalized = prepared.canonical;
    let lookup_values = build_originator_lookup_values(originator);
    let basket = basket_for_type(permission_type).to_string();
    let expected_pubkey = expected_token_locking_pubkey(inner, admin_originator).await?;
    let expected_data_fields = expected_data_field_count(permission_type);

    let mut all_tokens: Vec<PermissionToken> = Vec::new();
    let mut seen_outpoints: HashSet<String> = HashSet::new();

    for origin_tag in &lookup_values {
        let mut tags = vec![format!("originator {}", origin_tag)];

        // Add type-specific filter tags (optimization hint only; every field is
        // re-verified after cryptographic authentication & decryption below).
        match permission_type {
            PermissionType::ProtocolPermission => {
                if let Some(ref priv_flag) = filters.privileged {
                    tags.push(format!("privileged {priv_flag}"));
                }
                if let Some(ref proto) = filters.protocol {
                    tags.push(format!("protocolName {proto}"));
                }
                if let Some(sec) = filters.security_level {
                    tags.push(format!("protocolSecurityLevel {sec}"));
                }
                if let Some(ref cpty) = filters.counterparty {
                    if filters.security_level == Some(2) {
                        tags.push(format!("counterparty {cpty}"));
                    }
                }
            }
            PermissionType::BasketAccess => {
                if let Some(ref bn) = filters.basket_name {
                    tags.push(format!("basket {bn}"));
                }
            }
            PermissionType::CertificateAccess => {
                if let Some(ref priv_flag) = filters.privileged {
                    tags.push(format!("privileged {priv_flag}"));
                }
                if let Some(ref ct) = filters.cert_type {
                    tags.push(format!("type {ct}"));
                }
                if let Some(ref v) = filters.verifier {
                    tags.push(format!("verifier {v}"));
                }
            }
            PermissionType::SpendingAuthorization => {}
        }

        let mut offset: u32 = 0;
        loop {
            let result = inner
                .list_outputs(
                    ListOutputsArgs {
                        basket: basket.clone(),
                        tags: tags.clone(),
                        tag_query_mode: Some(QueryMode::All),
                        include: Some(OutputInclude::EntireTransactions),
                        include_custom_instructions: Some(false).into(),
                        include_tags: Some(false).into(),
                        include_labels: Some(false).into(),
                        limit: Some(QUERY_PAGE_SIZE),
                        offset: if offset == 0 {
                            None
                        } else {
                            Some(i64::from(offset))
                        },
                        seek_permission: Some(false).into(),
                    },
                    Some(admin_originator),
                )
                .await?;

            let page_len = result.outputs.len();
            let mut newly_seen_in_page = 0usize;

            for output in &result.outputs {
                if !seen_outpoints.insert(output.outpoint.clone()) {
                    continue;
                }
                newly_seen_in_page += 1;

                // Step 1: Verify outpoint format, 1-sat value, and BEEF consistency.
                let Some((txid, output_index, script)) =
                    resolve_authenticated_output_script(output, result.beef.as_deref())
                else {
                    continue;
                };

                // Step 2: Cryptographically verify PushDrop locking pubkey & ECDSA signature.
                let Some(fields) =
                    authenticate_pushdrop_script(&script, expected_data_fields, &expected_pubkey)
                else {
                    continue;
                };

                // Step 3: Fail-closed decryption + strict canonical parsing + filter verification.
                let parsed = decode_and_verify_token(
                    inner,
                    permission_type,
                    &fields,
                    &normalized,
                    filters,
                    admin_originator,
                    txid,
                    output_index,
                    script,
                    output.satoshis,
                    result.beef.clone(),
                )
                .await;

                if let Some(token) = parsed {
                    all_tokens.push(token);
                }
            }

            if page_len < QUERY_PAGE_SIZE as usize || newly_seen_in_page == 0 {
                break;
            }
            offset = offset.saturating_add(page_len as u32);
            if result.total_outputs > 0 && offset >= result.total_outputs {
                break;
            }
        }
    }

    Ok(all_tokens)
}

/// Decrypt, canonically parse, and verify all token fields against `filters`.
///
/// Any decryption error, corrupt integer/boolean/JSON, out-of-range value, or
/// filter mismatch returns `None` (fail-closed rejection of that token).
#[allow(clippy::too_many_arguments)]
async fn decode_and_verify_token(
    inner: &(dyn WalletInterface + Send + Sync),
    permission_type: PermissionType,
    fields: &[Vec<u8>],
    normalized_originator: &str,
    filters: &TokenLookupFilters,
    admin_originator: &str,
    txid: String,
    output_index: u32,
    output_script: Vec<u8>,
    satoshis: u64,
    tx: Option<Vec<u8>>,
) -> Option<PermissionToken> {
    match permission_type {
        PermissionType::ProtocolPermission => {
            if fields.len() != 6 {
                return None;
            }
            let domain = decrypt_token_field(inner, &fields[0], admin_originator)
                .await
                .ok()?;
            let norm_domain = normalize_originator(&domain);
            if norm_domain.is_empty() || norm_domain != normalized_originator {
                return None;
            }
            let expiry_str = decrypt_token_field(inner, &fields[1], admin_originator)
                .await
                .ok()?;
            let expiry_val = parse_canonical_u64(&expiry_str).ok()?;
            if !filters.include_expired && is_token_expired(expiry_val) {
                return None;
            }

            let priv_str = decrypt_token_field(inner, &fields[2], admin_originator)
                .await
                .ok()?;
            let privileged = parse_strict_bool(&priv_str).ok()?;
            if let Some(want) = filters.privileged {
                if privileged != want {
                    return None;
                }
            }

            let sec_str = decrypt_token_field(inner, &fields[3], admin_originator)
                .await
                .ok()?;
            let sec_level = parse_canonical_u8(&sec_str).ok()?;
            if sec_level > 2 {
                return None;
            }
            if let Some(want_sec) = filters.security_level {
                if sec_level != want_sec {
                    return None;
                }
            }

            let proto = decrypt_token_field(inner, &fields[4], admin_originator)
                .await
                .ok()?;
            if let Some(ref want_proto) = filters.protocol {
                if proto != *want_proto {
                    return None;
                }
            }

            let cpty = decrypt_token_field(inner, &fields[5], admin_originator)
                .await
                .ok()?;
            if sec_level == 2 {
                if let Some(ref want_cpty) = filters.counterparty {
                    if cpty != *want_cpty {
                        return None;
                    }
                }
            }

            Some(PermissionToken {
                txid,
                tx,
                output_index,
                output_script,
                satoshis,
                originator: norm_domain,
                raw_originator: Some(domain),
                expiry: Some(expiry_val),
                privileged: Some(privileged),
                protocol: Some(proto),
                security_level: Some(sec_level),
                counterparty: Some(cpty),
                basket_name: None,
                cert_type: None,
                cert_fields: None,
                verifier: None,
                authorized_amount: None,
            })
        }
        PermissionType::BasketAccess => {
            if fields.len() != 3 {
                return None;
            }
            let domain = decrypt_token_field(inner, &fields[0], admin_originator)
                .await
                .ok()?;
            let norm_domain = normalize_originator(&domain);
            if norm_domain.is_empty() || norm_domain != normalized_originator {
                return None;
            }
            let expiry_str = decrypt_token_field(inner, &fields[1], admin_originator)
                .await
                .ok()?;
            let expiry_val = parse_canonical_u64(&expiry_str).ok()?;
            if !filters.include_expired && is_token_expired(expiry_val) {
                return None;
            }

            let basket_decoded = decrypt_token_field(inner, &fields[2], admin_originator)
                .await
                .ok()?;
            if let Some(ref want_basket) = filters.basket_name {
                if basket_decoded != *want_basket {
                    return None;
                }
            }

            Some(PermissionToken {
                txid,
                tx,
                output_index,
                output_script,
                satoshis,
                originator: norm_domain,
                raw_originator: Some(domain),
                expiry: Some(expiry_val),
                privileged: None,
                protocol: None,
                security_level: None,
                counterparty: None,
                basket_name: Some(basket_decoded),
                cert_type: None,
                cert_fields: None,
                verifier: None,
                authorized_amount: None,
            })
        }
        PermissionType::CertificateAccess => {
            if fields.len() != 6 {
                return None;
            }
            let domain = decrypt_token_field(inner, &fields[0], admin_originator)
                .await
                .ok()?;
            let norm_domain = normalize_originator(&domain);
            if norm_domain.is_empty() || norm_domain != normalized_originator {
                return None;
            }
            let expiry_str = decrypt_token_field(inner, &fields[1], admin_originator)
                .await
                .ok()?;
            let expiry_val = parse_canonical_u64(&expiry_str).ok()?;
            if !filters.include_expired && is_token_expired(expiry_val) {
                return None;
            }

            let priv_str = decrypt_token_field(inner, &fields[2], admin_originator)
                .await
                .ok()?;
            let privileged = parse_strict_bool(&priv_str).ok()?;
            if let Some(want) = filters.privileged {
                if privileged != want {
                    return None;
                }
            }

            let cert_type_decoded = decrypt_token_field(inner, &fields[3], admin_originator)
                .await
                .ok()?;
            if let Some(ref want_type) = filters.cert_type {
                if cert_type_decoded != *want_type {
                    return None;
                }
            }

            let fields_json = decrypt_token_field(inner, &fields[4], admin_originator)
                .await
                .ok()?;
            let token_fields: Vec<String> = serde_json::from_str(&fields_json).ok()?;
            validate_cert_fields(&token_fields).ok()?;
            if let Some(ref requested_fields) = filters.cert_fields {
                if !requested_fields
                    .iter()
                    .all(|req_f| token_fields.iter().any(|tf| tf == req_f))
                {
                    return None;
                }
            }

            let verifier_decoded = decrypt_token_field(inner, &fields[5], admin_originator)
                .await
                .ok()?;
            if let Some(ref want_verifier) = filters.verifier {
                if verifier_decoded != *want_verifier {
                    return None;
                }
            }

            Some(PermissionToken {
                txid,
                tx,
                output_index,
                output_script,
                satoshis,
                originator: norm_domain,
                raw_originator: Some(domain),
                expiry: Some(expiry_val),
                privileged: Some(privileged),
                protocol: None,
                security_level: None,
                counterparty: None,
                basket_name: None,
                cert_type: Some(cert_type_decoded),
                cert_fields: Some(fields_json),
                verifier: Some(verifier_decoded),
                authorized_amount: None,
            })
        }
        PermissionType::SpendingAuthorization => {
            if fields.len() != 2 {
                return None;
            }
            let domain = decrypt_token_field(inner, &fields[0], admin_originator)
                .await
                .ok()?;
            let norm_domain = normalize_originator(&domain);
            if norm_domain.is_empty() || norm_domain != normalized_originator {
                return None;
            }
            let amt_str = decrypt_token_field(inner, &fields[1], admin_originator)
                .await
                .ok()?;
            let authorized_amount = parse_canonical_u64(&amt_str).ok()?;
            if authorized_amount > MAX_SATOSHIS {
                return None;
            }

            Some(PermissionToken {
                txid,
                tx,
                output_index,
                output_script,
                satoshis,
                originator: norm_domain,
                raw_originator: Some(domain),
                expiry: Some(0), // DSAP tokens do not expire
                privileged: None,
                protocol: None,
                security_level: None,
                counterparty: None,
                basket_name: None,
                cert_type: None,
                cert_fields: None,
                verifier: None,
                authorized_amount: Some(authorized_amount),
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Token revocation (on-chain PushDrop UTXO spend)
// ---------------------------------------------------------------------------

/// Revoke a single permission token by spending its PushDrop UTXO on-chain.
///
/// Looks up the token's output + BEEF from `basket_name`, creates an action
/// spending the UTXO with `PushDrop::unlock`, and signs it via `sign_action`.
/// Never falls back to `relinquish_output`, which would leave the UTXO unspent
/// on-chain and replayable.
pub async fn revoke_permission_token(
    inner: &(dyn WalletInterface + Send + Sync),
    txid: &str,
    output_index: u32,
    basket_name: &str,
    admin_originator: &str,
) -> Result<(), bsv::wallet::error::WalletError> {
    let target_outpoint = format!("{}.{output_index}", txid.to_ascii_lowercase());
    if parse_strict_outpoint(&target_outpoint).is_none() {
        return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
            "invalid permission token outpoint: {target_outpoint:?}"
        )));
    }

    // Locate the UTXO and its BEEF in the admin basket (paginated).
    let mut found: Option<(Vec<u8>, u64, Vec<u8>)> = None; // (beef, satoshis, locking_script)
    let mut offset: u32 = 0;
    let mut seen: HashSet<String> = HashSet::new();

    loop {
        let res = inner
            .list_outputs(
                ListOutputsArgs {
                    basket: basket_name.to_string(),
                    tags: Vec::new(),
                    tag_query_mode: None,
                    include: Some(OutputInclude::EntireTransactions),
                    include_custom_instructions: Some(false).into(),
                    include_tags: Some(false).into(),
                    include_labels: Some(false).into(),
                    limit: Some(QUERY_PAGE_SIZE),
                    offset: if offset == 0 {
                        None
                    } else {
                        Some(i64::from(offset))
                    },
                    seek_permission: Some(false).into(),
                },
                Some(admin_originator),
            )
            .await?;

        let page_len = res.outputs.len();
        let mut newly_seen = 0usize;

        for out in &res.outputs {
            if !seen.insert(out.outpoint.clone()) {
                continue;
            }
            newly_seen += 1;
            if out.outpoint.eq_ignore_ascii_case(&target_outpoint) {
                let beef = res.beef.clone().ok_or_else(|| {
                    bsv::wallet::error::WalletError::Internal(format!(
                        "Cannot revoke permission token {target_outpoint} on-chain: missing BEEF"
                    ))
                })?;
                let (_, _, script) = resolve_authenticated_output_script(out, Some(&beef))
                    .ok_or_else(|| {
                        bsv::wallet::error::WalletError::Internal(format!(
                            "Permission token {target_outpoint} failed BEEF validation before spend"
                        ))
                    })?;
                found = Some((beef, out.satoshis, script));
                break;
            }
        }

        if found.is_some() || page_len < QUERY_PAGE_SIZE as usize || newly_seen == 0 {
            break;
        }
        offset = offset.saturating_add(page_len as u32);
        if res.total_outputs > 0 && offset >= res.total_outputs {
            break;
        }
    }

    let (beef, satoshis, locking_script_bytes) = found.ok_or_else(|| {
        bsv::wallet::error::WalletError::InvalidParameter(format!(
            "Permission token {target_outpoint} not found in basket {basket_name}"
        ))
    })?;

    // Stage an on-chain spend of the PushDrop permission token UTXO.
    let created = inner
        .create_action(
            CreateActionArgs {
                description: format!("Revoke permission token {target_outpoint}"),
                input_beef: Some(beef),
                inputs: Some(vec![CreateActionInput {
                    outpoint: target_outpoint.clone(),
                    input_description: "Spend revoked permission token".to_string(),
                    unlocking_script: None,
                    unlocking_script_length: Some(
                        PushDrop::<dyn WalletInterface + Send + Sync>::estimate_unlock_length()
                            as u32,
                    ),
                    sequence_number: None,
                }]),
                outputs: None,
                lock_time: None,
                version: None,
                labels: None,
                options: Some(CreateActionOptions {
                    sign_and_process: Some(false).into(),
                    accept_delayed_broadcast: Some(true).into(),
                    randomize_outputs: Some(false).into(),
                    ..Default::default()
                }),
                reference: None,
            },
            Some(admin_originator),
        )
        .await?;

    let Some(signable) = created.signable_transaction else {
        // Inner wallet finalized directly.
        return Ok(());
    };

    let sign_result: Result<(), bsv::wallet::error::WalletError> = async {
        let beef = Beef::from_binary(&mut Cursor::new(&signable.tx)).map_err(|e| {
            bsv::wallet::error::WalletError::Internal(format!(
                "Failed to parse signable revocation tx BEEF: {e}"
            ))
        })?;
        let tx = beef.into_transaction().map_err(|e| {
            bsv::wallet::error::WalletError::Internal(format!(
                "Failed to extract signable revocation tx: {e}"
            ))
        })?;

        let target_txid_lower = txid.to_ascii_lowercase();
        let target_vin = tx
            .inputs
            .iter()
            .position(|inp| {
                inp.source_output_index == output_index
                    && inp
                        .source_txid
                        .as_deref()
                        .is_some_and(|t| t.eq_ignore_ascii_case(&target_txid_lower))
            })
            .ok_or_else(|| {
                bsv::wallet::error::WalletError::Internal(format!(
                    "Signable revocation transaction missing expected input {target_outpoint}"
                ))
            })?;
        let target_vin_u32 = u32::try_from(target_vin).map_err(|_| {
            bsv::wallet::error::WalletError::Internal(
                "Revocation input index exceeds u32".to_string(),
            )
        })?;

        let source_locking_script = LockingScript::from_binary(&locking_script_bytes);
        let scope = PushDrop::<dyn WalletInterface + Send + Sync>::default_sighash_type() as u32;
        let preimage = tx
            .sighash_preimage(target_vin, scope, satoshis, &source_locking_script)
            .map_err(|e| {
                bsv::wallet::error::WalletError::Internal(format!(
                    "Failed to compute sighash preimage for revocation spend: {e}"
                ))
            })?;

        let unlocker = PushDrop::new(inner, Some(admin_originator.to_string())).unlock(
            perm_token_encryption_protocol(),
            "1",
            self_counterparty(),
        );
        let unlocking_script = unlocker.sign(&preimage).await.map_err(|e| {
            bsv::wallet::error::WalletError::Internal(format!(
                "Failed to sign PushDrop revocation spend: {e}"
            ))
        })?;

        let mut spends = HashMap::new();
        spends.insert(
            target_vin_u32,
            SignActionSpend {
                unlocking_script: unlocking_script.to_binary(),
                sequence_number: None,
            },
        );

        inner
            .sign_action(
                SignActionArgs {
                    reference: signable.reference.clone(),
                    spends,
                    options: Some(SignActionOptions {
                        accept_delayed_broadcast: Some(true).into(),
                        ..Default::default()
                    }),
                },
                Some(admin_originator),
            )
            .await?;

        Ok(())
    }
    .await;

    if let Err(err) = sign_result {
        let _ = inner
            .abort_action(
                AbortActionArgs {
                    reference: signable.reference,
                },
                Some(admin_originator),
            )
            .await;
        return Err(err);
    }

    Ok(())
}

/// Revoke all permission tokens for an originator across all 4 baskets.
///
/// Returns the number of tokens revoked.
pub async fn revoke_all_for_originator(
    inner: &(dyn WalletInterface + Send + Sync),
    originator: &str,
    admin_originator: &str,
) -> Result<u32, bsv::wallet::error::WalletError> {
    let empty_filters = TokenLookupFilters {
        include_expired: true,
        ..Default::default()
    };
    let mut count = 0u32;

    let types = [
        (PermissionType::ProtocolPermission, BASKET_DPACP),
        (PermissionType::BasketAccess, BASKET_DBAP),
        (PermissionType::CertificateAccess, BASKET_DCAP),
        (PermissionType::SpendingAuthorization, BASKET_DSAP),
    ];

    for (perm_type, basket) in types {
        let tokens = lookup_permission_tokens(
            inner,
            perm_type,
            originator,
            admin_originator,
            &empty_filters,
        )
        .await?;
        for token in &tokens {
            if let Err(e) = revoke_permission_token(
                inner,
                &token.txid,
                token.output_index,
                basket,
                admin_originator,
            )
            .await
            {
                tracing::warn!(
                    "Failed to revoke token {}.{}: {}",
                    token.txid,
                    token.output_index,
                    e
                );
            } else {
                count += 1;
            }
        }
    }

    Ok(count)
}

// ---------------------------------------------------------------------------
// Permission granting/denying public methods
// ---------------------------------------------------------------------------

/// Grant a permission by creating an on-chain token.
pub async fn grant_permission(
    inner: &(dyn WalletInterface + Send + Sync),
    request: &PermissionRequest,
    expiry: Option<u64>,
    admin_originator: &str,
) -> Result<(), bsv::wallet::error::WalletError> {
    create_permission_token(inner, request, expiry, admin_originator).await
}

/// Deny a permission request, returning a Deny response with a formatted reason.
pub fn deny_permission(request: &PermissionRequest) -> PermissionResponse {
    let reason = match request.permission_type {
        PermissionType::ProtocolPermission => format!(
            "Protocol permission denied for {} (protocol: {})",
            request.originator,
            request.protocol.as_deref().unwrap_or("unknown")
        ),
        PermissionType::BasketAccess => format!(
            "Basket access denied for {} (basket: {})",
            request.originator,
            request.basket_name.as_deref().unwrap_or("unknown")
        ),
        PermissionType::CertificateAccess => format!(
            "Certificate access denied for {} (type: {})",
            request.originator,
            request.cert_type.as_deref().unwrap_or("unknown")
        ),
        PermissionType::SpendingAuthorization => format!(
            "Spending authorization denied for {} (amount: {})",
            request.originator,
            request.amount.unwrap_or(0)
        ),
    };
    PermissionResponse::Deny { reason }
}

/// Grant all permissions in a grouped permission set.
pub async fn grant_grouped_permission(
    inner: &(dyn WalletInterface + Send + Sync),
    grouped: &GroupedPermissions,
    expiry: Option<u64>,
    admin_originator: &str,
) -> Result<(), bsv::wallet::error::WalletError> {
    for req in &grouped.protocol_permissions {
        grant_permission(inner, req, expiry, admin_originator).await?;
    }
    for req in &grouped.basket_access {
        grant_permission(inner, req, expiry, admin_originator).await?;
    }
    for req in &grouped.certificate_access {
        grant_permission(inner, req, expiry, admin_originator).await?;
    }
    if let Some(ref req) = grouped.spending_authorization {
        grant_permission(inner, req, expiry, admin_originator).await?;
    }
    Ok(())
}

/// Deny all permissions in a grouped permission set.
pub fn deny_grouped_permission(grouped: &GroupedPermissions) -> Vec<PermissionResponse> {
    let mut responses = Vec::new();
    for req in &grouped.protocol_permissions {
        responses.push(deny_permission(req));
    }
    for req in &grouped.basket_access {
        responses.push(deny_permission(req));
    }
    for req in &grouped.certificate_access {
        responses.push(deny_permission(req));
    }
    if let Some(ref req) = grouped.spending_authorization {
        responses.push(deny_permission(req));
    }
    responses
}

// ---------------------------------------------------------------------------
// Permission querying
// ---------------------------------------------------------------------------

/// List all protocol permission tokens (DPACP) for an originator.
pub async fn list_protocol_permissions(
    inner: &(dyn WalletInterface + Send + Sync),
    originator: &str,
    admin_originator: &str,
) -> Result<Vec<PermissionToken>, bsv::wallet::error::WalletError> {
    lookup_permission_tokens(
        inner,
        PermissionType::ProtocolPermission,
        originator,
        admin_originator,
        &TokenLookupFilters::default(),
    )
    .await
}

/// Check if an originator has a specific protocol permission.
pub async fn has_protocol_permission(
    inner: &(dyn WalletInterface + Send + Sync),
    originator: &str,
    protocol: &str,
    security_level: u8,
    counterparty: &str,
    admin_originator: &str,
) -> Result<bool, bsv::wallet::error::WalletError> {
    let filters = TokenLookupFilters {
        protocol: Some(protocol.to_string()),
        security_level: Some(security_level),
        counterparty: if security_level == 2 {
            Some(counterparty.to_string())
        } else {
            None
        },
        ..Default::default()
    };
    let tokens = lookup_permission_tokens(
        inner,
        PermissionType::ProtocolPermission,
        originator,
        admin_originator,
        &filters,
    )
    .await?;
    Ok(!tokens.is_empty())
}

/// List all basket access tokens (DBAP) for an originator.
pub async fn list_basket_access(
    inner: &(dyn WalletInterface + Send + Sync),
    originator: &str,
    admin_originator: &str,
) -> Result<Vec<PermissionToken>, bsv::wallet::error::WalletError> {
    lookup_permission_tokens(
        inner,
        PermissionType::BasketAccess,
        originator,
        admin_originator,
        &TokenLookupFilters::default(),
    )
    .await
}

/// Check if an originator has basket access permission.
pub async fn has_basket_access(
    inner: &(dyn WalletInterface + Send + Sync),
    originator: &str,
    basket_name: &str,
    admin_originator: &str,
) -> Result<bool, bsv::wallet::error::WalletError> {
    let filters = TokenLookupFilters {
        basket_name: Some(basket_name.to_string()),
        ..Default::default()
    };
    let tokens = lookup_permission_tokens(
        inner,
        PermissionType::BasketAccess,
        originator,
        admin_originator,
        &filters,
    )
    .await?;
    Ok(!tokens.is_empty())
}

/// List all certificate access tokens (DCAP) for an originator.
pub async fn list_certificate_access(
    inner: &(dyn WalletInterface + Send + Sync),
    originator: &str,
    admin_originator: &str,
) -> Result<Vec<PermissionToken>, bsv::wallet::error::WalletError> {
    lookup_permission_tokens(
        inner,
        PermissionType::CertificateAccess,
        originator,
        admin_originator,
        &TokenLookupFilters::default(),
    )
    .await
}

/// List all spending authorization tokens (DSAP) for an originator.
pub async fn list_spending_authorizations(
    inner: &(dyn WalletInterface + Send + Sync),
    originator: &str,
    admin_originator: &str,
) -> Result<Vec<PermissionToken>, bsv::wallet::error::WalletError> {
    lookup_permission_tokens(
        inner,
        PermissionType::SpendingAuthorization,
        originator,
        admin_originator,
        &TokenLookupFilters::default(),
    )
    .await
}

/// Current UTC calendar month as `YYYY-MM` (matches TS `getCurrentMonthYearUTC`).
pub(super) fn current_month_year_utc() -> String {
    use chrono::Datelike;
    let now = Utc::now();
    format!("{:04}-{:02}", now.year(), now.month())
}

/// Total satoshis spent by an originator in the current calendar month.
///
/// Paginates `list_actions` past 10,000 items (`#62`), uses `i128` accumulation
/// to prevent integer overflow, and fails closed on invalid originators or
/// storage errors.
pub async fn query_spent_since(
    inner: &(dyn WalletInterface + Send + Sync),
    originator: &str,
    admin_originator: &str,
) -> Result<u64, bsv::wallet::error::WalletError> {
    query_spent_since_excluding(inner, originator, admin_originator, None).await
}

/// Paginated monthly spend query with an optional `exclude_txid` to avoid
/// double-counting an in-flight staged action.
pub(crate) async fn query_spent_since_excluding(
    inner: &(dyn WalletInterface + Send + Sync),
    originator: &str,
    admin_originator: &str,
    exclude_txid: Option<&str>,
) -> Result<u64, bsv::wallet::error::WalletError> {
    prepare_originator(originator)?;
    let month = current_month_year_utc();
    let lookup_values = build_originator_lookup_values(originator);
    let mut total: i128 = 0;
    let mut seen_txids: HashSet<String> = HashSet::new();

    for origin in &lookup_values {
        let labels = vec![
            format!("admin originator {origin}"),
            format!("admin month {month}"),
        ];

        let mut offset: u32 = 0;
        loop {
            let result = inner
                .list_actions(
                    ListActionsArgs {
                        labels: labels.clone(),
                        label_query_mode: Some(QueryMode::All),
                        include_labels: Some(false).into(),
                        include_inputs: Some(false).into(),
                        include_input_source_locking_scripts: Some(false).into(),
                        include_input_unlocking_scripts: Some(false).into(),
                        include_outputs: Some(false).into(),
                        include_output_locking_scripts: Some(false).into(),
                        limit: Some(QUERY_PAGE_SIZE),
                        offset: if offset == 0 { None } else { Some(offset) },
                        seek_permission: Some(false).into(),
                    },
                    Some(admin_originator),
                )
                .await?;

            let page_len = result.actions.len();
            let mut newly_seen = 0usize;

            for action in &result.actions {
                if !action.txid.is_empty() {
                    if let Some(ex) = exclude_txid {
                        if action.txid.eq_ignore_ascii_case(ex) {
                            continue;
                        }
                    }
                    if !seen_txids.insert(action.txid.to_ascii_lowercase()) {
                        continue;
                    }
                }
                newly_seen += 1;
                total = total.saturating_sub(i128::from(action.satoshis));
            }

            if page_len < QUERY_PAGE_SIZE as usize || (newly_seen == 0 && !seen_txids.is_empty()) {
                break;
            }
            offset = offset.saturating_add(page_len as u32);
            if result.total_actions > 0 && offset >= result.total_actions {
                break;
            }
        }
    }

    if total <= 0 {
        return Ok(0);
    }
    u64::try_from(total).map_err(|_| {
        bsv::wallet::error::WalletError::Internal("monthly spend total overflowed u64".to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basket_for_type() {
        assert_eq!(
            basket_for_type(PermissionType::ProtocolPermission),
            BASKET_DPACP
        );
        assert_eq!(basket_for_type(PermissionType::BasketAccess), BASKET_DBAP);
        assert_eq!(
            basket_for_type(PermissionType::CertificateAccess),
            BASKET_DCAP
        );
        assert_eq!(
            basket_for_type(PermissionType::SpendingAuthorization),
            BASKET_DSAP
        );
    }

    #[test]
    fn test_is_token_expired() {
        assert!(!is_token_expired(0));
        assert!(is_token_expired(1000));
        assert!(!is_token_expired(u64::MAX / 2));
    }

    #[test]
    fn test_parse_strict_outpoint() {
        let txid = "a".repeat(64);
        assert_eq!(
            parse_strict_outpoint(&format!("{txid}.5")),
            Some((txid.clone(), 5))
        );
        assert_eq!(parse_strict_outpoint(&format!("{txid}.0")), Some((txid, 0)));
        assert_eq!(parse_strict_outpoint("abc123.5"), None);
        assert_eq!(parse_strict_outpoint("noDotHere"), None);
        assert_eq!(
            parse_strict_outpoint(&format!("{}.01", "a".repeat(64))),
            None
        );
    }

    #[test]
    fn test_canonical_integer_and_bool_parsers() {
        assert_eq!(parse_canonical_u64("0").unwrap(), 0);
        assert_eq!(parse_canonical_u64("12345").unwrap(), 12345);
        assert!(parse_canonical_u64("").is_err());
        assert!(parse_canonical_u64("01").is_err());
        assert!(parse_canonical_u64("-1").is_err());
        assert!(parse_canonical_u64(" 12").is_err());
        assert!(parse_canonical_u64("corrupt").is_err());

        assert!(parse_strict_bool("true").unwrap());
        assert!(!parse_strict_bool("false").unwrap());
        assert!(parse_strict_bool("TRUE").is_err());
        assert!(parse_strict_bool("").is_err());
    }

    #[test]
    fn test_build_tags_for_request_protocol() {
        let req = PermissionRequest {
            permission_type: PermissionType::ProtocolPermission,
            originator: "example.com".to_string(),
            protocol: Some("my-proto".to_string()),
            security_level: Some(2),
            counterparty: Some("someone".to_string()),
            basket_name: None,
            cert_type: None,
            cert_fields: None,
            verifier: None,
            amount: None,
            description: None,
            labels: None,
            is_new_user: false,
            privileged: Some(false),
        };
        let tags = build_tags_for_request(&req);
        assert!(tags.contains(&"originator example.com".to_string()));
        assert!(tags.contains(&"privileged false".to_string()));
        assert!(tags.contains(&"protocolName my-proto".to_string()));
        assert!(tags.contains(&"protocolSecurityLevel 2".to_string()));
        assert!(tags.contains(&"counterparty someone".to_string()));
    }

    #[test]
    fn test_build_tags_for_request_basket() {
        let req = PermissionRequest {
            permission_type: PermissionType::BasketAccess,
            originator: "example.com".to_string(),
            protocol: None,
            security_level: None,
            counterparty: None,
            basket_name: Some("my-basket".to_string()),
            cert_type: None,
            cert_fields: None,
            verifier: None,
            amount: None,
            description: None,
            labels: None,
            is_new_user: false,
            privileged: None,
        };
        let tags = build_tags_for_request(&req);
        assert!(tags.contains(&"originator example.com".to_string()));
        assert!(tags.contains(&"basket my-basket".to_string()));
    }

    #[test]
    fn test_deny_permission() {
        let req = PermissionRequest {
            permission_type: PermissionType::ProtocolPermission,
            originator: "example.com".to_string(),
            protocol: Some("test".to_string()),
            security_level: None,
            counterparty: None,
            basket_name: None,
            cert_type: None,
            cert_fields: None,
            verifier: None,
            amount: None,
            description: None,
            labels: None,
            is_new_user: false,
            privileged: None,
        };
        let resp = deny_permission(&req);
        match resp {
            PermissionResponse::Deny { reason } => {
                assert!(reason.contains("Protocol permission denied"));
                assert!(reason.contains("example.com"));
            }
            _ => panic!("Expected Deny response"),
        }
    }

    #[test]
    fn test_deny_grouped_permission() {
        let grouped = GroupedPermissions {
            protocol_permissions: vec![PermissionRequest {
                permission_type: PermissionType::ProtocolPermission,
                originator: "example.com".to_string(),
                protocol: Some("test".to_string()),
                security_level: None,
                counterparty: None,
                basket_name: None,
                cert_type: None,
                cert_fields: None,
                verifier: None,
                amount: None,
                description: None,
                labels: None,
                is_new_user: false,
                privileged: None,
            }],
            basket_access: vec![],
            certificate_access: vec![],
            spending_authorization: None,
        };
        let responses = deny_grouped_permission(&grouped);
        assert_eq!(responses.len(), 1);
    }
}

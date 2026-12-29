//! User Management Protocol (UMP) token types and overlay interactions.
//!
//! Ports the `OverlayUMPTokenInteractor` from TypeScript. The UMP token is a
//! PushDrop UTXO that stores encrypted key material for multi-factor
//! authentication (password + presentation key + recovery key).

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::warn;

use bsv::primitives::hash::sha256;
use bsv::primitives::private_key::PrivateKey;
use bsv::primitives::public_key::PublicKey;
use bsv::primitives::random::random_bytes;
use bsv::primitives::signature::Signature;
use bsv::primitives::symmetric_key::SymmetricKey;
use bsv::script::locking_script::LockingScript;
use bsv::script::templates::push_drop::{decode as decode_push_drop, LockPosition, PushDrop};
use bsv::wallet::interfaces::{
    CreateActionArgs, CreateActionOptions, CreateActionOutput, ListOutputsArgs, OutputInclude,
    QueryMode, WalletInterface,
};
use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};

use crate::auth_manager::cwi_logic::{
    derive_password_key, validate_password_kdf, wrap_key_with_privileged_key, xor_keys,
};
use crate::WalletError;

/// Admin basket name for UMP tokens (matching TS constant).
pub const UMP_BASKET: &str = "admin user management token";

/// Protocol security level for UMP token operations.
pub const UMP_PROTOCOL_SECURITY_LEVEL: u8 = 2;

/// Protocol name for UMP token operations.
pub const UMP_PROTOCOL_NAME: &str = "admin user management token";

/// UMP on-chain token version carrying password-KDF metadata (Argon2id support).
pub const UMP_VERSION_V3: u8 = 3;

/// KDF identifier for legacy PBKDF2-HMAC-SHA512 password hardening.
pub const KDF_ALGORITHM_PBKDF2: &str = "pbkdf2-sha512";

/// KDF identifier for Argon2id (memory-hard) password hardening (UMP v3).
pub const KDF_ALGORITHM_ARGON2ID: &str = "argon2id";

/// Default Argon2id iteration (time) cost for new v3 tokens (matches TS
/// `ARGON2ID_DEFAULT_ITERATIONS`).
pub const ARGON2ID_DEFAULT_ITERATIONS: u32 = 7;

/// Default Argon2id memory cost in KiB (128 MiB) for new v3 tokens (matches TS
/// `ARGON2ID_DEFAULT_MEMORY_KIB`).
pub const ARGON2ID_DEFAULT_MEMORY_KIB: u32 = 131072;

/// Default Argon2id degree of parallelism for new v3 tokens (matches TS
/// `ARGON2ID_DEFAULT_PARALLELISM`).
pub const ARGON2ID_DEFAULT_PARALLELISM: u32 = 1;

/// Default Argon2id derived-key length in bytes for new v3 tokens (matches TS
/// `ARGON2ID_DEFAULT_HASH_LENGTH`).
pub const ARGON2ID_DEFAULT_HASH_LENGTH: u32 = 32;

/// Password key-derivation-function metadata carried by a UMP v3 token.
///
/// Mirrors the TS `UMPToken.passwordKdf`. `algorithm` is [`KDF_ALGORITHM_PBKDF2`]
/// or [`KDF_ALGORITHM_ARGON2ID`]. The Argon2id-only fields (`memory_kib`,
/// `parallelism`, `hash_length`) are `None` for PBKDF2 tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordKdf {
    /// KDF algorithm identifier ("pbkdf2-sha512" or "argon2id").
    pub algorithm: String,
    /// Iteration count (PBKDF2 rounds, or Argon2id time cost).
    pub iterations: u32,
    /// Argon2id memory cost in KiB (absent for PBKDF2).
    #[serde(rename = "memoryKiB", skip_serializing_if = "Option::is_none", default)]
    pub memory_kib: Option<u32>,
    /// Argon2id degree of parallelism (absent for PBKDF2).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub parallelism: Option<u32>,
    /// Derived-key length in bytes (absent for PBKDF2; defaults to 32).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub hash_length: Option<u32>,
}

impl PasswordKdf {
    /// Default Argon2id KDF configuration for new UMP v3 tokens, matching the TS
    /// `kdfConfig` defaults (7 iterations, 128 MiB, parallelism 1, 32-byte output).
    pub fn argon2id_default() -> Self {
        Self {
            algorithm: KDF_ALGORITHM_ARGON2ID.to_string(),
            iterations: ARGON2ID_DEFAULT_ITERATIONS,
            memory_kib: Some(ARGON2ID_DEFAULT_MEMORY_KIB),
            parallelism: Some(ARGON2ID_DEFAULT_PARALLELISM),
            hash_length: Some(ARGON2ID_DEFAULT_HASH_LENGTH),
        }
    }
}

/// A User Management Protocol (UMP) token representing encrypted wallet key
/// material stored on-chain as a PushDrop UTXO.
///
/// The field layout matches the TypeScript `UMPToken` interface. Each field
/// is a byte array representing either encrypted keys, hashes, or salts.
///
/// Field order (matching PushDrop index):
/// 0. password_salt
/// 1. password_presentation_primary
/// 2. password_recovery_primary
/// 3. presentation_recovery_primary
/// 4. password_primary_privileged
/// 5. presentation_recovery_privileged
/// 6. presentation_hash
/// 7. recovery_hash
/// 8. presentation_key_encrypted
/// 9. password_key_encrypted
/// 10. recovery_key_encrypted
/// 11. profiles_encrypted (optional)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UMPToken {
    /// PBKDF2 salt used with the password to derive the password key.
    pub password_salt: Vec<u8>,
    /// Root primary key encrypted by XOR of password key and presentation key.
    pub password_presentation_primary: Vec<u8>,
    /// Root primary key encrypted by XOR of password key and recovery key.
    pub password_recovery_primary: Vec<u8>,
    /// Root primary key encrypted by XOR of presentation key and recovery key.
    pub presentation_recovery_primary: Vec<u8>,
    /// Root privileged key encrypted by XOR of password key and primary key.
    pub password_primary_privileged: Vec<u8>,
    /// Root privileged key encrypted by XOR of presentation key and recovery key.
    pub presentation_recovery_privileged: Vec<u8>,
    /// SHA-256 hash of the presentation key.
    pub presentation_hash: Vec<u8>,
    /// SHA-256 hash of the recovery key.
    pub recovery_hash: Vec<u8>,
    /// Presentation key encrypted with the root privileged key.
    pub presentation_key_encrypted: Vec<u8>,
    /// Password key encrypted with the root privileged key.
    pub password_key_encrypted: Vec<u8>,
    /// Recovery key encrypted with the root privileged key.
    pub recovery_key_encrypted: Vec<u8>,
    /// Optional encrypted profile data (JSON string encrypted with root privileged key).
    pub profiles_encrypted: Option<Vec<u8>>,
    /// On-chain UMP protocol version (3 for tokens carrying KDF metadata; `None`
    /// for legacy tokens).
    #[serde(default)]
    pub ump_version: Option<u8>,
    /// Password KDF metadata (present for UMP v3 tokens; `None` for legacy
    /// PBKDF2-SHA512/7777 tokens).
    #[serde(default)]
    pub password_kdf: Option<PasswordKdf>,
    /// On-chain outpoint where this token is located (e.g., "txid.0").
    pub current_outpoint: Option<String>,
}

/// Encode a UMP token's fields as a vector of byte arrays in the canonical order.
///
/// Returns 11 or 12 fields depending on whether `profiles_encrypted` is set.
fn encode_ump_token_fields(token: &UMPToken) -> Vec<Vec<u8>> {
    let mut fields = vec![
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
    ];
    if let Some(ref profiles) = token.profiles_encrypted {
        fields.push(profiles.clone());
    }
    // UMP v3: append KDF metadata. Layout mirrors TS `buildUMPTokenFields` — the
    // version byte lands at index 12 when profiles are present, else index 11,
    // followed by the algorithm (utf8) and the params JSON.
    if token.ump_version == Some(UMP_VERSION_V3) {
        if let Some(ref kdf) = token.password_kdf {
            fields.push(vec![UMP_VERSION_V3]);
            fields.push(kdf.algorithm.as_bytes().to_vec());
            fields.push(build_kdf_params_json(kdf).into_bytes());
        }
    }
    fields
}

/// Serialize UMP v3 KDF parameters to the compact JSON form TS `JSON.stringify`
/// emits (`iterations` first, then optional `memoryKiB`, `parallelism`,
/// `hashLength`), so the on-chain field is byte-identical across ports.
fn build_kdf_params_json(kdf: &PasswordKdf) -> String {
    let mut json = format!("{{\"iterations\":{}", kdf.iterations);
    if let Some(m) = kdf.memory_kib {
        json.push_str(&format!(",\"memoryKiB\":{m}"));
    }
    if let Some(p) = kdf.parallelism {
        json.push_str(&format!(",\"parallelism\":{p}"));
    }
    if let Some(h) = kdf.hash_length {
        json.push_str(&format!(",\"hashLength\":{h}"));
    }
    json.push('}');
    json
}

/// Maximum size of any single PushDrop field in a UMP token (1 MiB).
const MAX_UMP_FIELD_BYTES: usize = 1024 * 1024;
/// Maximum total payload size across all PushDrop fields in a UMP token (4 MiB).
const MAX_UMP_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// Abstraction for storing and looking up UMP tokens (e.g., via overlay services
/// or an in-memory store for testing/local environments).
#[async_trait]
pub trait UMPTokenInteractor: Send + Sync {
    /// Look up an existing UMP token by hex-encoded SHA-256 hash of the presentation key.
    async fn find_by_presentation_key_hash(
        &self,
        presentation_key_hash: &str,
    ) -> Result<Option<UMPToken>, WalletError>;

    /// Look up an existing UMP token by hex-encoded SHA-256 hash of the recovery key.
    async fn find_by_recovery_key_hash(
        &self,
        recovery_key_hash: &str,
    ) -> Result<Option<UMPToken>, WalletError>;

    /// Publish (store/update) a UMP token.
    async fn publish_ump_token(&self, token: &UMPToken) -> Result<(), WalletError>;
}

/// Thread-safe in-memory [`UMPTokenInteractor`] suitable for testing and local
/// session persistence.
#[derive(Default)]
pub struct InMemoryUMPTokenInteractor {
    tokens: RwLock<Vec<UMPToken>>,
}

impl InMemoryUMPTokenInteractor {
    /// Create an empty in-memory UMP token store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an in-memory store pre-populated with existing UMP tokens.
    pub fn with_tokens(tokens: Vec<UMPToken>) -> Self {
        Self {
            tokens: RwLock::new(tokens),
        }
    }

    /// Return the number of stored UMP tokens.
    pub async fn len(&self) -> usize {
        self.tokens.read().await.len()
    }

    /// Return whether the store is empty.
    pub async fn is_empty(&self) -> bool {
        self.tokens.read().await.is_empty()
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[async_trait]
impl UMPTokenInteractor for InMemoryUMPTokenInteractor {
    async fn find_by_presentation_key_hash(
        &self,
        presentation_key_hash: &str,
    ) -> Result<Option<UMPToken>, WalletError> {
        let target = presentation_key_hash.to_ascii_lowercase();
        let guard = self.tokens.read().await;
        Ok(guard
            .iter()
            .rev()
            .find(|t| bytes_to_hex(&t.presentation_hash) == target)
            .cloned())
    }

    async fn find_by_recovery_key_hash(
        &self,
        recovery_key_hash: &str,
    ) -> Result<Option<UMPToken>, WalletError> {
        let target = recovery_key_hash.to_ascii_lowercase();
        let guard = self.tokens.read().await;
        Ok(guard
            .iter()
            .rev()
            .find(|t| bytes_to_hex(&t.recovery_hash) == target)
            .cloned())
    }

    async fn publish_ump_token(&self, token: &UMPToken) -> Result<(), WalletError> {
        if let Some(ref kdf) = token.password_kdf {
            validate_password_kdf(kdf)?;
        }
        let mut guard = self.tokens.write().await;
        guard.push(token.clone());
        Ok(())
    }
}

/// Strictly decode and cryptographically authenticate a UMP token PushDrop
/// locking script.
///
/// Enforces:
/// 1. Strict PushDrop decoding (no unauthenticated length-prefixed fallback).
/// 2. Field count & size bounds (11/12/14/15 data fields + 1 trailing DER sig).
/// 3. Optional `expected_pubkey` equality against `pd.locking_public_key`.
/// 4. Trailing field is a valid DER ECDSA signature over `data_fields.concat()`
///    by `pd.locking_public_key`.
/// 5. Strict UMP field & KDF parameter validation.
pub fn decode_authenticated_ump_script(
    script_bytes: &[u8],
    expected_pubkey: Option<&PublicKey>,
) -> Result<UMPToken, WalletError> {
    let locking_script = LockingScript::from_binary(script_bytes);
    let pd = decode_push_drop(&locking_script)
        .map_err(|e| WalletError::Internal(format!("UMP token is not a valid PushDrop: {e}")))?;

    if pd.fields.len() < 12 || pd.fields.len() > 16 {
        return Err(WalletError::Internal(format!(
            "Signed UMP PushDrop token must have 12..=16 fields (including signature), got {}",
            pd.fields.len()
        )));
    }

    let mut total_bytes = 0usize;
    for field in &pd.fields {
        if field.len() > MAX_UMP_FIELD_BYTES {
            return Err(WalletError::Internal(
                "UMP PushDrop field exceeds maximum allowed byte size".to_string(),
            ));
        }
        total_bytes = total_bytes.checked_add(field.len()).ok_or_else(|| {
            WalletError::Internal("UMP PushDrop total payload size overflow".to_string())
        })?;
        if total_bytes > MAX_UMP_TOTAL_BYTES {
            return Err(WalletError::Internal(
                "UMP PushDrop total payload exceeds maximum allowed size".to_string(),
            ));
        }
    }

    if let Some(want_pk) = expected_pubkey {
        if pd.locking_public_key.to_der() != want_pk.to_der() {
            return Err(WalletError::Internal(
                "UMP PushDrop locking public key does not match expected wallet key".to_string(),
            ));
        }
    }

    let data_count = pd.fields.len() - 1;
    let data_fields = &pd.fields[..data_count];
    let sig_bytes = &pd.fields[data_count];
    let sig = Signature::from_der(sig_bytes).map_err(|e| {
        WalletError::Internal(format!(
            "UMP PushDrop trailing signature is invalid DER: {e}"
        ))
    })?;

    let mut signed_payload = Vec::new();
    for f in data_fields {
        signed_payload.extend_from_slice(f);
    }

    let sig_ok = pd
        .locking_public_key
        .verify(&signed_payload, &sig)
        .unwrap_or(false);
    if !sig_ok {
        return Err(WalletError::Internal(
            "UMP PushDrop ECDSA signature verification failed".to_string(),
        ));
    }

    decode_ump_token_fields(data_fields)
}

/// Look up a UMP token via wallet's `list_outputs` using a presentation key hash.
///
/// Queries the `admin user management token` basket with a tag filter matching
/// the presentation key hash, strictly authenticates the PushDrop script and
/// its ECDSA signature, verifies `presentation_hash` matches the requested hash,
/// and validates KDF parameters. Never falls back to unauthenticated
/// length-prefixed blobs.
pub async fn lookup_ump_token(
    wallet: &(dyn WalletInterface + Send + Sync),
    presentation_key_hash: &str,
) -> Result<Option<UMPToken>, WalletError> {
    let expected_hash = presentation_key_hash.to_ascii_lowercase();
    let result = wallet
        .list_outputs(
            ListOutputsArgs {
                basket: UMP_BASKET.to_string(),
                tags: vec![format!("presentationHash {}", expected_hash)],
                tag_query_mode: Some(QueryMode::All),
                include: Some(OutputInclude::LockingScripts),
                include_custom_instructions: Some(false).into(),
                include_tags: Some(false).into(),
                include_labels: Some(false).into(),
                limit: Some(10),
                offset: None,
                seek_permission: Some(false).into(),
            },
            None,
        )
        .await
        .map_err(|e| WalletError::Internal(format!("UMP token lookup failed: {e}")))?;

    for output in &result.outputs {
        let Some(ref script_bytes) = output.locking_script else {
            warn!("UMP token output has no locking script, skipping");
            continue;
        };

        match decode_authenticated_ump_script(script_bytes, None) {
            Ok(mut token) => {
                if bytes_to_hex(&token.presentation_hash) != expected_hash {
                    warn!("UMP token presentation_hash mismatch against lookup tag, rejecting");
                    continue;
                }
                token.current_outpoint = Some(output.outpoint.clone());
                return Ok(Some(token));
            }
            Err(e) => {
                warn!("Rejecting invalid/unauthenticated UMP token output: {e}");
            }
        }
    }

    Ok(None)
}

/// Create a new UMP token as a signed PushDrop UTXO on-chain.
///
/// Validates KDF parameters, encodes UMP token fields into a PushDrop locking
/// script with `include_signature = true` (appending a DER ECDSA signature over
/// all data fields by the wallet-derived locking key), and publishes the output
/// in the admin basket with the presentation hash as a lookup tag.
pub async fn create_ump_token(
    wallet: &(dyn WalletInterface + Send + Sync),
    token: &UMPToken,
    admin_originator: &str,
) -> Result<(), WalletError> {
    if let Some(ref kdf) = token.password_kdf {
        validate_password_kdf(kdf)?;
    }

    let fields = encode_ump_token_fields(token);
    let key_id = bytes_to_hex(&token.presentation_hash);

    let locking_script = PushDrop::new(wallet, Some(admin_originator.to_string()))
        .lock(
            fields,
            Protocol {
                security_level: UMP_PROTOCOL_SECURITY_LEVEL,
                protocol: UMP_PROTOCOL_NAME.to_string(),
            },
            &key_id,
            Counterparty {
                counterparty_type: CounterpartyType::Self_,
                public_key: None,
            },
            false,
            // Sign the token data fields with the locking key so readers can
            // cryptographically authenticate the UMP token payload.
            true,
            LockPosition::Before,
        )
        .await
        .map_err(|e| {
            WalletError::Internal(format!("Failed to create UMP token locking script: {e}"))
        })?;
    let script_bytes = locking_script.to_binary();

    wallet
        .create_action(
            CreateActionArgs {
                description: "Create UMP token".to_string(),
                input_beef: None,
                inputs: None,
                outputs: Some(vec![CreateActionOutput {
                    locking_script: Some(script_bytes),
                    satoshis: 1,
                    output_description: "UMP token PushDrop output".to_string(),
                    basket: Some(UMP_BASKET.to_string()),
                    custom_instructions: None,
                    tags: Some(vec![format!("presentationHash {}", key_id)]),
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
        .await
        .map_err(|e| WalletError::Internal(format!("Failed to create UMP token action: {e}")))?;

    Ok(())
}

/// Strictly parse an optional `u32` JSON integer field (rejecting non-integers,
/// negative numbers, and `u32` overflow).
fn parse_optional_u32_json(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<u32>, WalletError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                WalletError::Internal(format!(
                    "UMP KDF param {key:?} must be a non-negative integer"
                ))
            })?;
            let narrowed = u32::try_from(n).map_err(|_| {
                WalletError::Internal(format!("UMP KDF param {key:?} overflows u32: {n}"))
            })?;
            Ok(Some(narrowed))
        }
    }
}

/// Decode PushDrop data fields (excluding any trailing signature) into a `UMPToken`.
///
/// Accepts strictly 11 (legacy without profiles), 12 (legacy with profiles),
/// 14 (v3 without profiles), or 15 (v3 with profiles) data fields. For v3 tokens,
/// strictly parses and validates `password_kdf` against DoS/downgrade bounds
/// (never silently downgrading malformed v3 KDF metadata to legacy PBKDF2).
pub fn decode_ump_token_fields(fields: &[Vec<u8>]) -> Result<UMPToken, WalletError> {
    if fields.len() < 11 {
        return Err(WalletError::Internal(format!(
            "UMP token requires at least 11 fields, got {}",
            fields.len()
        )));
    }
    if !matches!(fields.len(), 11 | 12 | 14 | 15) {
        return Err(WalletError::Internal(format!(
            "UMP token has unsupported field count {} (expected 11, 12, 14, or 15)",
            fields.len()
        )));
    }

    // v3 metadata detection mirrors TS `parseLookupAnswer`: the single-byte
    // version field (value 3) sits at index 12 when profilesEncrypted is present
    // (15 fields), or at index 11 when profilesEncrypted is absent (14 fields).
    let (has_profiles_field, kdf_version_index) = match fields.len() {
        11 => (false, None),
        12 => (true, None),
        14 => {
            if fields[11].len() != 1 || fields[11][0] != UMP_VERSION_V3 {
                return Err(WalletError::Internal(
                    "14-field UMP token must carry version=3 at field index 11".to_string(),
                ));
            }
            (false, Some(11))
        }
        15 => {
            if fields[12].len() != 1 || fields[12][0] != UMP_VERSION_V3 {
                return Err(WalletError::Internal(
                    "15-field UMP token must carry version=3 at field index 12".to_string(),
                ));
            }
            (true, Some(12))
        }
        _ => unreachable!(),
    };

    let mut token = UMPToken {
        password_salt: fields[0].clone(),
        password_presentation_primary: fields[1].clone(),
        password_recovery_primary: fields[2].clone(),
        presentation_recovery_primary: fields[3].clone(),
        password_primary_privileged: fields[4].clone(),
        presentation_recovery_privileged: fields[5].clone(),
        presentation_hash: fields[6].clone(),
        recovery_hash: fields[7].clone(),
        presentation_key_encrypted: fields[8].clone(),
        password_key_encrypted: fields[9].clone(),
        recovery_key_encrypted: fields[10].clone(),
        profiles_encrypted: None,
        ump_version: None,
        password_kdf: None,
        current_outpoint: None,
    };

    if has_profiles_field && !fields[11].is_empty() {
        token.profiles_encrypted = Some(fields[11].clone());
    }

    if let Some(vi) = kdf_version_index {
        token.ump_version = Some(fields[vi][0]);
        let algorithm_field = &fields[vi + 1];
        let params_field = &fields[vi + 2];

        let algorithm = std::str::from_utf8(algorithm_field)
            .map_err(|_| {
                WalletError::Internal("UMP v3 KDF algorithm field is not valid UTF-8".to_string())
            })?
            .to_string();

        let params_val: serde_json::Value = serde_json::from_slice(params_field).map_err(|e| {
            WalletError::Internal(format!("UMP v3 KDF params field is invalid JSON: {e}"))
        })?;
        let obj = params_val.as_object().ok_or_else(|| {
            WalletError::Internal("UMP v3 KDF params must be a JSON object".to_string())
        })?;

        let iterations = parse_optional_u32_json(obj, "iterations")?.ok_or_else(|| {
            WalletError::Internal("UMP v3 KDF params missing required 'iterations'".to_string())
        })?;
        let memory_kib = parse_optional_u32_json(obj, "memoryKiB")?;
        let parallelism = parse_optional_u32_json(obj, "parallelism")?;
        let hash_length = parse_optional_u32_json(obj, "hashLength")?;

        let kdf = PasswordKdf {
            algorithm,
            iterations,
            memory_kib,
            parallelism,
            hash_length,
        };
        validate_password_kdf(&kdf)?;
        token.password_kdf = Some(kdf);
    }

    Ok(token)
}

/// Build a new-user UMP v3 token bound to a presentation key + password.
///
/// Ports the TS `handleNewUserPassword` key schedule:
/// - Validates `kdf` bounds via [`validate_password_kdf`].
/// - Generates valid secp256k1 32-byte `root_primary_key` and `root_privileged_key`.
/// - Encrypts `root_primary_key` and `root_privileged_key` under the multi-factor
///   XOR symmetric keys so the root can be recovered only with the password (or
///   recovery) factor.
/// - Wraps `presentation_key_encrypted`, `password_key_encrypted`, and
///   `recovery_key_encrypted` via BRC-2 `ProtoWallet` key derivation
///   (`[2, "admin key wrapping"]`, `key_id = "1"`, `Self_`) using `root_privileged_key`.
pub fn build_new_user_ump_token(
    presentation_key: &[u8],
    password: &[u8],
    kdf: &PasswordKdf,
) -> Result<UMPToken, WalletError> {
    let (token, _password_key) =
        build_new_user_ump_token_with_key(presentation_key, password, kdf)?;
    Ok(token)
}

/// Mint a new-user UMP token and also return the `Zeroizing` password-stretched
/// key so `complete_auth` can derive the root primary & privileged keys without
/// running Argon2id multiple times.
pub(crate) fn build_new_user_ump_token_with_key(
    presentation_key: &[u8],
    password: &[u8],
    kdf: &PasswordKdf,
) -> Result<(UMPToken, zeroize::Zeroizing<Vec<u8>>), WalletError> {
    if presentation_key.len() != 32 {
        return Err(WalletError::Internal(format!(
            "Presentation key must be 32 bytes for UMP token derivation, got {}",
            presentation_key.len()
        )));
    }
    validate_password_kdf(kdf)?;

    let recovery_key = zeroize::Zeroizing::new(random_bytes(32));
    let password_salt = random_bytes(32);
    let password_key =
        zeroize::Zeroizing::new(derive_password_key(&password_salt, password, Some(kdf))?);
    if password_key.len() != 32 {
        return Err(WalletError::Internal(format!(
            "Derived password key must be 32 bytes for XOR, got {}",
            password_key.len()
        )));
    }
    let root_primary_key = zeroize::Zeroizing::new(
        PrivateKey::from_random()
            .map_err(|e| {
                WalletError::Internal(format!("Failed to generate root primary key: {e}"))
            })?
            .to_bytes(),
    );
    let root_privileged_key = zeroize::Zeroizing::new(
        PrivateKey::from_random()
            .map_err(|e| {
                WalletError::Internal(format!("Failed to generate root privileged key: {e}"))
            })?
            .to_bytes(),
    );

    let xor_pp = zeroize::Zeroizing::new(xor_keys(presentation_key, &password_key));
    let xor_pr = zeroize::Zeroizing::new(xor_keys(presentation_key, &recovery_key));
    let xor_rp = zeroize::Zeroizing::new(xor_keys(&recovery_key, &password_key));
    let xor_prim_p = zeroize::Zeroizing::new(xor_keys(&root_primary_key, &password_key));

    let presentation_password = sym_key(&xor_pp)?;
    let presentation_recovery = sym_key(&xor_pr)?;
    let recovery_password = sym_key(&xor_rp)?;
    let primary_password = sym_key(&xor_prim_p)?;

    let enc = |sym: &SymmetricKey, pt: &[u8]| -> Result<Vec<u8>, WalletError> {
        sym.encrypt(pt)
            .map_err(|e| WalletError::Internal(format!("UMP token field encryption failed: {e}")))
    };

    let token = UMPToken {
        password_salt,
        password_presentation_primary: enc(&presentation_password, &root_primary_key)?,
        password_recovery_primary: enc(&recovery_password, &root_primary_key)?,
        presentation_recovery_primary: enc(&presentation_recovery, &root_primary_key)?,
        password_primary_privileged: enc(&primary_password, &root_privileged_key)?,
        presentation_recovery_privileged: enc(&presentation_recovery, &root_privileged_key)?,
        presentation_hash: sha256(presentation_key).to_vec(),
        recovery_hash: sha256(&recovery_key).to_vec(),
        presentation_key_encrypted: wrap_key_with_privileged_key(
            &root_privileged_key,
            presentation_key,
        )?,
        password_key_encrypted: wrap_key_with_privileged_key(&root_privileged_key, &password_key)?,
        recovery_key_encrypted: wrap_key_with_privileged_key(&root_privileged_key, &recovery_key)?,
        profiles_encrypted: None,
        ump_version: Some(UMP_VERSION_V3),
        password_kdf: Some(kdf.clone()),
        current_outpoint: None,
    };

    Ok((token, password_key))
}

/// Construct a `SymmetricKey` from raw bytes, mapping errors into `WalletError`.
fn sym_key(bytes: &[u8]) -> Result<SymmetricKey, WalletError> {
    SymmetricKey::from_bytes(bytes)
        .map_err(|e| WalletError::Internal(format!("Failed to build symmetric key: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ump_token_serialization() {
        let token = UMPToken {
            password_salt: vec![1, 2, 3],
            password_presentation_primary: vec![4, 5, 6],
            password_recovery_primary: vec![7, 8, 9],
            presentation_recovery_primary: vec![10, 11, 12],
            password_primary_privileged: vec![13, 14, 15],
            presentation_recovery_privileged: vec![16, 17, 18],
            presentation_hash: vec![19, 20, 21],
            recovery_hash: vec![22, 23, 24],
            presentation_key_encrypted: vec![25, 26, 27],
            password_key_encrypted: vec![28, 29, 30],
            recovery_key_encrypted: vec![31, 32, 33],
            profiles_encrypted: None,
            ump_version: None,
            password_kdf: None,
            current_outpoint: Some("abc123.0".to_string()),
        };

        let json = serde_json::to_string(&token).expect("serialize UMPToken");
        let back: UMPToken = serde_json::from_str(&json).expect("deserialize UMPToken");
        assert_eq!(back.password_salt, vec![1, 2, 3]);
        assert_eq!(back.current_outpoint.as_deref(), Some("abc123.0"));
        assert!(back.profiles_encrypted.is_none());
    }

    #[test]
    fn test_decode_ump_token_fields() {
        let fields: Vec<Vec<u8>> = (0..11).map(|i| vec![i as u8; 4]).collect();
        let token = decode_ump_token_fields(&fields).expect("decode 11 fields");
        assert_eq!(token.password_salt, vec![0u8; 4]);
        assert_eq!(token.recovery_key_encrypted, vec![10u8; 4]);
        assert!(token.profiles_encrypted.is_none());
    }

    #[test]
    fn test_decode_ump_token_fields_with_profiles() {
        let mut fields: Vec<Vec<u8>> = (0..12).map(|i| vec![i as u8; 4]).collect();
        fields[11] = vec![0xFF, 0xFE];
        let token = decode_ump_token_fields(&fields).expect("decode 12 fields");
        assert_eq!(token.profiles_encrypted, Some(vec![0xFF, 0xFE]));
    }

    #[test]
    fn test_decode_ump_token_fields_too_few() {
        let fields: Vec<Vec<u8>> = (0..10).map(|i| vec![i as u8; 4]).collect();
        let result = decode_ump_token_fields(&fields);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("at least 11 fields"), "Error: {msg}");
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        let token = UMPToken {
            password_salt: vec![1, 2, 3, 4],
            password_presentation_primary: vec![5, 6, 7, 8],
            password_recovery_primary: vec![9, 10, 11, 12],
            presentation_recovery_primary: vec![13, 14, 15, 16],
            password_primary_privileged: vec![17, 18, 19, 20],
            presentation_recovery_privileged: vec![21, 22, 23, 24],
            presentation_hash: vec![25, 26, 27, 28],
            recovery_hash: vec![29, 30, 31, 32],
            presentation_key_encrypted: vec![33, 34, 35, 36],
            password_key_encrypted: vec![37, 38, 39, 40],
            recovery_key_encrypted: vec![41, 42, 43, 44],
            profiles_encrypted: Some(vec![45, 46, 47, 48]),
            ump_version: None,
            password_kdf: None,
            current_outpoint: None,
        };

        let fields = encode_ump_token_fields(&token);
        assert_eq!(fields.len(), 12);
        let decoded = decode_ump_token_fields(&fields).unwrap();
        assert_eq!(decoded.password_salt, token.password_salt);
        assert_eq!(decoded.profiles_encrypted, Some(vec![45, 46, 47, 48]));
    }

    #[test]
    fn test_encode_without_profiles() {
        let token = UMPToken {
            password_salt: vec![1],
            password_presentation_primary: vec![2],
            password_recovery_primary: vec![3],
            presentation_recovery_primary: vec![4],
            password_primary_privileged: vec![5],
            presentation_recovery_privileged: vec![6],
            presentation_hash: vec![7],
            recovery_hash: vec![8],
            presentation_key_encrypted: vec![9],
            password_key_encrypted: vec![10],
            recovery_key_encrypted: vec![11],
            profiles_encrypted: None,
            ump_version: None,
            password_kdf: None,
            current_outpoint: None,
        };

        let fields = encode_ump_token_fields(&token);
        assert_eq!(fields.len(), 11);
    }

    #[tokio::test]
    async fn test_pushdrop_encode_decode_roundtrip() {
        // Verify that encoding as a signed PushDrop and authenticating recovers fields.
        let token = UMPToken {
            password_salt: vec![0xAA; 16],
            password_presentation_primary: vec![0xBB; 32],
            password_recovery_primary: vec![0xCC; 32],
            presentation_recovery_primary: vec![0xDD; 32],
            password_primary_privileged: vec![0xEE; 32],
            presentation_recovery_privileged: vec![0x11; 32],
            presentation_hash: vec![0x22; 32],
            recovery_hash: vec![0x33; 32],
            presentation_key_encrypted: vec![0x44; 32],
            password_key_encrypted: vec![0x55; 32],
            recovery_key_encrypted: vec![0x66; 32],
            profiles_encrypted: None,
            ump_version: None,
            password_kdf: None,
            current_outpoint: None,
        };

        let fields = encode_ump_token_fields(&token);

        let w = bsv::wallet::proto_wallet::ProtoWallet::new(
            bsv::primitives::private_key::PrivateKey::from_bytes(&[0x44u8; 32]).unwrap(),
        );
        let script = PushDrop::new(&w, None)
            .lock(
                fields.clone(),
                Protocol {
                    security_level: UMP_PROTOCOL_SECURITY_LEVEL,
                    protocol: UMP_PROTOCOL_NAME.to_string(),
                },
                "test-key-id",
                Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                false,
                true,
                LockPosition::Before,
            )
            .await
            .expect("PushDrop lock should succeed");

        let decoded_token = decode_authenticated_ump_script(&script.to_binary(), None)
            .expect("Authenticated UMP PushDrop decode should succeed");
        assert_eq!(decoded_token.password_salt, token.password_salt);
        assert_eq!(decoded_token.presentation_hash, token.presentation_hash);
        assert!(
            decoded_token.profiles_encrypted.is_none(),
            "trailing DER signature must be stripped and not misread as profiles_encrypted"
        );

        // Unsigned PushDrop script (include_signature = false) MUST be rejected.
        let unsigned_script = PushDrop::new(&w, None)
            .lock(
                fields,
                Protocol {
                    security_level: UMP_PROTOCOL_SECURITY_LEVEL,
                    protocol: UMP_PROTOCOL_NAME.to_string(),
                },
                "test-key-id",
                Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                false,
                false,
                LockPosition::Before,
            )
            .await
            .unwrap();
        assert!(
            decode_authenticated_ump_script(&unsigned_script.to_binary(), None).is_err(),
            "unsigned PushDrop UMP script must be rejected"
        );
    }

    #[test]
    fn test_decode_ump_rejects_oom_and_downgrade_kdf_params() {
        let mut fields: Vec<Vec<u8>> = (0..11).map(|i| vec![i as u8; 16]).collect();
        fields.push(vec![UMP_VERSION_V3]);
        fields.push(KDF_ALGORITHM_ARGON2ID.as_bytes().to_vec());
        fields.push(
            br#"{"iterations":7,"memoryKiB":10000000,"parallelism":1,"hashLength":32}"#.to_vec(),
        );
        assert!(
            decode_ump_token_fields(&fields).is_err(),
            "10 GiB Argon2id memoryKiB must be rejected"
        );

        fields[13] =
            br#"{"iterations":0,"memoryKiB":65536,"parallelism":1,"hashLength":32}"#.to_vec();
        assert!(
            decode_ump_token_fields(&fields).is_err(),
            "iterations=0 downgrade must be rejected"
        );

        fields[13] = b"not valid json".to_vec();
        assert!(
            decode_ump_token_fields(&fields).is_err(),
            "malformed v3 KDF JSON must fail closed rather than downgrade to PBKDF2"
        );
    }

    #[test]
    fn test_constants() {
        assert_eq!(UMP_BASKET, "admin user management token");
        assert_eq!(UMP_PROTOCOL_SECURITY_LEVEL, 2);
        assert_eq!(UMP_PROTOCOL_NAME, "admin user management token");
    }

    #[test]
    fn test_v3_ump_token_argon2id_roundtrip_ts_params() {
        use super::super::cwi_logic::{
            derive_root_primary_key, derive_root_privileged_key, unwrap_key_with_privileged_key,
        };

        // TS-matching Argon2id defaults (7 iters, 128 MiB, parallelism 1, 32-byte key).
        let kdf = PasswordKdf::argon2id_default();
        assert_eq!(kdf.algorithm, KDF_ALGORITHM_ARGON2ID);
        assert_eq!(kdf.iterations, ARGON2ID_DEFAULT_ITERATIONS);
        assert_eq!(kdf.memory_kib, Some(ARGON2ID_DEFAULT_MEMORY_KIB));
        assert_eq!(kdf.parallelism, Some(ARGON2ID_DEFAULT_PARALLELISM));
        assert_eq!(kdf.hash_length, Some(ARGON2ID_DEFAULT_HASH_LENGTH));

        let presentation_key = vec![0x5Au8; 32];
        let password = b"correct horse battery staple";

        // Mint a v3 token and confirm it carries Argon2id metadata.
        let token = build_new_user_ump_token(&presentation_key, password, &kdf)
            .expect("build_new_user_ump_token should succeed");
        assert_eq!(token.ump_version, Some(UMP_VERSION_V3));
        assert_eq!(
            token.password_kdf.as_ref().unwrap().algorithm,
            KDF_ALGORITHM_ARGON2ID
        );

        // v3 KDF metadata round-trips through the on-chain field encoding.
        let fields = encode_ump_token_fields(&token);
        // 11 core fields + version + algorithm + params (no profiles) = 14.
        assert_eq!(
            fields.len(),
            14,
            "v3 token without profiles must encode 14 fields"
        );
        let decoded = decode_ump_token_fields(&fields).expect("decode v3 token");
        assert_eq!(decoded.ump_version, Some(UMP_VERSION_V3));
        let decoded_kdf = decoded
            .password_kdf
            .expect("decoded token must carry KDF metadata");
        assert_eq!(
            decoded_kdf, kdf,
            "Argon2id KDF metadata must round-trip exactly"
        );

        // The kdfParams JSON field is byte-identical to TS `JSON.stringify`.
        assert_eq!(
            String::from_utf8(fields[13].clone()).unwrap(),
            "{\"iterations\":7,\"memoryKiB\":131072,\"parallelism\":1,\"hashLength\":32}"
        );

        // The root primary & privileged keys recover via presentation key + password
        // through the Argon2id KDF path, and presentation_key_encrypted unwraps via BRC-2.
        let root = derive_root_primary_key(&token, &presentation_key, password)
            .expect("root must recover with presentation key + password");
        assert_eq!(root.len(), 32);
        let priv_key = derive_root_privileged_key(&token, &root, password)
            .expect("privileged key must recover with root + password");
        assert_eq!(priv_key.len(), 32);
        let unwrapped_pres =
            unwrap_key_with_privileged_key(&priv_key, &token.presentation_key_encrypted)
                .expect("BRC-2 admin key wrapping unwrap must recover presentation key");
        assert_eq!(unwrapped_pres, presentation_key);
    }
}

//! Discovery methods for identity certificate lookup via overlay network.
//!
//! Implements `discover_by_identity_key` and `discover_by_attributes` with
//! 2-minute caching of both trust settings and overlay query results.
//! Ported from:
//!   - wallet-toolbox/src/Wallet.ts (lines 637-733)
//!   - wallet-toolbox/src/utility/identityUtils.ts

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use indexmap::IndexMap;

use bsv::auth::certificates::certificate::AuthCertificate;
use bsv::auth::certificates::verifiable::VerifiableCertificate;
use bsv::primitives::public_key::PublicKey;
use bsv::services::overlay_tools::{LookupAnswer, LookupQuestion, LookupResolver};
use bsv::transaction::beef::Beef;
use bsv::transaction::chain_tracker::ChainTracker;
use bsv::wallet::interfaces::{
    Certificate as SdkCertificate, DiscoverByAttributesArgs, DiscoverByIdentityKeyArgs,
    DiscoverCertificatesResult, IdentityCertificate, IdentityCertifier,
};
use bsv::wallet::proto_wallet::ProtoWallet;

use crate::error::WalletError;
use crate::wallet::settings::{TrustSettings, TrustedCertifier, WalletSettingsManager};

/// Cache TTL: 2 minutes (matching TS Wallet TTL_MS = 2 * 60 * 1000).
const CACHE_TTL: Duration = Duration::from_secs(120);

/// Maximum number of entries retained in the overlay query cache (F-05).
const MAX_QUERY_CACHE_ENTRIES: usize = 32;

// ---------------------------------------------------------------------------
// OverlayCache -- per-query and trust settings cache
// ---------------------------------------------------------------------------

/// Cache for overlay discovery queries and trust settings.
///
/// Both the trust settings and individual query results are cached with
/// a 2-minute TTL to avoid redundant overlay network calls.
pub struct OverlayCache {
    trust_settings_cache: tokio::sync::Mutex<Option<CacheEntry<TrustSettings>>>,
    query_cache: tokio::sync::Mutex<HashMap<String, CacheEntry<Vec<VerifiableCertificate>>>>,
}

/// A cached value with an expiration timestamp.
struct CacheEntry<T> {
    value: T,
    expires_at: Instant,
}

impl Default for OverlayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl OverlayCache {
    /// Create a new empty OverlayCache.
    pub fn new() -> Self {
        OverlayCache {
            trust_settings_cache: tokio::sync::Mutex::new(None),
            query_cache: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Clear all cached trust settings and overlay query results (F-21, F-12).
    pub async fn clear(&self) {
        *self.trust_settings_cache.lock().await = None;
        let mut cache = self.query_cache.lock().await;
        cache.clear();
        cache.shrink_to(0);
    }
}

// ---------------------------------------------------------------------------
// discover_by_identity_key
// ---------------------------------------------------------------------------

/// Discover certificates for a specific identity key via overlay lookup.
///
/// Enforces:
/// 1. Optional SPV BEEF verification against `chain_tracker` when provided.
/// 2. Verify-before-decrypt order on every returned certificate.
/// 3. Subject re-binding (`cert.subject == args.identity_key`).
/// 4. Per-subject certifier trust deduplication & threshold filtering.
/// 5. Offset/limit pagination preserving full `total_certificates`.
/// 6. Bounded query cache without caching transient lookup errors.
pub async fn discover_by_identity_key(
    settings_manager: &WalletSettingsManager,
    lookup_resolver: &LookupResolver,
    cache: &OverlayCache,
    args: &DiscoverByIdentityKeyArgs,
) -> Result<DiscoverCertificatesResult, WalletError> {
    discover_by_identity_key_with_tracker(settings_manager, lookup_resolver, cache, args, None)
        .await
}

/// Variant of [`discover_by_identity_key`] accepting an optional [`ChainTracker`]
/// for on-chain SPV verification of overlay BEEF proofs (F-05).
pub async fn discover_by_identity_key_with_tracker(
    settings_manager: &WalletSettingsManager,
    lookup_resolver: &LookupResolver,
    cache: &OverlayCache,
    args: &DiscoverByIdentityKeyArgs,
    chain_tracker: Option<&dyn ChainTracker>,
) -> Result<DiscoverCertificatesResult, WalletError> {
    let trust_settings = get_trust_settings(settings_manager, cache).await?;
    let certifiers = sorted_certifier_keys(&trust_settings);
    let target_identity_key = args.identity_key.to_der_hex();

    // Build cache key
    let cache_key = serde_json::json!({
        "fn": "discoverByIdentityKey",
        "identityKey": target_identity_key,
        "certifiers": certifiers,
    })
    .to_string();

    // Check query cache; do NOT cache transient overlay lookup failures (F-05).
    let cached_certs = get_cached_query(cache, &cache_key).await;
    let certs = match cached_certs {
        Some(c) => c,
        None => {
            let query = serde_json::json!({
                "identityKey": target_identity_key,
                "certifiers": certifiers,
            });
            let certs = query_overlay(query, lookup_resolver, chain_tracker).await?;
            set_cached_query(cache, &cache_key, certs.clone()).await;
            certs
        }
    };

    // F-05: Re-bind returned certificates strictly to the requested subject.
    let bound: Vec<VerifiableCertificate> =
        filter_certificates_by_identity_key(&certs, &target_identity_key);

    if bound.is_empty() {
        return Ok(DiscoverCertificatesResult {
            total_certificates: 0,
            certificates: vec![],
        });
    }

    Ok(transform_verifiable_certificates_with_trust_paged(
        &trust_settings,
        &bound,
        args.offset,
        args.limit,
    ))
}

// ---------------------------------------------------------------------------
// discover_by_attributes
// ---------------------------------------------------------------------------

/// Discover certificates matching specific attributes via overlay lookup.
///
/// Enforces SPV verification (when a chain tracker is supplied), verify-before-decrypt,
/// decrypted-attribute re-binding (including `"any"` wildcard), trust threshold with
/// per-subject certifier deduplication, and `offset`/`limit` pagination.
pub async fn discover_by_attributes(
    settings_manager: &WalletSettingsManager,
    lookup_resolver: &LookupResolver,
    cache: &OverlayCache,
    args: &DiscoverByAttributesArgs,
) -> Result<DiscoverCertificatesResult, WalletError> {
    discover_by_attributes_with_tracker(settings_manager, lookup_resolver, cache, args, None).await
}

/// Variant of [`discover_by_attributes`] accepting an optional [`ChainTracker`]
/// for on-chain SPV verification of overlay BEEF proofs (F-05).
pub async fn discover_by_attributes_with_tracker(
    settings_manager: &WalletSettingsManager,
    lookup_resolver: &LookupResolver,
    cache: &OverlayCache,
    args: &DiscoverByAttributesArgs,
    chain_tracker: Option<&dyn ChainTracker>,
) -> Result<DiscoverCertificatesResult, WalletError> {
    let trust_settings = get_trust_settings(settings_manager, cache).await?;
    let certifiers = sorted_certifier_keys(&trust_settings);

    // Normalize attributes for stable cache key (sorted keys)
    let mut sorted_attrs: Vec<(&String, &String)> = args.attributes.iter().collect();
    sorted_attrs.sort_by_key(|(k, _)| k.as_str());
    let attributes_key: serde_json::Value = serde_json::json!(sorted_attrs
        .iter()
        .map(|(k, v)| ((*k).clone(), (*v).clone()))
        .collect::<IndexMap<String, String>>());

    // Build cache key
    let cache_key = serde_json::json!({
        "fn": "discoverByAttributes",
        "attributes": attributes_key,
        "certifiers": certifiers,
    })
    .to_string();

    // Check query cache; do NOT cache transient overlay lookup failures (F-05).
    let cached_certs = get_cached_query(cache, &cache_key).await;
    let certs = match cached_certs {
        Some(c) => c,
        None => {
            let query = serde_json::json!({
                "attributes": &args.attributes,
                "certifiers": certifiers,
            });
            let certs = query_overlay(query, lookup_resolver, chain_tracker).await?;
            set_cached_query(cache, &cache_key, certs.clone()).await;
            certs
        }
    };

    // F-05: Re-bind returned certificates strictly to the requested attributes.
    let bound = filter_certificates_by_attributes(&certs, &args.attributes);

    if bound.is_empty() {
        return Ok(DiscoverCertificatesResult {
            total_certificates: 0,
            certificates: vec![],
        });
    }

    Ok(transform_verifiable_certificates_with_trust_paged(
        &trust_settings,
        &bound,
        args.offset,
        args.limit,
    ))
}

// ---------------------------------------------------------------------------
// Query re-binding filters (F-05)
// ---------------------------------------------------------------------------

/// Filter certificates to only those whose subject matches `target_identity_key`.
pub fn filter_certificates_by_identity_key(
    certificates: &[VerifiableCertificate],
    target_identity_key: &str,
) -> Vec<VerifiableCertificate> {
    certificates
        .iter()
        .filter(|cert| {
            cert.certificate
                .subject
                .to_der_hex()
                .eq_ignore_ascii_case(target_identity_key)
        })
        .cloned()
        .collect()
}

/// Filter certificates to only those whose decrypted fields satisfy every requested
/// attribute criterion. Supports the `"any"` wildcard (matches if any decrypted
/// field value contains the query value, case-insensitively) and exact/substring
/// matching on named attribute keys (case-insensitive, matching `ls_identity`).
pub fn filter_certificates_by_attributes(
    certificates: &[VerifiableCertificate],
    attributes: &IndexMap<String, String>,
) -> Vec<VerifiableCertificate> {
    if attributes.is_empty() {
        return certificates.to_vec();
    }

    certificates
        .iter()
        .filter(|cert| {
            let Some(ref decrypted) = cert.decrypted_fields else {
                return false;
            };
            attributes.iter().all(|(key, expected)| {
                let expected_lower = expected.to_lowercase();
                if key == "any" {
                    decrypted
                        .values()
                        .any(|val| val.to_lowercase().contains(&expected_lower))
                } else {
                    decrypted
                        .get(key)
                        .map(|val| val.to_lowercase().contains(&expected_lower))
                        .unwrap_or(false)
                }
            })
        })
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// query_overlay -- port of identityUtils.ts queryOverlay
// ---------------------------------------------------------------------------

/// Query the overlay network for identity certificates.
///
/// Sends a lookup query to the `ls_identity` service and parses the
/// returned UTXOs into VerifiableCertificates by decoding PushDrop
/// outputs, verifying signatures, and decrypting with an "anyone" ProtoWallet.
async fn query_overlay(
    query: serde_json::Value,
    resolver: &LookupResolver,
    chain_tracker: Option<&dyn ChainTracker>,
) -> Result<Vec<VerifiableCertificate>, WalletError> {
    let question = LookupQuestion {
        service: "ls_identity".to_string(),
        query,
    };

    let answer = resolver
        .query(&question, None)
        .await
        .map_err(|e| WalletError::Internal(format!("Overlay lookup failed: {e}")))?;

    parse_results_with_tracker(answer, chain_tracker).await
}

/// Parse overlay lookup results into verified, decrypted [`VerifiableCertificate`]s.
///
/// For each output in the lookup answer:
/// 1. Parse BEEF and verify SPV Merkle roots against `chain_tracker` (if provided)
/// 2. Decode the PushDrop output script and certificate JSON
/// 3. Verify the certificate signature BEFORE decrypting any fields (F-05 / TS #527)
/// 4. Decrypt publicly revealed fields using an "anyone" ProtoWallet
///
/// Invalid individual outputs are skipped (matching TS behavior).
pub async fn parse_results_with_tracker(
    answer: LookupAnswer,
    chain_tracker: Option<&dyn ChainTracker>,
) -> Result<Vec<VerifiableCertificate>, WalletError> {
    let outputs = match answer {
        LookupAnswer::OutputList { outputs } => outputs,
        _ => return Ok(vec![]),
    };

    // Create an "anyone" ProtoWallet for verification & decryption (matches TS: new ProtoWallet('anyone'))
    let anyone_key =
        bsv::primitives::private_key::PrivateKey::from_hex("01").unwrap_or_else(|_| {
            bsv::primitives::private_key::PrivateKey::from_hex(
                "0000000000000000000000000000000000000000000000000000000000000001",
            )
            .expect("valid private key")
        });
    let anyone_wallet = ProtoWallet::new(anyone_key);

    let mut parsed = Vec::new();

    for output in &outputs {
        if let Ok(cert) = parse_single_output(output, &anyone_wallet, chain_tracker).await {
            parsed.push(cert);
        }
    }

    Ok(parsed)
}

/// Parse, SPV-verify, signature-verify, and decrypt a single overlay output.
async fn parse_single_output(
    output: &bsv::services::overlay_tools::LookupOutputEntry,
    anyone_wallet: &ProtoWallet,
    chain_tracker: Option<&dyn ChainTracker>,
) -> Result<VerifiableCertificate, WalletError> {
    // Parse BEEF
    let beef = Beef::from_binary(&mut std::io::Cursor::new(&output.beef))
        .map_err(|e| WalletError::Internal(format!("Failed to parse BEEF: {e}")))?;

    // F-05: On-chain SPV verification when a ChainTracker is available.
    if let Some(tracker) = chain_tracker {
        let vr = beef.verify_valid(false).map_err(|e| {
            WalletError::Internal(format!("Overlay BEEF SPV validation failed: {e}"))
        })?;
        if !vr.valid || vr.roots.is_empty() {
            return Err(WalletError::Internal(
                "Overlay BEEF failed structural SPV verification".to_string(),
            ));
        }
        for (height, root) in &vr.roots {
            let valid_root = tracker
                .is_valid_root_for_height(root, *height)
                .await
                .map_err(|e| {
                    WalletError::Internal(format!("Overlay ChainTracker check failed: {e}"))
                })?;
            if !valid_root {
                return Err(WalletError::Internal(format!(
                    "Overlay BEEF merkle root {root} invalid at height {height}"
                )));
            }
        }
    }

    let tx = beef
        .into_transaction()
        .map_err(|e| WalletError::Internal(format!("Failed to get transaction from BEEF: {e}")))?;

    // Get the output at the specified index
    let tx_output = tx
        .outputs
        .get(output.output_index as usize)
        .ok_or_else(|| {
            WalletError::Internal(format!("Output index {} out of range", output.output_index))
        })?;

    // Decode PushDrop fields from the locking script
    let push_drop = bsv::script::templates::push_drop::decode(&tx_output.locking_script)
        .map_err(|e| WalletError::Internal(format!("PushDrop decode failed: {e}")))?;
    let fields = push_drop.fields;

    if fields.is_empty() {
        return Err(WalletError::Internal(
            "No PushDrop fields found in locking script".to_string(),
        ));
    }

    // Parse JSON certificate from the first field
    let cert_json = String::from_utf8(fields[0].clone())
        .map_err(|e| WalletError::Internal(format!("Invalid UTF-8 in certificate field: {e}")))?;

    let cert_data: serde_json::Value = serde_json::from_str(&cert_json)
        .map_err(|e| WalletError::Internal(format!("Invalid JSON in certificate: {e}")))?;

    // Build the SDK Certificate from parsed JSON
    let cert_type_str = cert_data
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| WalletError::Internal("Missing certificate type".to_string()))?;
    let serial_str = cert_data
        .get("serialNumber")
        .and_then(|v| v.as_str())
        .ok_or_else(|| WalletError::Internal("Missing certificate serialNumber".to_string()))?;
    let subject_str = cert_data
        .get("subject")
        .and_then(|v| v.as_str())
        .ok_or_else(|| WalletError::Internal("Missing certificate subject".to_string()))?;
    let certifier_str = cert_data
        .get("certifier")
        .and_then(|v| v.as_str())
        .ok_or_else(|| WalletError::Internal("Missing certificate certifier".to_string()))?;
    let revocation_str = cert_data
        .get("revocationOutpoint")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let fields: Option<IndexMap<String, String>> = cert_data
        .get("fields")
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let keyring: IndexMap<String, String> = cert_data
        .get("keyring")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let signature_hex = cert_data
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or_else(|| WalletError::Internal("Missing certificate signature".to_string()))?;
    let signature = crate::wallet::certificates::hex_decode_bytes_strict(signature_hex)?;

    // Parse cert_type and serial_number strictly as 32-byte base64 values
    let cert_type_bytes = base64_decode_exact_32(cert_type_str, "type")?;
    let serial_bytes = base64_decode_exact_32(serial_str, "serialNumber")?;

    let subject = PublicKey::from_string(subject_str)
        .map_err(|e| WalletError::Internal(format!("Invalid subject key: {e}")))?;
    let certifier = PublicKey::from_string(certifier_str)
        .map_err(|e| WalletError::Internal(format!("Invalid certifier key: {e}")))?;

    let sdk_cert = SdkCertificate {
        cert_type: bsv::wallet::interfaces::CertificateType(cert_type_bytes),
        serial_number: bsv::wallet::interfaces::SerialNumber(serial_bytes),
        subject,
        certifier,
        revocation_outpoint: revocation_str,
        fields,
        signature: Some(signature),
    };

    // Build VerifiableCertificate
    let mut verifiable = VerifiableCertificate::new(sdk_cert, keyring);

    // F-05 / TS #527: Verify the certificate signature BEFORE calling decrypt_fields
    // so unverified ciphertexts from spoofed certificates are never passed to wallet
    // decryption primitives.
    let sig_valid = AuthCertificate::verify(&verifiable.certificate, anyone_wallet)
        .await
        .map_err(|e| WalletError::Internal(format!("Certificate verification failed: {e}")))?;

    if !sig_valid {
        return Err(WalletError::Internal(
            "Certificate signature invalid".to_string(),
        ));
    }

    // Decrypt publicly revealed fields using "anyone" wallet
    let decrypted = verifiable
        .decrypt_fields(anyone_wallet)
        .await
        .map_err(|e| WalletError::Internal(format!("Field decryption failed: {e}")))?;
    verifiable.decrypted_fields = Some(decrypted);

    Ok(verifiable)
}

// ---------------------------------------------------------------------------
// transform_verifiable_certificates_with_trust
// ---------------------------------------------------------------------------

/// Clamp a certifier description to the BRC-100 valid length range of 5..=50 bytes.
fn clamp_certifier_description(desc: &str) -> String {
    let trimmed = desc.trim();
    if trimmed.len() < 5 {
        return "Trusted certifier".to_string();
    }
    if trimmed.len() <= 50 {
        return trimmed.to_string();
    }
    let mut end = 50;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

/// Transform verified certificates with trust settings, deduplicating certifier
/// trust per subject and applying optional `offset`/`limit` pagination (F-05).
pub fn transform_verifiable_certificates_with_trust_paged(
    trust_settings: &TrustSettings,
    certificates: &[VerifiableCertificate],
    offset: Option<u32>,
    limit: Option<u32>,
) -> DiscoverCertificatesResult {
    // Group certificates by subject while accumulating trust (deduplicated per certifier).
    let mut identity_groups: HashMap<String, IdentityGroup> = HashMap::new();
    let mut certifier_cache: HashMap<String, &TrustedCertifier> = HashMap::new();

    for cert in certificates {
        let subject = cert.certificate.subject.to_der_hex();
        let certifier = cert.certificate.certifier.to_der_hex();

        // Lookup certifier in trust settings (skip if not trusted)
        if !certifier_cache.contains_key(&certifier) {
            if let Some(found) = trust_settings
                .trusted_certifiers
                .iter()
                .find(|c| c.identity_key.eq_ignore_ascii_case(&certifier))
            {
                certifier_cache.insert(certifier.clone(), found);
            } else {
                continue; // Skip untrusted certifier
            }
        }

        let trusted = certifier_cache[&certifier];

        // Build IdentityCertifier for the output (description clamped to 5..=50 bytes)
        let certifier_info = IdentityCertifier {
            name: trusted.name.clone(),
            icon_url: trusted.icon_url.clone().unwrap_or_default(),
            description: clamp_certifier_description(&trusted.description),
            trust: trusted.trust.min(u8::MAX as u32) as u8,
        };

        // Build IdentityCertificate
        let identity_cert = IdentityCertificate {
            certificate: cert.certificate.clone(),
            certifier_info,
            publicly_revealed_keyring: cert.keyring.clone(),
            decrypted_fields: cert.decrypted_fields.clone().unwrap_or_default(),
        };

        let group = identity_groups
            .entry(subject)
            .or_insert_with(|| IdentityGroup {
                total_trust: 0,
                seen_certifiers: HashSet::new(),
                members: vec![],
            });
        // Prevent a single certifier from inflating total_trust above threshold
        // by issuing multiple certificates for the same subject.
        if group.seen_certifiers.insert(certifier) {
            group.total_trust = group.total_trust.saturating_add(trusted.trust);
        }
        group.members.push(identity_cert);
    }

    // Filter groups below trust threshold and flatten
    let mut final_results: Vec<IdentityCertificate> = Vec::new();
    for group in identity_groups.values() {
        if group.total_trust >= trust_settings.trust_level {
            final_results.extend(group.members.clone());
        }
    }

    // Sort deterministically by certifier trust descending, then serial number
    final_results.sort_by(|a, b| {
        b.certifier_info
            .trust
            .cmp(&a.certifier_info.trust)
            .then_with(|| {
                a.certificate
                    .serial_number
                    .0
                    .cmp(&b.certificate.serial_number.0)
            })
    });

    let total_certificates = final_results.len() as u32;

    // F-05: Apply offset/limit pagination while preserving total_certificates.
    let start = offset.unwrap_or(0) as usize;
    let paged = if start >= final_results.len() {
        vec![]
    } else {
        let slice = &final_results[start..];
        match limit {
            Some(lim) => slice.iter().take(lim as usize).cloned().collect(),
            None => slice.to_vec(),
        }
    };

    DiscoverCertificatesResult {
        total_certificates,
        certificates: paged,
    }
}

/// Transform verified certificates with trust settings (unpaginated convenience wrapper).
pub fn transform_verifiable_certificates_with_trust(
    trust_settings: &TrustSettings,
    certificates: &[VerifiableCertificate],
) -> DiscoverCertificatesResult {
    transform_verifiable_certificates_with_trust_paged(trust_settings, certificates, None, None)
}

/// Helper struct for grouping certificates by subject.
struct IdentityGroup {
    total_trust: u32,
    seen_certifiers: HashSet<String>,
    members: Vec<IdentityCertificate>,
}

// ---------------------------------------------------------------------------
// Cache helpers
// ---------------------------------------------------------------------------

/// Get trust settings from cache or settings manager.
async fn get_trust_settings(
    settings_manager: &WalletSettingsManager,
    cache: &OverlayCache,
) -> Result<TrustSettings, WalletError> {
    let mut ts_cache = cache.trust_settings_cache.lock().await;
    if let Some(ref entry) = *ts_cache {
        if entry.expires_at > Instant::now() {
            return Ok(entry.value.clone());
        }
    }

    let settings = settings_manager.get().await?;
    let trust = settings.trust_settings;
    *ts_cache = Some(CacheEntry {
        value: trust.clone(),
        expires_at: Instant::now() + CACHE_TTL,
    });
    Ok(trust)
}

/// Extract sorted certifier identity keys from trust settings.
fn sorted_certifier_keys(trust_settings: &TrustSettings) -> Vec<String> {
    let mut keys: Vec<String> = trust_settings
        .trusted_certifiers
        .iter()
        .map(|c| c.identity_key.clone())
        .collect();
    keys.sort();
    keys
}

/// Get a cached query result if fresh.
async fn get_cached_query(cache: &OverlayCache, key: &str) -> Option<Vec<VerifiableCertificate>> {
    let mut qc = cache.query_cache.lock().await;
    let now = Instant::now();
    if let Some(entry) = qc.get(key) {
        if entry.expires_at > now {
            return Some(entry.value.clone());
        }
    }
    qc.remove(key);
    None
}

/// Store a query result in the bounded cache (max `MAX_QUERY_CACHE_ENTRIES`).
async fn set_cached_query(cache: &OverlayCache, key: &str, value: Vec<VerifiableCertificate>) {
    let mut qc = cache.query_cache.lock().await;
    let now = Instant::now();

    // Evict expired entries first.
    qc.retain(|_, entry| entry.expires_at > now);

    // If still at capacity and inserting a new key, evict the soonest-expiring entry.
    if !qc.contains_key(key) && qc.len() >= MAX_QUERY_CACHE_ENTRIES {
        if let Some(oldest_key) = qc
            .iter()
            .min_by_key(|(_, entry)| entry.expires_at)
            .map(|(k, _)| k.clone())
        {
            qc.remove(&oldest_key);
        }
    }

    qc.insert(
        key.to_string(),
        CacheEntry {
            value,
            expires_at: now + CACHE_TTL,
        },
    );
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

/// Strictly decode a base64 string into an exact 32-byte array.
fn base64_decode_exact_32(s: &str, field: &str) -> Result<[u8; 32], WalletError> {
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| WalletError::Internal(format!("Invalid base64 for {field}: {e}")))?;
    decoded.try_into().map_err(|v: Vec<u8>| {
        WalletError::Internal(format!(
            "Invalid {field} length: expected 32 bytes, got {}",
            v.len()
        ))
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_overlay_cache_new() {
        let cache = OverlayCache::new();
        drop(cache);
    }

    #[test]
    fn test_sorted_certifier_keys() {
        let trust = TrustSettings {
            trust_level: 2,
            trusted_certifiers: vec![
                TrustedCertifier {
                    name: "B".to_string(),
                    description: "Trusted B".to_string(),
                    identity_key: "bbb".to_string(),
                    trust: 3,
                    icon_url: None,
                    base_url: None,
                },
                TrustedCertifier {
                    name: "A".to_string(),
                    description: "Trusted A".to_string(),
                    identity_key: "aaa".to_string(),
                    trust: 4,
                    icon_url: None,
                    base_url: None,
                },
            ],
        };
        let keys = sorted_certifier_keys(&trust);
        assert_eq!(keys, vec!["aaa".to_string(), "bbb".to_string()]);
    }

    #[test]
    fn test_base64_decode_exact_32() {
        let arr = base64_decode_exact_32(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "serialNumber",
        )
        .unwrap();
        assert_eq!(arr, [0u8; 32]);
        assert!(base64_decode_exact_32("AAAA", "serialNumber").is_err());
    }

    #[test]
    fn test_clamp_certifier_description() {
        assert_eq!(clamp_certifier_description("hi"), "Trusted certifier");
        let long = "a".repeat(80);
        assert_eq!(clamp_certifier_description(&long).len(), 50);
    }

    #[test]
    fn test_transform_empty_certificates() {
        let trust = TrustSettings {
            trust_level: 2,
            trusted_certifiers: vec![],
        };
        let result = transform_verifiable_certificates_with_trust(&trust, &[]);
        assert_eq!(result.total_certificates, 0);
        assert!(result.certificates.is_empty());
    }
}

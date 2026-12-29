//! Permission checking functions for wallet operations.
//!
//! Each `ensure_*` function enforces strict fail-closed resolution:
//! 1. Strict BRC-73 originator validation (`prepare_originator`)
//! 2. Admin bypass (strict canonical domain equality)
//! 3. Admin-reserved and P-module (`p `) namespace checks BEFORE security-level-0
//!    or config-flag bypasses (fail-closed on unregistered `"p "` schemes)
//! 4. Config flag check
//! 5. Cache check (manifest cache bounded by token expiry; no ephemeral/deny caching)
//! 6. Deduplication (Drop-safe RAII handle)
//! 7. Authenticated token lookup via `token_crud::lookup_permission_tokens`
//! 8. Callback invocation (only if `seek_permission` is true)

use std::time::Duration;

use chrono::Utc;

use super::cache::{
    wait_for_deduplicated_outcome, DeduplicateResult, DeduplicatedOutcome, PermissionCache,
    MANIFEST_CACHE_TTL,
};
use super::callbacks::fire_permission_callback;
use super::config::PermissionsManagerConfig;
use super::originator::prepare_originator;
use super::p_module::{detect_p_module_scheme, is_p_module_name};
use super::token_crud::{
    lookup_permission_tokens, query_spent_since_excluding, TokenLookupFilters, MAX_SATOSHIS,
};
use super::types::{PermissionRequest, PermissionResponse, PermissionType};
use super::WalletPermissionsManager;

// ---------------------------------------------------------------------------
// Config check helper
// ---------------------------------------------------------------------------

/// Determine if a config flag requires a check for the given usage type.
fn config_requires_protocol_check(config: &PermissionsManagerConfig, usage_type: &str) -> bool {
    match usage_type {
        "signing" => config.require_protocol_permission_for_signing,
        "encrypting" => config.require_protocol_permission_for_encrypting,
        "hmac" => config.require_protocol_permission_for_hmac,
        "publicKey" => config.require_protocol_permission_for_public_key,
        "signatureVerification" => config.require_protocol_permission_for_signature_verification,
        "hmacVerification" => config.require_protocol_permission_for_hmac_verification,
        "decryption" => config.require_protocol_permission_for_decryption,
        "keyLinkage" => config.require_protocol_permission_for_key_linkage,
        _ => true, // Default: require check
    }
}

// ---------------------------------------------------------------------------
// Admin protocol/basket/label detection
// ---------------------------------------------------------------------------

/// Check if a protocol is admin-reserved.
pub(crate) fn is_admin_protocol(protocol: &str) -> bool {
    protocol.starts_with("admin")
}

/// Check if a basket name is admin-reserved.
///
/// `default` is the wallet's change basket, `admin*` are internal permission /
/// admin baskets, and `specOp*` are reserved special-operation baskets.
pub(crate) fn is_admin_basket(basket: &str) -> bool {
    basket == "default" || basket.starts_with("admin") || basket.starts_with("specOp")
}

/// Check if a label is admin-reserved.
///
/// `admin*` is reserved for internal wallet/manager labels and `p ` is reserved
/// for P-module gated labels.
pub(crate) fn is_admin_label(label: &str) -> bool {
    label.starts_with("admin") || label.starts_with("p ")
}

/// Compute a cache TTL bounded by `MANIFEST_CACHE_TTL` and the token's expiry
/// timestamp (if non-zero). Returns `None` if the token is already expired.
fn compute_bounded_cache_ttl(expiry: Option<u64>) -> Option<Duration> {
    match expiry {
        None | Some(0) => Some(MANIFEST_CACHE_TTL),
        Some(exp) => {
            let now = Utc::now().timestamp().max(0) as u64;
            let remaining = exp.checked_sub(now)?;
            if remaining == 0 {
                return None;
            }
            Some(Duration::from_secs(remaining).min(MANIFEST_CACHE_TTL))
        }
    }
}

/// Invoke a registered P-module's `on_request` hook for a `"p <scheme>"` name.
///
/// Fails closed if the `"p "` name has no valid scheme token, if no module is
/// registered for that scheme, or if the module denies or errors.
async fn invoke_p_module_request(
    mgr: &WalletPermissionsManager,
    name: &str,
    request: &PermissionRequest,
    normalized_originator: &str,
) -> Result<(), bsv::wallet::error::WalletError> {
    let scheme_id = detect_p_module_scheme(name).ok_or_else(|| {
        bsv::wallet::error::WalletError::InvalidParameter(format!(
            "Malformed P-module identifier \"{name}\": missing scheme ID."
        ))
    })?;

    let module = mgr.get_permission_module(scheme_id).ok_or_else(|| {
        bsv::wallet::error::WalletError::NotImplemented(format!(
            "No permissions module registered for scheme \"{scheme_id}\"."
        ))
    })?;

    match module.on_request(request, normalized_originator).await {
        Ok(PermissionResponse::Grant { .. } | PermissionResponse::EphemeralGrant) => Ok(()),
        Ok(PermissionResponse::Deny { reason }) => {
            Err(bsv::wallet::error::WalletError::NotImplemented(reason))
        }
        Err(e) => Err(bsv::wallet::error::WalletError::NotImplemented(format!(
            "P-module \"{scheme_id}\" rejected request: {e}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Helper: resolve permission via cache + token + callback flow
// ---------------------------------------------------------------------------

/// Core resolution flow shared by DPACP, DBAP, and DCAP checks.
///
/// - Never caches `EphemeralGrant` or `Deny`.
/// - Caps cache TTL to `min(MANIFEST_CACHE_TTL, token.expiry - now)`.
/// - Propagates on-chain token mint failures instead of silently granting.
/// - Respects `seek_permission = false` (denies without invoking callbacks).
/// - Uses RAII `ActiveRequestHandle` so cancellations/panics wake waiters.
#[allow(clippy::too_many_arguments)]
async fn resolve_permission(
    mgr: &WalletPermissionsManager,
    cache_key: &str,
    permission_type: PermissionType,
    normalized_originator: &str,
    filters: &TokenLookupFilters,
    request: &PermissionRequest,
    denial_msg: &str,
    seek_permission: bool,
) -> Result<(), bsv::wallet::error::WalletError> {
    let perm_cache = mgr.cache();

    // Steps 1-3 repeat if a coalesced leader resolves with a single-use
    // `EphemeralGrant`: waiters MUST NOT inherit the leader's one-time grant
    // and instead re-enter the queue to prompt independently.
    let handle = loop {
        // Step 1: Manifest cache check (only positive grants are cached).
        if let Some(true) = perm_cache.check_cache(cache_key).await {
            return Ok(());
        }

        // Step 2: Recent grant check (for persistent grants only).
        if perm_cache.is_recent_grant(cache_key).await {
            return Ok(());
        }

        // Step 3: Deduplication (race-free wait + Drop-safe leader handle).
        match perm_cache.try_deduplicate(cache_key).await {
            DeduplicateResult::Wait(notify, result_holder) => {
                match wait_for_deduplicated_outcome(notify, result_holder).await {
                    DeduplicatedOutcome::Resolved(Ok(true)) => return Ok(()),
                    DeduplicatedOutcome::Resolved(Ok(false)) => {
                        return Err(bsv::wallet::error::WalletError::NotImplemented(
                            denial_msg.to_string(),
                        ))
                    }
                    DeduplicatedOutcome::Resolved(Err(e)) => {
                        return Err(bsv::wallet::error::WalletError::NotImplemented(e))
                    }
                    DeduplicatedOutcome::EphemeralRetry => {
                        // Leader received a single-use ephemeral grant; re-check
                        // and acquire our own leader handle to prompt independently.
                        continue;
                    }
                }
            }
            DeduplicateResult::Proceed(h) => break h,
        }
    };

    // Step 4: Cryptographically authenticated on-chain token lookup.
    let tokens = lookup_permission_tokens(
        mgr.inner().as_ref(),
        permission_type,
        normalized_originator,
        &mgr.admin_originator(),
        filters,
    )
    .await;

    match tokens {
        Ok(ref t) if !t.is_empty() => {
            // Compute the longest valid bounded TTL across matching tokens.
            let best_ttl = t
                .iter()
                .filter_map(|tok| compute_bounded_cache_ttl(tok.expiry))
                .max();
            if let Some(ttl) = best_ttl {
                perm_cache.insert_cache(cache_key, true, ttl).await;
                if ttl >= super::cache::RECENT_GRANT_WINDOW {
                    perm_cache.record_recent_grant(cache_key).await;
                }
            }
            perm_cache.complete_handle(handle, Ok(true)).await;
            return Ok(());
        }
        Err(e) => {
            perm_cache
                .complete_handle(handle, Err(crate::WalletError::Internal(format!("{e}"))))
                .await;
            return Err(e);
        }
        _ => {}
    }

    // Step 5: Honor `seek_permission: Some(false)` — do not fire user prompts.
    if !seek_permission {
        perm_cache.complete_handle(handle, Ok(false)).await;
        return Err(bsv::wallet::error::WalletError::NotImplemented(
            denial_msg.to_string(),
        ));
    }

    // Step 6: Fire callback.
    let response = fire_permission_callback(mgr.callbacks(), request).await;

    match response {
        Ok(PermissionResponse::Grant { expiry }) => {
            // Propagate token minting errors — never silently grant & cache on failure.
            if let Err(e) = mgr.grant_permission(request, expiry).await {
                perm_cache
                    .complete_handle(handle, Err(crate::WalletError::Internal(format!("{e}"))))
                    .await;
                return Err(e);
            }
            if let Some(ttl) = compute_bounded_cache_ttl(expiry) {
                perm_cache.insert_cache(cache_key, true, ttl).await;
                if ttl >= super::cache::RECENT_GRANT_WINDOW {
                    perm_cache.record_recent_grant(cache_key).await;
                }
            }
            perm_cache.complete_handle(handle, Ok(true)).await;
            Ok(())
        }
        Ok(PermissionResponse::EphemeralGrant) => {
            // Single-use ephemeral grant: NEVER cache in manifest_cache or recent_grants,
            // and NEVER wake coalesced waiters with Ok(true) — force them to re-prompt.
            perm_cache.complete_handle_ephemeral(handle).await;
            Ok(())
        }
        Ok(PermissionResponse::Deny { reason }) => {
            // Never cache denials — allow user to re-authorize later.
            perm_cache.complete_handle(handle, Ok(false)).await;
            Err(bsv::wallet::error::WalletError::NotImplemented(reason))
        }
        Err(e) => {
            perm_cache
                .complete_handle(handle, Err(crate::WalletError::Internal(format!("{e}"))))
                .await;
            Err(bsv::wallet::error::WalletError::NotImplemented(format!(
                "Callback error: {e}"
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// ensure_protocol_permission
// ---------------------------------------------------------------------------

/// Ensure the originator has protocol usage permission (DPACP).
pub async fn ensure_protocol_permission(
    mgr: &WalletPermissionsManager,
    originator: &str,
    protocol: &str,
    security_level: u8,
    counterparty: &str,
    privileged: bool,
    usage_type: &str,
) -> Result<(), bsv::wallet::error::WalletError> {
    ensure_protocol_permission_with_options(
        mgr,
        originator,
        protocol,
        security_level,
        counterparty,
        privileged,
        usage_type,
        true,
    )
    .await
}

/// Internal variant honoring `seek_permission`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn ensure_protocol_permission_with_options(
    mgr: &WalletPermissionsManager,
    originator: &str,
    protocol: &str,
    security_level: u8,
    counterparty: &str,
    privileged: bool,
    usage_type: &str,
    seek_permission: bool,
) -> Result<(), bsv::wallet::error::WalletError> {
    let prepared = prepare_originator(originator)?;
    let normalized = prepared.canonical;

    // When privileged/non-privileged operations are not differentiated, collapse
    // the flag to `false` so both share one permission (TS parity).
    let privileged = privileged && mgr.config().differentiate_privileged_operations;

    // 1. Admin bypass
    if mgr.is_admin(Some(&normalized)) {
        return Ok(());
    }

    // 2. Block admin-reserved protocols BEFORE security-level-0 or config bypasses (P1-06).
    if is_admin_protocol(protocol) {
        return Err(bsv::wallet::error::WalletError::NotImplemented(format!(
            "Protocol \"{protocol}\" is admin-only."
        )));
    }

    // Validate security level bounds.
    if security_level > 2 {
        return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
            "Invalid protocol security level: {security_level}"
        )));
    }

    let effective_counterparty = if security_level == 1 {
        ""
    } else {
        counterparty
    };

    let request = PermissionRequest {
        permission_type: PermissionType::ProtocolPermission,
        originator: normalized.clone(),
        privileged: Some(privileged),
        protocol: Some(protocol.to_string()),
        security_level: Some(security_level),
        counterparty: Some(effective_counterparty.to_string()),
        basket_name: None,
        cert_type: None,
        cert_fields: None,
        verifier: None,
        amount: None,
        description: Some(format!(
            "Protocol permission for \"{protocol}\" ({usage_type})"
        )),
        labels: None,
        is_new_user: false,
    };

    // 3. P-Module namespace handling BEFORE security-level-0 or config bypasses (P0-07).
    // Fails closed if unregistered or if the module denies the request.
    if is_p_module_name(protocol) {
        return invoke_p_module_request(mgr, protocol, &request, &normalized).await;
    }

    // 4. Security level 0 is open usage (for non-admin, non-P protocols only).
    if security_level == 0 {
        return Ok(());
    }

    // 5. Config flag check
    if !config_requires_protocol_check(mgr.config(), usage_type) {
        return Ok(());
    }

    // Build collision-free structured cache key and filters.
    let level_str = security_level.to_string();
    let priv_str = if privileged { "1" } else { "0" };
    let cache_key = PermissionCache::build_structured_cache_key(
        &PermissionType::ProtocolPermission,
        &normalized,
        &[protocol, &level_str, effective_counterparty, priv_str],
    );

    let filters = TokenLookupFilters {
        protocol: Some(protocol.to_string()),
        security_level: Some(security_level),
        counterparty: if security_level == 2 {
            Some(effective_counterparty.to_string())
        } else {
            None
        },
        privileged: Some(privileged),
        ..Default::default()
    };

    let denial_msg = format!(
        "Permission denied: protocol permission required for \"{protocol}\" (originator: {normalized})"
    );

    resolve_permission(
        mgr,
        &cache_key,
        PermissionType::ProtocolPermission,
        &normalized,
        &filters,
        &request,
        &denial_msg,
        seek_permission,
    )
    .await
}

// ---------------------------------------------------------------------------
// ensure_basket_access
// ---------------------------------------------------------------------------

/// Ensure the originator has basket access permission (DBAP).
pub async fn ensure_basket_access(
    mgr: &WalletPermissionsManager,
    originator: &str,
    basket_name: &str,
    usage_type: &str,
) -> Result<(), bsv::wallet::error::WalletError> {
    ensure_basket_access_with_options(mgr, originator, basket_name, usage_type, true).await
}

/// Internal variant honoring `seek_permission`.
pub(crate) async fn ensure_basket_access_with_options(
    mgr: &WalletPermissionsManager,
    originator: &str,
    basket_name: &str,
    usage_type: &str,
    seek_permission: bool,
) -> Result<(), bsv::wallet::error::WalletError> {
    let prepared = prepare_originator(originator)?;
    let normalized = prepared.canonical;

    if mgr.is_admin(Some(&normalized)) {
        return Ok(());
    }

    let request = PermissionRequest {
        permission_type: PermissionType::BasketAccess,
        originator: normalized.clone(),
        privileged: None,
        protocol: None,
        security_level: None,
        counterparty: None,
        basket_name: Some(basket_name.to_string()),
        cert_type: None,
        cert_fields: None,
        verifier: None,
        amount: None,
        description: Some(format!(
            "Basket access for \"{basket_name}\" ({usage_type})"
        )),
        labels: None,
        is_new_user: false,
    };

    // P-module basket namespace BEFORE config bypasses (P0-07).
    if is_p_module_name(basket_name) {
        return invoke_p_module_request(mgr, basket_name, &request, &normalized).await;
    }

    // Block admin-reserved baskets (`default`, `admin*`, `specOp*`) BEFORE config bypasses.
    if is_admin_basket(basket_name) {
        return Err(bsv::wallet::error::WalletError::NotImplemented(format!(
            "Basket \"{basket_name}\" is admin-only."
        )));
    }

    // Config flag check
    let should_check = match usage_type {
        "insertion" => mgr.config().require_basket_access_for_insertion,
        "listing" => mgr.config().require_basket_access_for_listing,
        "relinquishing" => mgr.config().require_basket_access_for_relinquishing,
        _ => true,
    };
    if !should_check {
        return Ok(());
    }

    let details = basket_name.to_string();
    let cache_key =
        PermissionCache::build_cache_key(&PermissionType::BasketAccess, &normalized, &details);

    let filters = TokenLookupFilters {
        basket_name: Some(basket_name.to_string()),
        ..Default::default()
    };

    let denial_msg = format!(
        "Permission denied: basket access required for \"{basket_name}\" (originator: {normalized})"
    );

    resolve_permission(
        mgr,
        &cache_key,
        PermissionType::BasketAccess,
        &normalized,
        &filters,
        &request,
        &denial_msg,
        seek_permission,
    )
    .await
}

// ---------------------------------------------------------------------------
// ensure_certificate_access
// ---------------------------------------------------------------------------

/// Ensure the originator has certificate access permission (DCAP).
pub async fn ensure_certificate_access(
    mgr: &WalletPermissionsManager,
    originator: &str,
    cert_type: &str,
    cert_fields: Option<&[String]>,
    verifier: Option<&str>,
    privileged: bool,
    usage_type: &str,
) -> Result<(), bsv::wallet::error::WalletError> {
    ensure_certificate_access_with_options(
        mgr,
        originator,
        cert_type,
        cert_fields,
        verifier,
        privileged,
        usage_type,
        true,
    )
    .await
}

/// Internal variant honoring `seek_permission` and `cert_fields` subset enforcement.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn ensure_certificate_access_with_options(
    mgr: &WalletPermissionsManager,
    originator: &str,
    cert_type: &str,
    cert_fields: Option<&[String]>,
    verifier: Option<&str>,
    privileged: bool,
    usage_type: &str,
    seek_permission: bool,
) -> Result<(), bsv::wallet::error::WalletError> {
    let prepared = prepare_originator(originator)?;
    let normalized = prepared.canonical;

    // Collapse the privileged flag when differentiation is disabled (TS parity).
    let privileged = privileged && mgr.config().differentiate_privileged_operations;

    if mgr.is_admin(Some(&normalized)) {
        return Ok(());
    }

    // Config flag check (`disclosure` aliases `proving` for backwards compatibility).
    let should_check = match usage_type {
        "acquisition" => mgr.config().require_certificate_access_for_acquisition,
        "listing" => mgr.config().require_certificate_access_for_listing,
        "proving" | "disclosure" => mgr.config().require_certificate_access_for_proving,
        "relinquishing" => mgr.config().require_certificate_access_for_relinquishing,
        "discovery" => mgr.config().require_certificate_access_for_discovery,
        _ => true,
    };
    if !should_check {
        return Ok(());
    }

    // Canonicalize requested cert_fields for deterministic cache key & subset filter (P0-09 / #35).
    let canonical_fields: Option<Vec<String>> = cert_fields.map(|fields| {
        let mut sorted: Vec<String> = fields.to_vec();
        sorted.sort();
        sorted.dedup();
        sorted
    });
    let fields_key = match &canonical_fields {
        Some(f) => serde_json::to_string(f).unwrap_or_else(|_| "[]".to_string()),
        None => "[]".to_string(),
    };

    let verifier_str = verifier.unwrap_or("");
    let priv_str = if privileged { "1" } else { "0" };
    let cache_key = PermissionCache::build_structured_cache_key(
        &PermissionType::CertificateAccess,
        &normalized,
        &[cert_type, verifier_str, priv_str, &fields_key],
    );

    let filters = TokenLookupFilters {
        cert_type: Some(cert_type.to_string()),
        cert_fields: canonical_fields.clone(),
        verifier: verifier.map(|v| v.to_string()),
        privileged: Some(privileged),
        ..Default::default()
    };

    let request = PermissionRequest {
        permission_type: PermissionType::CertificateAccess,
        originator: normalized.clone(),
        privileged: Some(privileged),
        protocol: None,
        security_level: None,
        counterparty: None,
        basket_name: None,
        cert_type: Some(cert_type.to_string()),
        cert_fields: canonical_fields,
        verifier: verifier.map(|v| v.to_string()),
        amount: None,
        description: Some(format!(
            "Certificate access for type \"{cert_type}\" ({usage_type})"
        )),
        labels: None,
        is_new_user: false,
    };

    let denial_msg = format!(
        "Permission denied: certificate access required for type \"{cert_type}\" (originator: {normalized})"
    );

    resolve_permission(
        mgr,
        &cache_key,
        PermissionType::CertificateAccess,
        &normalized,
        &filters,
        &request,
        &denial_msg,
        seek_permission,
    )
    .await
}

// ---------------------------------------------------------------------------
// ensure_spending_authorization
// ---------------------------------------------------------------------------

/// Ensure the originator has spending authorization (DSAP) for the given amount.
pub async fn ensure_spending_authorization(
    mgr: &WalletPermissionsManager,
    originator: &str,
    amount: u64,
) -> Result<(), bsv::wallet::error::WalletError> {
    ensure_spending_authorization_with_options(mgr, originator, amount, true, None).await
}

/// Internal variant honoring `seek_permission` and `exclude_txid`.
///
/// Security invariants (P0-05, #61, #62):
/// - NEVER uses `recent_grants` or manifest cache (every spend is checked
///   against on-chain DSAP tokens and live paginated monthly spend).
/// - Fails closed if `query_spent_since` errors (never `.unwrap_or(0)`).
/// - Uses checked arithmetic against `MAX_SATOSHIS`.
/// - Propagates on-chain DSAP minting errors.
pub(crate) async fn ensure_spending_authorization_with_options(
    mgr: &WalletPermissionsManager,
    originator: &str,
    amount: u64,
    seek_permission: bool,
    exclude_txid: Option<&str>,
) -> Result<(), bsv::wallet::error::WalletError> {
    let prepared = prepare_originator(originator)?;
    let normalized = prepared.canonical;

    if mgr.is_admin(Some(&normalized)) {
        return Ok(());
    }

    if !mgr.config().require_spending_authorization {
        return Ok(());
    }

    if amount > MAX_SATOSHIS {
        return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
            "Spending amount {amount} exceeds MAX_SATOSHIS ({MAX_SATOSHIS})"
        )));
    }

    let filters = TokenLookupFilters {
        include_expired: false,
        ..Default::default()
    };

    let tokens = lookup_permission_tokens(
        mgr.inner().as_ref(),
        PermissionType::SpendingAuthorization,
        &normalized,
        &mgr.admin_originator(),
        &filters,
    )
    .await?;

    if !tokens.is_empty() {
        // Propagate storage errors (NEVER `.unwrap_or(0)` — #61).
        let spent_so_far = query_spent_since_excluding(
            mgr.inner().as_ref(),
            originator,
            &mgr.admin_originator(),
            exclude_txid,
        )
        .await?;

        let projected = spent_so_far.checked_add(amount).ok_or_else(|| {
            bsv::wallet::error::WalletError::InvalidParameter(
                "Spending total overflowed u64".to_string(),
            )
        })?;

        for token in &tokens {
            if let Some(authorized_amount) = token.authorized_amount {
                if projected <= authorized_amount {
                    return Ok(());
                }
            }
        }
    }

    let denial_msg = format!(
        "Permission denied: spending authorization required for {amount} satoshis (originator: {normalized})"
    );

    if !seek_permission {
        return Err(bsv::wallet::error::WalletError::NotImplemented(denial_msg));
    }

    // No sufficient DSAP token found -- fire callback.
    let request = PermissionRequest {
        permission_type: PermissionType::SpendingAuthorization,
        originator: normalized.clone(),
        privileged: None,
        protocol: None,
        security_level: None,
        counterparty: None,
        basket_name: None,
        cert_type: None,
        cert_fields: None,
        verifier: None,
        amount: Some(amount),
        description: Some(format!("Spending authorization for {amount} satoshis")),
        labels: None,
        is_new_user: false,
    };

    let response = fire_permission_callback(mgr.callbacks(), &request).await;

    match response {
        Ok(PermissionResponse::Grant { expiry }) => {
            // DSAP tokens do not expire (reject non-zero expiry).
            if let Some(exp) = expiry {
                if exp != 0 {
                    return Err(bsv::wallet::error::WalletError::InvalidParameter(
                        "DSAP spending authorization must not specify a non-zero expiry"
                            .to_string(),
                    ));
                }
            }
            mgr.grant_permission(&request, Some(0)).await?;
            Ok(())
        }
        Ok(PermissionResponse::EphemeralGrant) => {
            // Single-use ephemeral spending approval; never cached.
            Ok(())
        }
        Ok(PermissionResponse::Deny { reason }) => {
            Err(bsv::wallet::error::WalletError::NotImplemented(reason))
        }
        Err(e) => Err(bsv::wallet::error::WalletError::NotImplemented(format!(
            "Callback error: {e}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// ensure_label_access
// ---------------------------------------------------------------------------

/// Ensure the originator has label usage permission.
pub async fn ensure_label_access(
    mgr: &WalletPermissionsManager,
    originator: &str,
    labels: &[String],
    usage_type: &str,
) -> Result<(), bsv::wallet::error::WalletError> {
    ensure_label_access_with_options(mgr, originator, labels, usage_type, true).await
}

/// Internal variant enforcing admin & P-module label reservations BEFORE config
/// flag bypasses (P1-05, P0-07) and honoring `seek_permission`.
pub(crate) async fn ensure_label_access_with_options(
    mgr: &WalletPermissionsManager,
    originator: &str,
    labels: &[String],
    usage_type: &str,
    seek_permission: bool,
) -> Result<(), bsv::wallet::error::WalletError> {
    let prepared = prepare_originator(originator)?;
    let normalized = prepared.canonical;

    if mgr.is_admin(Some(&normalized)) {
        return Ok(());
    }

    // Step 1: Enforce admin & P-module reservations BEFORE config bypasses (P1-05, P0-07).
    let mut regular_labels: Vec<&str> = Vec::with_capacity(labels.len());
    for label in labels {
        if is_p_module_name(label) {
            let p_req = PermissionRequest {
                permission_type: PermissionType::ProtocolPermission,
                originator: normalized.clone(),
                privileged: Some(false),
                protocol: Some(format!("action label {label}")),
                security_level: Some(1),
                counterparty: Some("self".to_string()),
                basket_name: None,
                cert_type: None,
                cert_fields: None,
                verifier: None,
                amount: None,
                description: Some(format!("Label access for \"{label}\" ({usage_type})")),
                labels: Some(vec![label.clone()]),
                is_new_user: false,
            };
            invoke_p_module_request(mgr, label, &p_req, &normalized).await?;
            continue;
        }
        if is_admin_label(label) {
            return Err(bsv::wallet::error::WalletError::NotImplemented(format!(
                "Label \"{label}\" is admin-only."
            )));
        }
        regular_labels.push(label.as_str());
    }

    // Step 2: Config flag check for non-admin, non-P labels.
    let should_check = match usage_type {
        "apply" => mgr.config().require_label_access_for_actions,
        "list" => mgr.config().require_label_access_for_listing,
        _ => true,
    };
    if !should_check {
        return Ok(());
    }

    for label in regular_labels {
        let label_protocol = format!("action label {label}");
        ensure_protocol_permission_with_options(
            mgr,
            originator,
            &label_protocol,
            1, // security level 1
            "self",
            false,
            "generic",
            seek_permission,
        )
        .await?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_requires_protocol_check() {
        let config = PermissionsManagerConfig::default();
        assert!(config_requires_protocol_check(&config, "signing"));
        assert!(config_requires_protocol_check(&config, "encrypting"));
        assert!(config_requires_protocol_check(&config, "hmac"));
        assert!(config_requires_protocol_check(&config, "publicKey"));
        assert!(config_requires_protocol_check(&config, "keyLinkage"));
        assert!(config_requires_protocol_check(&config, "unknown"));
    }

    #[test]
    fn test_config_skips_when_disabled() {
        let config = PermissionsManagerConfig {
            require_protocol_permission_for_signing: false,
            ..PermissionsManagerConfig::default()
        };
        assert!(!config_requires_protocol_check(&config, "signing"));
    }

    #[test]
    fn test_is_admin_protocol() {
        assert!(is_admin_protocol("admin permission token encryption"));
        assert!(is_admin_protocol("admin metadata encryption"));
        assert!(!is_admin_protocol("my-protocol"));
        assert!(!is_admin_protocol(""));
    }

    #[test]
    fn test_is_admin_basket() {
        assert!(is_admin_basket("admin protocol-permission"));
        assert!(is_admin_basket("specOpWalletBalance"));
        assert!(!is_admin_basket("my-basket"));
    }

    #[test]
    fn test_is_admin_label() {
        assert!(is_admin_label("admin something"));
        assert!(!is_admin_label("my-label"));
    }

    #[test]
    fn the_default_change_basket_is_admin_reserved() {
        assert!(is_admin_basket("default"));
    }

    #[test]
    fn admin_reservation_matches_the_bare_prefix_not_admin_space() {
        assert!(is_admin_basket("administrative"));
        assert!(is_admin_label("adminfoo"));
        assert!(is_admin_protocol("adminfoo"));
    }

    #[test]
    fn the_p_namespace_is_reserved_for_labels_but_ordinary_p_names_are_not() {
        assert!(is_admin_label("p thing"));
        assert!(!is_admin_label("payments"));
    }
}

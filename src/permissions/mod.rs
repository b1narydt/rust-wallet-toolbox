//! Permission management for wallet operations.
//!
//! Provides the `WalletPermissionsManager` which wraps an inner
//! `WalletInterface` implementation and intercepts calls to enforce
//! permission checks based on originator identity.

/// BRC-114 action time label parsing utilities.
pub mod brc114;
/// Permission caching with concurrent request deduplication.
pub mod cache;
/// Async callback trait for permission request events.
pub mod callbacks;
/// Permission manager configuration flags.
pub mod config;
/// Permission checking functions (ensure_*).
pub mod ensure;
/// Metadata encryption/decryption for wallet descriptions.
pub mod metadata;
/// Originator normalization and lookup utilities.
pub mod originator;
/// P-Module delegation trait for BRC-98/99 schemes.
pub mod p_module;
/// Permission token CRUD operations via inner wallet.
pub mod token_crud;
/// Permission types, tokens, and request/response structs.
pub mod types;

/// Cross-module parity regression tests (spend tracking, privileged tokens, PushDrop).
#[cfg(test)]
mod tests_parity;

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use tokio::sync::Mutex as AsyncMutex;

use bsv::transaction::beef::Beef;

use bsv::wallet::interfaces::{
    AbortActionArgs, AbortActionResult, AcquireCertificateArgs, AuthenticatedResult, Certificate,
    CreateActionArgs, CreateActionResult, CreateHmacArgs, CreateHmacResult, CreateSignatureArgs,
    CreateSignatureResult, DecryptArgs, DecryptResult, DiscoverByAttributesArgs,
    DiscoverByIdentityKeyArgs, DiscoverCertificatesResult, EncryptArgs, EncryptResult,
    GetHeaderArgs, GetHeaderResult, GetHeightResult, GetNetworkResult, GetPublicKeyArgs,
    GetPublicKeyResult, GetVersionResult, InternalizeActionArgs, InternalizeActionResult,
    InternalizeOutput, ListActionsArgs, ListActionsResult, ListCertificatesArgs,
    ListCertificatesResult, ListOutputsArgs, ListOutputsResult, ProveCertificateArgs,
    ProveCertificateResult, RelinquishCertificateArgs, RelinquishCertificateResult,
    RelinquishOutputArgs, RelinquishOutputResult, RevealCounterpartyKeyLinkageArgs,
    RevealCounterpartyKeyLinkageResult, RevealSpecificKeyLinkageArgs,
    RevealSpecificKeyLinkageResult, SignActionArgs, SignActionOptions, SignActionResult,
    VerifyHmacArgs, VerifyHmacResult, VerifySignatureArgs, VerifySignatureResult, WalletInterface,
};

use config::PermissionsManagerConfig;
use p_module::PermissionsModule;
use types::{
    GroupedPermissions, PermissionRequest, PermissionResponse, PermissionToken, PermissionType,
};

/// Maximum idle per-originator spending locks retained in memory.
const MAX_SPENDING_LOCKS: usize = 1024;
/// Maximum pending actions tracked concurrently.
const MAX_PENDING_ACTIONS: usize = 1024;
/// Maximum lifetime of an uncompleted pending action before eviction.
const PENDING_ACTION_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// State bound to a pending (signable or noSend) action reference so
/// `sign_action` and `abort_action` can enforce originator binding and
/// output-integrity verification (P0-06).
#[derive(Clone)]
struct PendingAction {
    /// Canonical normalized originator that created this pending action.
    originator: String,
    /// Caller-requested `(locking_script, satoshis)` outputs to re-verify on sign.
    requested_outputs: Vec<(Option<Vec<u8>>, u64)>,
    /// Any P-modules involved in this action for `on_response` hooks.
    p_module_hooks: Vec<(String, PermissionRequest)>,
    /// Creation timestamp for bounded TTL eviction.
    created_at: std::time::Instant,
    /// Guards against concurrent duplicate `sign_action` calls passing
    /// validation simultaneously (P2-NEW-3).
    in_flight: bool,
}

/// RAII guard that resets `PendingAction::in_flight` if a `sign_action` call
/// errors, panics, or is cancelled before completion.
struct PendingSignInFlightGuard {
    pending_actions: Arc<AsyncMutex<HashMap<Vec<u8>, PendingAction>>>,
    reference: Vec<u8>,
    armed: bool,
}

impl PendingSignInFlightGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingSignInFlightGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut map) = self.pending_actions.try_lock() {
            if let Some(entry) = map.get_mut(&self.reference) {
                entry.in_flight = false;
            }
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let pending_actions = Arc::clone(&self.pending_actions);
            let reference = std::mem::take(&mut self.reference);
            handle.spawn(async move {
                let mut map = pending_actions.lock().await;
                if let Some(entry) = map.get_mut(&reference) {
                    entry.in_flight = false;
                }
            });
        }
    }
}

// ---------------------------------------------------------------------------
// WalletPermissionsManager
// ---------------------------------------------------------------------------

/// Wraps an inner `WalletInterface` with permission management.
///
/// Intercepts calls from external applications (identified by originators),
/// checks if the request is allowed, and proxies the actual call to the
/// underlying wallet. The admin originator bypasses all permission checks.
pub struct WalletPermissionsManager {
    /// The wrapped inner wallet.
    inner: Arc<dyn WalletInterface + Send + Sync>,
    /// The admin originator domain (normalized). Bypasses all checks.
    admin_originator: String,
    /// Configuration flags controlling which permission checks are enforced.
    config: PermissionsManagerConfig,
    /// Registered P-Module handlers, keyed by scheme ID.
    permission_modules: HashMap<String, Arc<dyn PermissionsModule>>,
    /// Optional async callbacks for permission request events.
    callbacks: Option<Arc<dyn callbacks::PermissionCallbacks>>,
    /// Permission cache for manifest entries, recent grants, and deduplication.
    cache: cache::PermissionCache,
    /// Per-originator async mutexes serializing DSAP spend checks and action
    /// creation to prevent concurrent race conditions past monthly limits (P0-05).
    spending_locks: AsyncMutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    /// Pending signable actions bound by reference -> originator + template (P0-06).
    pending_actions: Arc<AsyncMutex<HashMap<Vec<u8>, PendingAction>>>,
}

impl WalletPermissionsManager {
    /// Create a new `WalletPermissionsManager` wrapping the given wallet.
    ///
    /// The `admin_originator` domain (strictly normalized per BRC-73) will
    /// bypass all permission checks for all methods.
    #[must_use]
    pub fn new(
        inner: Arc<dyn WalletInterface + Send + Sync>,
        admin_originator: String,
        config: PermissionsManagerConfig,
    ) -> Self {
        let normalized_admin = originator::normalize_originator(&admin_originator);
        Self {
            inner,
            admin_originator: normalized_admin,
            config,
            permission_modules: HashMap::new(),
            callbacks: None,
            cache: cache::PermissionCache::new(),
            spending_locks: AsyncMutex::new(HashMap::new()),
            pending_actions: Arc::new(AsyncMutex::new(HashMap::new())),
        }
    }

    /// Check if the given originator is the admin.
    pub(crate) fn is_admin(&self, originator: Option<&str>) -> bool {
        match originator {
            Some(o) => originator::is_admin_originator(o, &self.admin_originator),
            None => false,
        }
    }

    /// Register a P-Module handler for a given scheme ID.
    ///
    /// When a protocol, basket, or label name starts with `"p <scheme_id>"`,
    /// the corresponding module's `on_request`/`on_response` methods will be
    /// called.
    pub fn register_module(&mut self, scheme_id: String, module: Arc<dyn PermissionsModule>) {
        self.permission_modules.insert(scheme_id, module);
    }

    /// Check if a P-Module is registered for the given scheme ID.
    #[must_use]
    pub fn has_permission_module(&self, scheme_id: &str) -> bool {
        self.permission_modules.contains_key(scheme_id)
    }

    /// Get a registered P-Module by scheme ID.
    pub(crate) fn get_permission_module(
        &self,
        scheme_id: &str,
    ) -> Option<Arc<dyn PermissionsModule>> {
        self.permission_modules.get(scheme_id).cloned()
    }

    /// Acquire the per-originator serialization lock for DSAP spending actions,
    /// pruning unreferenced idle locks when the map exceeds [`MAX_SPENDING_LOCKS`].
    async fn spending_lock_for(&self, canonical_originator: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self.spending_locks.lock().await;
        if locks.len() >= MAX_SPENDING_LOCKS && !locks.contains_key(canonical_originator) {
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            crate::utility::maybe_shrink_map(&mut locks);
        }
        locks
            .entry(canonical_originator.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Invoke `PermissionsModule::on_response` for any P-module hooks collected
    /// during request validation.
    async fn apply_p_module_responses<T: serde::Serialize + serde::de::DeserializeOwned>(
        &self,
        hooks: &[(String, PermissionRequest)],
        result: T,
        canonical_originator: &str,
    ) -> Result<T, bsv::wallet::error::WalletError> {
        if hooks.is_empty() {
            return Ok(result);
        }
        let mut value = serde_json::to_value(&result).map_err(|e| {
            bsv::wallet::error::WalletError::Internal(format!(
                "Failed to serialize response for P-module: {e}"
            ))
        })?;
        for (scheme_id, req) in hooks {
            if let Some(module) = self.get_permission_module(scheme_id) {
                value = module
                    .on_response(req, value, canonical_originator)
                    .await
                    .map_err(|e| {
                        bsv::wallet::error::WalletError::NotImplemented(format!(
                            "P-module \"{scheme_id}\" on_response error: {e}"
                        ))
                    })?;
            }
        }
        serde_json::from_value(value).map_err(|e| {
            bsv::wallet::error::WalletError::Internal(format!(
                "Failed to deserialize P-module transformed response: {e}"
            ))
        })
    }

    /// Get a reference to the configuration.
    pub fn config(&self) -> &PermissionsManagerConfig {
        &self.config
    }

    /// Get a reference to the inner wallet.
    pub fn inner(&self) -> &Arc<dyn WalletInterface + Send + Sync> {
        &self.inner
    }

    /// Get the normalized admin originator.
    pub(crate) fn admin_originator(&self) -> String {
        self.admin_originator.clone()
    }

    // -----------------------------------------------------------------------
    // Callback management
    // -----------------------------------------------------------------------

    /// Register an async callback handler for permission request events.
    pub fn bind_callback(&mut self, cbs: Arc<dyn callbacks::PermissionCallbacks>) {
        self.callbacks = Some(cbs);
    }

    /// Remove the registered callback handler.
    pub fn unbind_callback(&mut self) {
        self.callbacks = None;
    }

    /// Clear all permission caches (manifest, recent grants, active requests).
    pub async fn clear_caches(&self) {
        self.cache.clear().await;
    }

    /// Get a reference to the permission cache (for ensure* functions).
    pub(crate) fn cache(&self) -> &cache::PermissionCache {
        &self.cache
    }

    /// Get a reference to the callbacks (for ensure* functions).
    pub(crate) fn callbacks(&self) -> &Option<Arc<dyn callbacks::PermissionCallbacks>> {
        &self.callbacks
    }

    // -----------------------------------------------------------------------
    // Public permission management methods
    // -----------------------------------------------------------------------

    /// Grant a permission by creating an on-chain token.
    pub async fn grant_permission(
        &self,
        request: &PermissionRequest,
        expiry: Option<u64>,
    ) -> Result<(), bsv::wallet::error::WalletError> {
        token_crud::grant_permission(self.inner.as_ref(), request, expiry, &self.admin_originator)
            .await
    }

    /// Deny a permission request.
    pub fn deny_permission(&self, request: &PermissionRequest) -> PermissionResponse {
        token_crud::deny_permission(request)
    }

    /// Grant all permissions in a grouped set.
    pub async fn grant_grouped_permission(
        &self,
        grouped: &GroupedPermissions,
        expiry: Option<u64>,
    ) -> Result<(), bsv::wallet::error::WalletError> {
        token_crud::grant_grouped_permission(
            self.inner.as_ref(),
            grouped,
            expiry,
            &self.admin_originator,
        )
        .await
    }

    /// Deny all permissions in a grouped set.
    pub fn deny_grouped_permission(&self, grouped: &GroupedPermissions) -> Vec<PermissionResponse> {
        token_crud::deny_grouped_permission(grouped)
    }

    /// Revoke a single permission token by spending its PushDrop UTXO on-chain
    /// and immediately invalidating cached grants (P0-11, #36).
    pub async fn revoke_permission(
        &self,
        txid: &str,
        output_index: u32,
        permission_type: PermissionType,
    ) -> Result<(), bsv::wallet::error::WalletError> {
        let basket = token_crud::basket_for_type(permission_type);
        token_crud::revoke_permission_token(
            self.inner.as_ref(),
            txid,
            output_index,
            basket,
            &self.admin_originator,
        )
        .await?;
        // Invalidate cached grants immediately so revoked permissions cannot be
        // served from cache for the remaining TTL.
        self.cache.invalidate_all_grants().await;
        Ok(())
    }

    /// Revoke all permission tokens for an originator and immediately invalidate
    /// that originator's cached grants (P0-11, #36).
    pub async fn revoke_all_for_originator(
        &self,
        originator_domain: &str,
    ) -> Result<u32, bsv::wallet::error::WalletError> {
        let count = token_crud::revoke_all_for_originator(
            self.inner.as_ref(),
            originator_domain,
            &self.admin_originator,
        )
        .await?;
        let normalized = originator::normalize_originator(originator_domain);
        if normalized.is_empty() {
            self.cache.invalidate_all_grants().await;
        } else {
            self.cache.invalidate_originator(&normalized).await;
        }
        Ok(count)
    }

    /// List all protocol permissions (DPACP) for an originator.
    pub async fn list_protocol_permissions(
        &self,
        originator_domain: &str,
    ) -> Result<Vec<PermissionToken>, bsv::wallet::error::WalletError> {
        token_crud::list_protocol_permissions(
            self.inner.as_ref(),
            originator_domain,
            &self.admin_originator,
        )
        .await
    }

    /// Check if an originator has a specific protocol permission.
    pub async fn has_protocol_permission(
        &self,
        originator_domain: &str,
        protocol: &str,
        security_level: u8,
        counterparty: &str,
    ) -> Result<bool, bsv::wallet::error::WalletError> {
        token_crud::has_protocol_permission(
            self.inner.as_ref(),
            originator_domain,
            protocol,
            security_level,
            counterparty,
            &self.admin_originator,
        )
        .await
    }

    /// List all basket access tokens (DBAP) for an originator.
    pub async fn list_basket_access(
        &self,
        originator_domain: &str,
    ) -> Result<Vec<PermissionToken>, bsv::wallet::error::WalletError> {
        token_crud::list_basket_access(
            self.inner.as_ref(),
            originator_domain,
            &self.admin_originator,
        )
        .await
    }

    /// Check if an originator has basket access permission.
    pub async fn has_basket_access(
        &self,
        originator_domain: &str,
        basket_name: &str,
    ) -> Result<bool, bsv::wallet::error::WalletError> {
        token_crud::has_basket_access(
            self.inner.as_ref(),
            originator_domain,
            basket_name,
            &self.admin_originator,
        )
        .await
    }

    /// List all certificate access tokens (DCAP) for an originator.
    pub async fn list_certificate_access(
        &self,
        originator_domain: &str,
    ) -> Result<Vec<PermissionToken>, bsv::wallet::error::WalletError> {
        token_crud::list_certificate_access(
            self.inner.as_ref(),
            originator_domain,
            &self.admin_originator,
        )
        .await
    }

    /// List all spending authorizations (DSAP) for an originator.
    pub async fn list_spending_authorizations(
        &self,
        originator_domain: &str,
    ) -> Result<Vec<PermissionToken>, bsv::wallet::error::WalletError> {
        token_crud::list_spending_authorizations(
            self.inner.as_ref(),
            originator_domain,
            &self.admin_originator,
        )
        .await
    }
}

// ---------------------------------------------------------------------------
// Helper: extract protocol info from args
// ---------------------------------------------------------------------------

/// Extract protocol name and security level from a Protocol struct.
fn protocol_info(proto: &bsv::wallet::types::Protocol) -> (String, u8) {
    (proto.protocol.clone(), proto.security_level)
}

/// Convert a Counterparty to a string for permission checks.
fn counterparty_str(cpty: &bsv::wallet::types::Counterparty) -> String {
    match cpty.counterparty_type {
        bsv::wallet::types::CounterpartyType::Self_ => "self".to_string(),
        bsv::wallet::types::CounterpartyType::Anyone => "anyone".to_string(),
        bsv::wallet::types::CounterpartyType::Other => cpty
            .public_key
            .as_ref()
            .map(|pk| pk.to_der_hex())
            .unwrap_or_default(),
        bsv::wallet::types::CounterpartyType::Uninitialized => String::new(),
    }
}

/// Strictly validate and canonicalize an incoming originator option (fail-closed).
fn require_canonical_originator(
    originator: Option<&str>,
) -> Result<String, bsv::wallet::error::WalletError> {
    let raw = originator.ok_or_else(|| {
        bsv::wallet::error::WalletError::InvalidParameter(
            "originator is required for permissioned wallet operations".to_string(),
        )
    })?;
    Ok(originator::prepare_originator(raw)?.canonical)
}

/// Compute net wallet spend (requested outputs + miner fee) from a signable
/// transaction Atomic BEEF if input source amounts are available.
fn compute_signable_tx_spend(
    tx_atomic_beef: &[u8],
    requested_outputs_sats: u64,
) -> Result<u64, bsv::wallet::error::WalletError> {
    let Ok(beef) = Beef::from_binary(&mut Cursor::new(tx_atomic_beef)) else {
        return Ok(requested_outputs_sats);
    };
    let Ok(tx) = beef.clone().into_transaction() else {
        return Ok(requested_outputs_sats);
    };

    let mut total_inputs: u64 = 0;
    let mut all_inputs_resolved = !tx.inputs.is_empty();
    for input in &tx.inputs {
        let source_sats = if let Some(ref src_tx) = input.source_transaction {
            src_tx
                .outputs
                .get(input.source_output_index as usize)
                .and_then(|o| o.satoshis)
        } else if let Some(ref src_txid) = input.source_txid {
            beef.find_txid(src_txid)
                .and_then(|btx| btx.tx.as_ref())
                .and_then(|stx| stx.outputs.get(input.source_output_index as usize))
                .and_then(|o| o.satoshis)
        } else {
            None
        };

        match source_sats {
            Some(s) => {
                total_inputs = total_inputs.checked_add(s).ok_or_else(|| {
                    bsv::wallet::error::WalletError::InvalidParameter(
                        "transaction input satoshis overflowed u64".to_string(),
                    )
                })?;
            }
            None => {
                all_inputs_resolved = false;
                break;
            }
        }
    }

    if !all_inputs_resolved {
        return Ok(requested_outputs_sats);
    }

    let mut total_outputs: u64 = 0;
    for out in &tx.outputs {
        if let Some(s) = out.satoshis {
            total_outputs = total_outputs.checked_add(s).ok_or_else(|| {
                bsv::wallet::error::WalletError::InvalidParameter(
                    "transaction output satoshis overflowed u64".to_string(),
                )
            })?;
        }
    }

    let miner_fee = total_inputs.saturating_sub(total_outputs);
    requested_outputs_sats
        .checked_add(miner_fee)
        .ok_or_else(|| {
            bsv::wallet::error::WalletError::InvalidParameter(
                "total spend (outputs + fee) overflowed u64".to_string(),
            )
        })
}

/// Defense-in-depth check (GHSA-36f9-7rg5-cpf8) that every caller-requested
/// output is present in the signable transaction the inner wallet returned.
///
/// The scripts in the signable transaction originate from storage; a malicious
/// or compromised storage provider could substitute a recipient script for a
/// caller-specified output, which would then be signed and broadcast while the
/// caller/UI still shows the requested recipient. This mirrors the TypeScript
/// `WalletPermissionsManager.verifyRequestedOutputsPresent`.
///
/// Outputs are matched as a multiset on (locking script, satoshis): the
/// transaction also carries change/commission outputs, output order is
/// randomized by default, and a caller may legitimately request the same
/// script+amount more than once — so each transaction output may satisfy at most
/// one requested output.
///
/// `tx_atomic_beef` is the `SignableTransaction.tx` field (Atomic BEEF bytes).
fn verify_requested_outputs_present(
    tx_atomic_beef: &[u8],
    requested: &[(Option<Vec<u8>>, u64)],
) -> Result<(), bsv::wallet::error::WalletError> {
    if requested.is_empty() {
        return Ok(());
    }

    let beef = Beef::from_binary(&mut Cursor::new(tx_atomic_beef)).map_err(|e| {
        bsv::wallet::error::WalletError::Internal(format!(
            "Failed to parse signable transaction BEEF for output verification: {e}"
        ))
    })?;
    let tx = beef.into_transaction().map_err(|e| {
        bsv::wallet::error::WalletError::Internal(format!(
            "Failed to extract subject transaction from signable BEEF: {e}"
        ))
    })?;

    // Every transaction output is a candidate; each may be consumed once.
    let mut available: Vec<(Vec<u8>, Option<u64>, bool)> = tx
        .outputs
        .iter()
        .map(|out| (out.locking_script.to_binary(), out.satoshis, false))
        .collect();

    for (i, (want_script, want_sats)) in requested.iter().enumerate() {
        let want_script = want_script.as_deref().unwrap_or(&[]);
        let matched = available.iter_mut().find(|(script, sats, used)| {
            !*used && script.as_slice() == want_script && *sats == Some(*want_sats)
        });
        match matched {
            Some(entry) => entry.2 = true,
            None => {
                return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                    "The transaction returned for signing does not contain caller-requested \
                     output {i} (locking script and amount). The recipient may have been \
                     substituted by storage."
                )));
            }
        }
    }

    Ok(())
}

#[async_trait]
impl WalletInterface for WalletPermissionsManager {
    // -----------------------------------------------------------------------
    // Auth/Info methods -- no permission checks needed, simple delegation
    // -----------------------------------------------------------------------

    async fn is_authenticated(
        &self,
        originator: Option<&str>,
    ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
        self.inner.is_authenticated(originator).await
    }

    async fn wait_for_authentication(
        &self,
        originator: Option<&str>,
    ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
        self.inner.wait_for_authentication(originator).await
    }

    async fn get_height(
        &self,
        originator: Option<&str>,
    ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
        self.inner.get_height(originator).await
    }

    async fn get_header_for_height(
        &self,
        args: GetHeaderArgs,
        originator: Option<&str>,
    ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
        self.inner.get_header_for_height(args, originator).await
    }

    async fn get_network(
        &self,
        originator: Option<&str>,
    ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
        self.inner.get_network(originator).await
    }

    async fn get_version(
        &self,
        originator: Option<&str>,
    ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
        let mut result = self.inner.get_version(originator).await?;
        result.version = p_module::with_brc263_flags(&result.version, &self.permission_modules);
        Ok(result)
    }

    // -----------------------------------------------------------------------
    // Action methods
    // -----------------------------------------------------------------------

    /// Enforces originator validation, label access, basket access, serialized
    /// DSAP spend authorization (including fee-only actions & checked math),
    /// forced `sign_and_process = false` with output-integrity verification,
    /// full metadata encryption, pending action originator binding, and
    /// P-module hooks.
    async fn create_action(
        &self,
        mut args: CreateActionArgs,
        originator: Option<&str>,
    ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));

        let mut p_hooks: Vec<(String, PermissionRequest)> = Vec::new();

        // 1. Label access check (blocks admin* & unregistered `p ` labels for non-admin).
        if !is_admin {
            if let Some(ref labels) = args.labels {
                ensure::ensure_label_access_with_options(
                    self,
                    &canonical_orig,
                    labels,
                    "apply",
                    true,
                )
                .await?;
                for label in labels {
                    if let Some(scheme_id) = p_module::detect_p_module_scheme(label) {
                        p_hooks.push((
                            scheme_id.to_string(),
                            PermissionRequest {
                                permission_type: PermissionType::ProtocolPermission,
                                originator: canonical_orig.clone(),
                                privileged: Some(false),
                                protocol: Some(format!("action label {label}")),
                                security_level: Some(1),
                                counterparty: Some("self".to_string()),
                                basket_name: None,
                                cert_type: None,
                                cert_fields: None,
                                verifier: None,
                                amount: None,
                                description: Some(format!("Label access for \"{label}\" (apply)")),
                                labels: Some(vec![label.clone()]),
                                is_new_user: false,
                            },
                        ));
                    }
                }
            }
        }

        // 2. Basket access check for every output that targets a basket.
        for output in args.outputs.as_deref().unwrap_or(&[]) {
            if let Some(ref basket) = output.basket {
                ensure::ensure_basket_access_with_options(
                    self,
                    &canonical_orig,
                    basket,
                    "insertion",
                    true,
                )
                .await?;
                if !is_admin {
                    if let Some(scheme_id) = p_module::detect_p_module_scheme(basket) {
                        p_hooks.push((
                            scheme_id.to_string(),
                            PermissionRequest {
                                permission_type: PermissionType::BasketAccess,
                                originator: canonical_orig.clone(),
                                privileged: None,
                                protocol: None,
                                security_level: None,
                                counterparty: None,
                                basket_name: Some(basket.clone()),
                                cert_type: None,
                                cert_fields: None,
                                verifier: None,
                                amount: None,
                                description: Some(format!(
                                    "Basket access for \"{basket}\" (insertion)"
                                )),
                                labels: None,
                                is_new_user: false,
                            },
                        ));
                    }
                }
            }
        }

        // 3. Checked output satoshi sum (rejects overflow & > MAX_SATOSHIS).
        let total_output_sats: u64 = args
            .outputs
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .try_fold(0u64, |acc, out| acc.checked_add(out.satoshis))
            .ok_or_else(|| {
                bsv::wallet::error::WalletError::InvalidParameter(
                    "total output satoshis overflowed u64".to_string(),
                )
            })?;
        if total_output_sats > token_crud::MAX_SATOSHIS {
            return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                "total output satoshis {total_output_sats} exceeds MAX_SATOSHIS"
            )));
        }

        // 4. Serialize concurrent DSAP checks + action creation per originator (P0-05).
        let spend_lock = if !is_admin {
            Some(self.spending_lock_for(&canonical_orig).await)
        } else {
            None
        };
        let _spend_guard = match &spend_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };

        // Enforce upfront DSAP for non-admin spending actions — including 0-sat
        // output/input actions that still burn wallet mining fees!
        let has_outputs = args.outputs.as_deref().is_some_and(|o| !o.is_empty());
        let has_inputs = args.inputs.as_deref().is_some_and(|i| !i.is_empty());
        let upfront_spend: u64 = if !is_admin {
            if total_output_sats > 0 {
                total_output_sats
            } else if has_outputs || has_inputs {
                1
            } else {
                0
            }
        } else {
            0
        };
        if upfront_spend > 0 {
            ensure::ensure_spending_authorization_with_options(
                self,
                &canonical_orig,
                upfront_spend,
                true,
                None,
            )
            .await?;
        }

        // 5. Capture caller sign_and_process / send_with options and force
        // `sign_and_process = false` on the inner call for non-admin so storage
        // cannot broadcast before output-integrity & net-fee DSAP checks (P0-06).
        let caller_sign_and_process = args
            .options
            .as_ref()
            .map(|o| *o.sign_and_process)
            .unwrap_or(true);
        let caller_accept_delayed = args
            .options
            .as_ref()
            .map(|o| o.accept_delayed_broadcast.clone())
            .unwrap_or_default();
        let caller_return_txid_only = args
            .options
            .as_ref()
            .map(|o| o.return_txid_only.clone())
            .unwrap_or_default();
        let caller_no_send = args
            .options
            .as_ref()
            .map(|o| o.no_send.clone())
            .unwrap_or_default();
        let caller_send_with = args.options.as_ref().and_then(|o| o.send_with.clone());
        let has_unsigned_caller_inputs = args
            .inputs
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .any(|i| i.unlocking_script.is_none());

        if !is_admin {
            let opts = args.options.get_or_insert_with(Default::default);
            opts.sign_and_process = Some(false).into();
        }

        // 6. Encrypt full action metadata (description, input/output descriptions,
        // and custom_instructions) if configured (P2-02).
        if self.config.encrypt_wallet_metadata {
            args.description = metadata::encrypt_action_metadata(
                self.inner.as_ref(),
                &args.description,
                &self.admin_originator,
            )
            .await?;
            if let Some(ref mut inputs) = args.inputs {
                for input in inputs {
                    input.input_description = metadata::encrypt_action_metadata(
                        self.inner.as_ref(),
                        &input.input_description,
                        &self.admin_originator,
                    )
                    .await?;
                }
            }
            if let Some(ref mut outputs) = args.outputs {
                for output in outputs {
                    output.output_description = metadata::encrypt_action_metadata(
                        self.inner.as_ref(),
                        &output.output_description,
                        &self.admin_originator,
                    )
                    .await?;
                    if let Some(ref instructions) = output.custom_instructions {
                        output.custom_instructions = Some(
                            metadata::encrypt_action_metadata(
                                self.inner.as_ref(),
                                instructions,
                                &self.admin_originator,
                            )
                            .await?,
                        );
                    }
                }
            }
        }

        // 7. Stamp strictly normalized admin originator + month labels (P0-05).
        let labels = args.labels.get_or_insert_with(Vec::new);
        labels.push(format!("admin originator {canonical_orig}"));
        labels.push(format!(
            "admin month {}",
            token_crud::current_month_year_utc()
        ));

        // Capture caller-requested outputs before passing `args` to inner wallet.
        let requested_outputs: Vec<(Option<Vec<u8>>, u64)> = args
            .outputs
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|out| (out.locking_script.clone(), out.satoshis))
            .collect();

        let result = self
            .inner
            .create_action(args, Some(&canonical_orig))
            .await?;

        // 8. Verify signable transaction output integrity (GHSA-36f9-7rg5-cpf8)
        // and actual fee-inclusive DSAP spend; auto-finalize or bind pending action.
        if let Some(signable) = result.signable_transaction.as_ref() {
            if let Err(e) = verify_requested_outputs_present(&signable.tx, &requested_outputs) {
                let _ = self
                    .inner
                    .abort_action(
                        AbortActionArgs {
                            reference: signable.reference.clone(),
                        },
                        Some(&canonical_orig),
                    )
                    .await;
                return Err(e);
            }

            if !is_admin {
                let actual_spend = compute_signable_tx_spend(&signable.tx, total_output_sats)?;
                if actual_spend > upfront_spend {
                    if let Err(e) = ensure::ensure_spending_authorization_with_options(
                        self,
                        &canonical_orig,
                        actual_spend,
                        true,
                        None,
                    )
                    .await
                    {
                        let _ = self
                            .inner
                            .abort_action(
                                AbortActionArgs {
                                    reference: signable.reference.clone(),
                                },
                                Some(&canonical_orig),
                            )
                            .await;
                        return Err(e);
                    }
                }

                // If the caller originally requested `sign_and_process = true`
                // and has no unsigned caller inputs, automatically finalize now
                // that outputs & net fee spend have been verified.
                if caller_sign_and_process && !has_unsigned_caller_inputs {
                    let sign_res = self
                        .inner
                        .sign_action(
                            SignActionArgs {
                                reference: signable.reference.clone(),
                                spends: HashMap::new(),
                                options: Some(SignActionOptions {
                                    accept_delayed_broadcast: caller_accept_delayed,
                                    return_txid_only: caller_return_txid_only,
                                    no_send: caller_no_send,
                                    send_with: caller_send_with,
                                }),
                            },
                            Some(&canonical_orig),
                        )
                        .await;
                    match sign_res {
                        Ok(signed) => {
                            if let Some(ref tx_bytes) = signed.tx {
                                verify_requested_outputs_present(tx_bytes, &requested_outputs)?;
                            }
                            let finalized = CreateActionResult {
                                txid: signed.txid,
                                tx: signed.tx,
                                no_send_change: result.no_send_change,
                                send_with_results: signed.send_with_results,
                                signable_transaction: None,
                            };
                            return self
                                .apply_p_module_responses(&p_hooks, finalized, &canonical_orig)
                                .await;
                        }
                        Err(e) => {
                            let _ = self
                                .inner
                                .abort_action(
                                    AbortActionArgs {
                                        reference: signable.reference.clone(),
                                    },
                                    Some(&canonical_orig),
                                )
                                .await;
                            return Err(e);
                        }
                    }
                }
            }

            // Two-step flow (caller asked for sign_and_process=false, has unsigned
            // inputs, or is admin): bind reference -> originator for sign/abort.
            {
                let now = std::time::Instant::now();
                let mut map = self.pending_actions.lock().await;
                if map.len() >= MAX_PENDING_ACTIONS && !map.contains_key(&signable.reference) {
                    map.retain(|_, p| now.duration_since(p.created_at) < PENDING_ACTION_TTL);
                    crate::utility::maybe_shrink_map(&mut map);
                    if map.len() >= MAX_PENDING_ACTIONS {
                        if let Some(oldest_ref) = map
                            .iter()
                            .min_by_key(|(_, p)| p.created_at)
                            .map(|(k, _)| k.clone())
                        {
                            map.remove(&oldest_ref);
                        }
                    }
                }
                map.insert(
                    signable.reference.clone(),
                    PendingAction {
                        originator: canonical_orig.clone(),
                        requested_outputs,
                        p_module_hooks: p_hooks.clone(),
                        created_at: now,
                        in_flight: false,
                    },
                );
            }
        }

        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    /// Enforces pending-action originator binding (P0-06) and post-sign output
    /// integrity verification.
    async fn sign_action(
        &self,
        args: SignActionArgs,
        originator: Option<&str>,
    ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));

        // Validate originator, reject concurrent duplicate sign_action calls,
        // and mark in_flight while keeping the entry intact so retryable
        // inner errors leave the pending action available for retry or abort.
        let (pending, mut in_flight_guard) = {
            let mut map = self.pending_actions.lock().await;
            if is_admin {
                if let Some(entry) = map.get_mut(&args.reference) {
                    if entry.in_flight {
                        return Err(bsv::wallet::error::WalletError::Protocol {
                            code: 4,
                            message: "Pending sign_action is already in flight".to_string(),
                        });
                    }
                    entry.in_flight = true;
                    (
                        Some(entry.clone()),
                        Some(PendingSignInFlightGuard {
                            pending_actions: Arc::clone(&self.pending_actions),
                            reference: args.reference.clone(),
                            armed: true,
                        }),
                    )
                } else {
                    (None, None)
                }
            } else {
                let entry = map.get_mut(&args.reference).ok_or_else(|| {
                    bsv::wallet::error::WalletError::Protocol {
                        code: 4,
                        message: "Unauthorized sign_action: unknown pending action reference"
                            .to_string(),
                    }
                })?;
                if entry.originator != canonical_orig {
                    return Err(bsv::wallet::error::WalletError::Protocol {
                        code: 4,
                        message: format!(
                            "Unauthorized sign_action: reference belongs to a different originator (caller: {canonical_orig})"
                        ),
                    });
                }
                if entry.in_flight {
                    return Err(bsv::wallet::error::WalletError::Protocol {
                        code: 4,
                        message: "Pending sign_action is already in flight".to_string(),
                    });
                }
                entry.in_flight = true;
                (
                    Some(entry.clone()),
                    Some(PendingSignInFlightGuard {
                        pending_actions: Arc::clone(&self.pending_actions),
                        reference: args.reference.clone(),
                        armed: true,
                    }),
                )
            }
        };

        let reference = args.reference.clone();
        let result = match self.inner.sign_action(args, Some(&canonical_orig)).await {
            Ok(res) => res,
            Err(err) => {
                if let Some(mut guard) = in_flight_guard.take() {
                    let mut map = self.pending_actions.lock().await;
                    if let Some(entry) = map.get_mut(&reference) {
                        entry.in_flight = false;
                    }
                    guard.disarm();
                }
                return Err(err);
            }
        };

        // Signing succeeded — remove the tracked pending action now and disarm guard.
        {
            let mut map = self.pending_actions.lock().await;
            map.remove(&reference);
            crate::utility::maybe_shrink_map(&mut map);
        }
        if let Some(mut guard) = in_flight_guard.take() {
            guard.disarm();
        }

        if let Some(ref p) = pending {
            if let Some(ref tx_bytes) = result.tx {
                verify_requested_outputs_present(tx_bytes, &p.requested_outputs)?;
            }
            return self
                .apply_p_module_responses(&p.p_module_hooks, result, &canonical_orig)
                .await;
        }

        Ok(result)
    }

    /// Enforces pending-action originator binding for non-admin callers (P0-06).
    async fn abort_action(
        &self,
        args: AbortActionArgs,
        originator: Option<&str>,
    ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));

        if is_admin {
            let mut map = self.pending_actions.lock().await;
            map.remove(&args.reference);
            crate::utility::maybe_shrink_map(&mut map);
        } else {
            let mut map = self.pending_actions.lock().await;
            let entry = map.get(&args.reference).ok_or_else(|| {
                bsv::wallet::error::WalletError::Protocol {
                    code: 4,
                    message: "Unauthorized abort_action: unknown pending action reference"
                        .to_string(),
                }
            })?;
            if entry.originator != canonical_orig {
                return Err(bsv::wallet::error::WalletError::Protocol {
                    code: 4,
                    message: format!(
                        "Unauthorized abort_action: reference belongs to a different originator (caller: {canonical_orig})"
                    ),
                });
            }
            map.remove(&args.reference);
            crate::utility::maybe_shrink_map(&mut map);
        }

        self.inner.abort_action(args, Some(&canonical_orig)).await
    }

    /// Enforces BRC-114 label parsing, rejects empty non-time labels for
    /// non-admin callers (P0-10), strips `admin*` labels from results, and
    /// decrypts metadata if configured.
    async fn list_actions(
        &self,
        args: ListActionsArgs,
        originator: Option<&str>,
    ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        let seek_permission = *args.seek_permission;
        let mut p_hooks: Vec<(String, PermissionRequest)> = Vec::new();

        if !is_admin {
            let parsed_brc114 =
                brc114::parse_brc114_action_time_labels(&args.labels).map_err(|e| {
                    bsv::wallet::error::WalletError::InvalidParameter(format!(
                        "Invalid BRC-114 time label: {e}"
                    ))
                })?;
            let remaining_labels = parsed_brc114.remaining_labels;

            // Non-admin callers MUST specify at least one non-time label to
            // prevent unfiltered wallet history enumeration (P0-10).
            if remaining_labels.is_empty() {
                return Err(bsv::wallet::error::WalletError::InvalidParameter(
                    "Non-admin list_actions requires at least one non-time label".to_string(),
                ));
            }

            ensure::ensure_label_access_with_options(
                self,
                &canonical_orig,
                &remaining_labels,
                "list",
                seek_permission,
            )
            .await?;

            for label in &remaining_labels {
                if let Some(scheme_id) = p_module::detect_p_module_scheme(label) {
                    p_hooks.push((
                        scheme_id.to_string(),
                        PermissionRequest {
                            permission_type: PermissionType::ProtocolPermission,
                            originator: canonical_orig.clone(),
                            privileged: Some(false),
                            protocol: Some(format!("action label {label}")),
                            security_level: Some(1),
                            counterparty: Some("self".to_string()),
                            basket_name: None,
                            cert_type: None,
                            cert_fields: None,
                            verifier: None,
                            amount: None,
                            description: Some(format!("Label access for \"{label}\" (list)")),
                            labels: Some(vec![label.clone()]),
                            is_new_user: false,
                        },
                    ));
                }
            }
        }

        let mut result = self.inner.list_actions(args, Some(&canonical_orig)).await?;

        // Strip admin* labels from returned actions for non-admin callers.
        if !is_admin {
            for action in &mut result.actions {
                if let Some(ref mut labels) = action.labels {
                    labels.retain(|l| !l.starts_with("admin"));
                }
            }
        }

        // Decrypt full action metadata if configured.
        if self.config.encrypt_wallet_metadata {
            for action in &mut result.actions {
                action.description = metadata::decrypt_action_metadata(
                    self.inner.as_ref(),
                    &action.description,
                    &self.admin_originator,
                )
                .await?;
                if let Some(ref mut inputs) = action.inputs {
                    for input in inputs {
                        input.input_description = metadata::decrypt_action_metadata(
                            self.inner.as_ref(),
                            &input.input_description,
                            &self.admin_originator,
                        )
                        .await?;
                    }
                }
                if let Some(ref mut outputs) = action.outputs {
                    for output in outputs {
                        output.output_description = metadata::decrypt_action_metadata(
                            self.inner.as_ref(),
                            &output.output_description,
                            &self.admin_originator,
                        )
                        .await?;
                        if let Some(ref instructions) = output.custom_instructions {
                            output.custom_instructions = Some(
                                metadata::decrypt_action_metadata(
                                    self.inner.as_ref(),
                                    instructions,
                                    &self.admin_originator,
                                )
                                .await?,
                            );
                        }
                    }
                }
            }
        }

        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    /// Enforces basket access, label access, P-module routing, and metadata
    /// encryption on internalized transactions (P0-01, P0-07, P2-02).
    async fn internalize_action(
        &self,
        mut args: InternalizeActionArgs,
        originator: Option<&str>,
    ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        let seek_permission = *args.seek_permission;
        let mut p_hooks: Vec<(String, PermissionRequest)> = Vec::new();

        if !is_admin {
            // 1. Check labels (blocks admin* & unregistered `p ` labels).
            if let Some(ref labels) = args.labels {
                ensure::ensure_label_access_with_options(
                    self,
                    &canonical_orig,
                    labels,
                    "apply",
                    seek_permission,
                )
                .await?;
                for label in labels {
                    if let Some(scheme_id) = p_module::detect_p_module_scheme(label) {
                        p_hooks.push((
                            scheme_id.to_string(),
                            PermissionRequest {
                                permission_type: PermissionType::ProtocolPermission,
                                originator: canonical_orig.clone(),
                                privileged: Some(false),
                                protocol: Some(format!("action label {label}")),
                                security_level: Some(1),
                                counterparty: Some("self".to_string()),
                                basket_name: None,
                                cert_type: None,
                                cert_fields: None,
                                verifier: None,
                                amount: None,
                                description: Some(format!("Label access for \"{label}\" (apply)")),
                                labels: Some(vec![label.clone()]),
                                is_new_user: false,
                            },
                        ));
                    }
                }
            }

            // 2. Check every output's basket insertion permission (blocks
            // `admin*`, `default`, `specOp*`, and unregistered `p ` baskets).
            for output in &args.outputs {
                match output {
                    InternalizeOutput::BasketInsertion { insertion, .. } => {
                        ensure::ensure_basket_access_with_options(
                            self,
                            &canonical_orig,
                            &insertion.basket,
                            "insertion",
                            seek_permission,
                        )
                        .await?;
                        if let Some(scheme_id) = p_module::detect_p_module_scheme(&insertion.basket)
                        {
                            p_hooks.push((
                                scheme_id.to_string(),
                                PermissionRequest {
                                    permission_type: PermissionType::BasketAccess,
                                    originator: canonical_orig.clone(),
                                    privileged: None,
                                    protocol: None,
                                    security_level: None,
                                    counterparty: None,
                                    basket_name: Some(insertion.basket.clone()),
                                    cert_type: None,
                                    cert_fields: None,
                                    verifier: None,
                                    amount: None,
                                    description: Some(format!(
                                        "Basket access for \"{}\" (insertion)",
                                        insertion.basket
                                    )),
                                    labels: None,
                                    is_new_user: false,
                                },
                            ));
                        }
                    }
                    InternalizeOutput::WalletPayment { .. } => {
                        // Incoming BRC-29 wallet payments do not target an
                        // arbitrary basket; allowed after label checks (TS parity).
                    }
                }
            }
        }

        // 3. Encrypt description & custom_instructions if configured.
        if self.config.encrypt_wallet_metadata {
            args.description = metadata::encrypt_action_metadata(
                self.inner.as_ref(),
                &args.description,
                &self.admin_originator,
            )
            .await?;
            for output in &mut args.outputs {
                if let InternalizeOutput::BasketInsertion { insertion, .. } = output {
                    if let Some(ref instructions) = insertion.custom_instructions {
                        insertion.custom_instructions = Some(
                            metadata::encrypt_action_metadata(
                                self.inner.as_ref(),
                                instructions,
                                &self.admin_originator,
                            )
                            .await?,
                        );
                    }
                }
            }
        }

        let result = self
            .inner
            .internalize_action(args, Some(&canonical_orig))
            .await?;
        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    // -----------------------------------------------------------------------
    // Output methods
    // -----------------------------------------------------------------------

    /// Checks basket access before delegating. Decrypts metadata if configured.
    async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        originator: Option<&str>,
    ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        let seek_permission = *args.seek_permission;
        ensure::ensure_basket_access_with_options(
            self,
            &canonical_orig,
            &args.basket,
            "listing",
            seek_permission,
        )
        .await?;

        let mut p_hooks = Vec::new();
        if !is_admin {
            if let Some(scheme_id) = p_module::detect_p_module_scheme(&args.basket) {
                p_hooks.push((
                    scheme_id.to_string(),
                    PermissionRequest {
                        permission_type: PermissionType::BasketAccess,
                        originator: canonical_orig.clone(),
                        privileged: None,
                        protocol: None,
                        security_level: None,
                        counterparty: None,
                        basket_name: Some(args.basket.clone()),
                        cert_type: None,
                        cert_fields: None,
                        verifier: None,
                        amount: None,
                        description: Some(format!(
                            "Basket access for \"{}\" (listing)",
                            args.basket
                        )),
                        labels: None,
                        is_new_user: false,
                    },
                ));
            }
        }

        let mut result = self.inner.list_outputs(args, Some(&canonical_orig)).await?;

        // Decrypt custom instructions metadata if configured
        if self.config.encrypt_wallet_metadata {
            for output in &mut result.outputs {
                if let Some(ref instructions) = output.custom_instructions {
                    output.custom_instructions = Some(
                        metadata::decrypt_action_metadata(
                            self.inner.as_ref(),
                            instructions,
                            &self.admin_originator,
                        )
                        .await?,
                    );
                }
            }
        }

        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    /// Checks basket access before delegating.
    async fn relinquish_output(
        &self,
        args: RelinquishOutputArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        ensure::ensure_basket_access_with_options(
            self,
            &canonical_orig,
            &args.basket,
            "relinquishing",
            true,
        )
        .await?;

        let mut p_hooks = Vec::new();
        if !is_admin {
            if let Some(scheme_id) = p_module::detect_p_module_scheme(&args.basket) {
                p_hooks.push((
                    scheme_id.to_string(),
                    PermissionRequest {
                        permission_type: PermissionType::BasketAccess,
                        originator: canonical_orig.clone(),
                        privileged: None,
                        protocol: None,
                        security_level: None,
                        counterparty: None,
                        basket_name: Some(args.basket.clone()),
                        cert_type: None,
                        cert_fields: None,
                        verifier: None,
                        amount: None,
                        description: Some(format!(
                            "Basket access for \"{}\" (relinquishing)",
                            args.basket
                        )),
                        labels: None,
                        is_new_user: false,
                    },
                ));
            }
        }

        let result = self
            .inner
            .relinquish_output(args, Some(&canonical_orig))
            .await?;
        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    // -----------------------------------------------------------------------
    // Key/Crypto methods
    // -----------------------------------------------------------------------

    /// Checks protocol permission for both `identity_key: true` (`[1, "identity key retrieval"]`)
    /// and protocol-derived public keys (P0-10).
    async fn get_public_key(
        &self,
        args: GetPublicKeyArgs,
        originator: Option<&str>,
    ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        let seek_permission = args.seek_permission.unwrap_or(true);
        let mut p_hooks = Vec::new();

        if args.identity_key {
            ensure::ensure_protocol_permission_with_options(
                self,
                &canonical_orig,
                "identity key retrieval",
                1,
                "self",
                args.privileged,
                "publicKey",
                seek_permission,
            )
            .await?;
        } else if let Some(ref proto) = args.protocol_id {
            let (name, sec) = protocol_info(proto);
            let cpty = args
                .counterparty
                .as_ref()
                .map(counterparty_str)
                .unwrap_or_default();
            ensure::ensure_protocol_permission_with_options(
                self,
                &canonical_orig,
                &name,
                sec,
                &cpty,
                args.privileged,
                "publicKey",
                seek_permission,
            )
            .await?;
            if !is_admin {
                if let Some(scheme_id) = p_module::detect_p_module_scheme(&name) {
                    p_hooks.push((
                        scheme_id.to_string(),
                        PermissionRequest {
                            permission_type: PermissionType::ProtocolPermission,
                            originator: canonical_orig.clone(),
                            privileged: Some(args.privileged),
                            protocol: Some(name),
                            security_level: Some(sec),
                            counterparty: Some(cpty),
                            basket_name: None,
                            cert_type: None,
                            cert_fields: None,
                            verifier: None,
                            amount: None,
                            description: Some("Public key retrieval".to_string()),
                            labels: None,
                            is_new_user: false,
                        },
                    ));
                }
            }
        } else if !is_admin {
            return Err(bsv::wallet::error::WalletError::InvalidParameter(
                "get_public_key requires either identity_key=true or protocol_id".to_string(),
            ));
        }

        let result = self
            .inner
            .get_public_key(args, Some(&canonical_orig))
            .await?;
        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    /// Checks protocol permission for counterparty key linkage revelation,
    /// scoped to the verifier as counterparty (P0-10).
    async fn reveal_counterparty_key_linkage(
        &self,
        args: RevealCounterpartyKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let cpty_hex = args.counterparty.to_der_hex();
        let verifier_hex = args.verifier.to_der_hex();
        let privileged = args.privileged.unwrap_or(false);
        let proto_name = format!("counterparty key linkage revelation {cpty_hex}");
        ensure::ensure_protocol_permission_with_options(
            self,
            &canonical_orig,
            &proto_name,
            2,
            &verifier_hex,
            privileged,
            "keyLinkage",
            true,
        )
        .await?;
        self.inner
            .reveal_counterparty_key_linkage(args, Some(&canonical_orig))
            .await
    }

    /// Checks dedicated key-linkage protocol permission scoped to verifier,
    /// and blocks admin / P-module protocols outright (P0-10).
    async fn reveal_specific_key_linkage(
        &self,
        args: RevealSpecificKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        let (target_proto, _sec) = protocol_info(&args.protocol_id);

        if !is_admin
            && (ensure::is_admin_protocol(&target_proto)
                || p_module::is_p_module_name(&target_proto))
        {
            return Err(bsv::wallet::error::WalletError::NotImplemented(format!(
                "Specific key linkage revelation is forbidden for reserved protocol \"{target_proto}\"."
            )));
        }

        let verifier_hex = args.verifier.to_der_hex();
        let privileged = args.privileged.unwrap_or(false);
        let key_scope = if args.key_id.is_empty() {
            "all"
        } else {
            args.key_id.as_str()
        };
        let linkage_proto = format!("specific key linkage revelation {target_proto} {key_scope}");
        ensure::ensure_protocol_permission_with_options(
            self,
            &canonical_orig,
            &linkage_proto,
            2,
            &verifier_hex,
            privileged,
            "keyLinkage",
            true,
        )
        .await?;
        self.inner
            .reveal_specific_key_linkage(args, Some(&canonical_orig))
            .await
    }

    /// Checks protocol permission for encryption.
    async fn encrypt(
        &self,
        args: EncryptArgs,
        originator: Option<&str>,
    ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        let seek_permission = args.seek_permission.unwrap_or(true);
        ensure::ensure_protocol_permission_with_options(
            self,
            &canonical_orig,
            &name,
            sec,
            &cpty,
            args.privileged,
            "encrypting",
            seek_permission,
        )
        .await?;

        let mut p_hooks = Vec::new();
        if !is_admin {
            if let Some(scheme_id) = p_module::detect_p_module_scheme(&name) {
                p_hooks.push((
                    scheme_id.to_string(),
                    PermissionRequest {
                        permission_type: PermissionType::ProtocolPermission,
                        originator: canonical_orig.clone(),
                        privileged: Some(args.privileged),
                        protocol: Some(name),
                        security_level: Some(sec),
                        counterparty: Some(cpty),
                        basket_name: None,
                        cert_type: None,
                        cert_fields: None,
                        verifier: None,
                        amount: None,
                        description: Some("Encryption".to_string()),
                        labels: None,
                        is_new_user: false,
                    },
                ));
            }
        }

        let result = self.inner.encrypt(args, Some(&canonical_orig)).await?;
        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    /// Checks protocol permission for decryption.
    async fn decrypt(
        &self,
        args: DecryptArgs,
        originator: Option<&str>,
    ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        let seek_permission = args.seek_permission.unwrap_or(true);
        ensure::ensure_protocol_permission_with_options(
            self,
            &canonical_orig,
            &name,
            sec,
            &cpty,
            args.privileged,
            "decryption",
            seek_permission,
        )
        .await?;

        let mut p_hooks = Vec::new();
        if !is_admin {
            if let Some(scheme_id) = p_module::detect_p_module_scheme(&name) {
                p_hooks.push((
                    scheme_id.to_string(),
                    PermissionRequest {
                        permission_type: PermissionType::ProtocolPermission,
                        originator: canonical_orig.clone(),
                        privileged: Some(args.privileged),
                        protocol: Some(name),
                        security_level: Some(sec),
                        counterparty: Some(cpty),
                        basket_name: None,
                        cert_type: None,
                        cert_fields: None,
                        verifier: None,
                        amount: None,
                        description: Some("Decryption".to_string()),
                        labels: None,
                        is_new_user: false,
                    },
                ));
            }
        }

        let result = self.inner.decrypt(args, Some(&canonical_orig)).await?;
        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    /// Checks protocol permission for HMAC creation.
    async fn create_hmac(
        &self,
        args: CreateHmacArgs,
        originator: Option<&str>,
    ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        let seek_permission = args.seek_permission.unwrap_or(true);
        ensure::ensure_protocol_permission_with_options(
            self,
            &canonical_orig,
            &name,
            sec,
            &cpty,
            args.privileged,
            "hmac",
            seek_permission,
        )
        .await?;

        let mut p_hooks = Vec::new();
        if !is_admin {
            if let Some(scheme_id) = p_module::detect_p_module_scheme(&name) {
                p_hooks.push((
                    scheme_id.to_string(),
                    PermissionRequest {
                        permission_type: PermissionType::ProtocolPermission,
                        originator: canonical_orig.clone(),
                        privileged: Some(args.privileged),
                        protocol: Some(name),
                        security_level: Some(sec),
                        counterparty: Some(cpty),
                        basket_name: None,
                        cert_type: None,
                        cert_fields: None,
                        verifier: None,
                        amount: None,
                        description: Some("HMAC creation".to_string()),
                        labels: None,
                        is_new_user: false,
                    },
                ));
            }
        }

        let result = self.inner.create_hmac(args, Some(&canonical_orig)).await?;
        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    /// Checks protocol permission for HMAC verification.
    async fn verify_hmac(
        &self,
        args: VerifyHmacArgs,
        originator: Option<&str>,
    ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        let seek_permission = args.seek_permission.unwrap_or(true);
        ensure::ensure_protocol_permission_with_options(
            self,
            &canonical_orig,
            &name,
            sec,
            &cpty,
            args.privileged,
            "hmacVerification",
            seek_permission,
        )
        .await?;

        let mut p_hooks = Vec::new();
        if !is_admin {
            if let Some(scheme_id) = p_module::detect_p_module_scheme(&name) {
                p_hooks.push((
                    scheme_id.to_string(),
                    PermissionRequest {
                        permission_type: PermissionType::ProtocolPermission,
                        originator: canonical_orig.clone(),
                        privileged: Some(args.privileged),
                        protocol: Some(name),
                        security_level: Some(sec),
                        counterparty: Some(cpty),
                        basket_name: None,
                        cert_type: None,
                        cert_fields: None,
                        verifier: None,
                        amount: None,
                        description: Some("HMAC verification".to_string()),
                        labels: None,
                        is_new_user: false,
                    },
                ));
            }
        }

        let result = self.inner.verify_hmac(args, Some(&canonical_orig)).await?;
        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    /// Checks protocol permission for signature creation.
    async fn create_signature(
        &self,
        args: CreateSignatureArgs,
        originator: Option<&str>,
    ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        let seek_permission = args.seek_permission.unwrap_or(true);
        ensure::ensure_protocol_permission_with_options(
            self,
            &canonical_orig,
            &name,
            sec,
            &cpty,
            args.privileged,
            "signing",
            seek_permission,
        )
        .await?;

        let mut p_hooks = Vec::new();
        if !is_admin {
            if let Some(scheme_id) = p_module::detect_p_module_scheme(&name) {
                p_hooks.push((
                    scheme_id.to_string(),
                    PermissionRequest {
                        permission_type: PermissionType::ProtocolPermission,
                        originator: canonical_orig.clone(),
                        privileged: Some(args.privileged),
                        protocol: Some(name),
                        security_level: Some(sec),
                        counterparty: Some(cpty),
                        basket_name: None,
                        cert_type: None,
                        cert_fields: None,
                        verifier: None,
                        amount: None,
                        description: Some("Signature creation".to_string()),
                        labels: None,
                        is_new_user: false,
                    },
                ));
            }
        }

        let result = self
            .inner
            .create_signature(args, Some(&canonical_orig))
            .await?;
        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    /// Checks protocol permission for signature verification.
    async fn verify_signature(
        &self,
        args: VerifySignatureArgs,
        originator: Option<&str>,
    ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let is_admin = self.is_admin(Some(&canonical_orig));
        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        let seek_permission = args.seek_permission.unwrap_or(true);
        ensure::ensure_protocol_permission_with_options(
            self,
            &canonical_orig,
            &name,
            sec,
            &cpty,
            args.privileged,
            "signatureVerification",
            seek_permission,
        )
        .await?;

        let mut p_hooks = Vec::new();
        if !is_admin {
            if let Some(scheme_id) = p_module::detect_p_module_scheme(&name) {
                p_hooks.push((
                    scheme_id.to_string(),
                    PermissionRequest {
                        permission_type: PermissionType::ProtocolPermission,
                        originator: canonical_orig.clone(),
                        privileged: Some(args.privileged),
                        protocol: Some(name),
                        security_level: Some(sec),
                        counterparty: Some(cpty),
                        basket_name: None,
                        cert_type: None,
                        cert_fields: None,
                        verifier: None,
                        amount: None,
                        description: Some("Signature verification".to_string()),
                        labels: None,
                        is_new_user: false,
                    },
                ));
            }
        }

        let result = self
            .inner
            .verify_signature(args, Some(&canonical_orig))
            .await?;
        self.apply_p_module_responses(&p_hooks, result, &canonical_orig)
            .await
    }

    // -----------------------------------------------------------------------
    // Certificate methods
    // -----------------------------------------------------------------------

    /// Checks protocol permission for certificate acquisition before delegating.
    async fn acquire_certificate(
        &self,
        args: AcquireCertificateArgs,
        originator: Option<&str>,
    ) -> Result<Certificate, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        if self.config.require_certificate_access_for_acquisition {
            let cert_type_str = BASE64_STANDARD.encode(args.cert_type.0);
            ensure::ensure_protocol_permission_with_options(
                self,
                &canonical_orig,
                &format!("certificate acquisition {cert_type_str}"),
                1,
                "self",
                args.privileged,
                "generic",
                true,
            )
            .await?;
        }
        self.inner
            .acquire_certificate(args, Some(&canonical_orig))
            .await
    }

    /// Checks protocol permission for certificate listing before delegating.
    async fn list_certificates(
        &self,
        args: ListCertificatesArgs,
        originator: Option<&str>,
    ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        if self.config.require_certificate_access_for_listing {
            ensure::ensure_protocol_permission_with_options(
                self,
                &canonical_orig,
                "certificate list",
                1,
                "self",
                *args.privileged,
                "generic",
                true,
            )
            .await?;
        }
        self.inner
            .list_certificates(args, Some(&canonical_orig))
            .await
    }

    /// Checks certificate access permission (including `fields_to_reveal` subset)
    /// before proving a certificate (P0-09, P1-11).
    async fn prove_certificate(
        &self,
        args: ProveCertificateArgs,
        originator: Option<&str>,
    ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let cert_type_str = args
            .certificate
            .cert_type
            .as_ref()
            .map(|ct| BASE64_STANDARD.encode(ct.0))
            .unwrap_or_default();
        let verifier_hex = args.verifier.to_der_hex();
        ensure::ensure_certificate_access_with_options(
            self,
            &canonical_orig,
            &cert_type_str,
            Some(&args.fields_to_reveal),
            Some(&verifier_hex),
            *args.privileged,
            "proving",
            true,
        )
        .await?;
        self.inner
            .prove_certificate(args, Some(&canonical_orig))
            .await
    }

    /// Checks protocol permission for certificate relinquishment before delegating.
    async fn relinquish_certificate(
        &self,
        args: RelinquishCertificateArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        if self.config.require_certificate_access_for_relinquishing {
            let cert_type_str = BASE64_STANDARD.encode(args.cert_type.0);
            ensure::ensure_protocol_permission_with_options(
                self,
                &canonical_orig,
                &format!("certificate relinquishment {cert_type_str}"),
                1,
                "self",
                false,
                "generic",
                true,
            )
            .await?;
        }
        self.inner
            .relinquish_certificate(args, Some(&canonical_orig))
            .await
    }

    // -----------------------------------------------------------------------
    // Discovery methods
    // -----------------------------------------------------------------------

    /// Uses DPACP `[1, "identity resolution"]` (matching TS parity, P1-10).
    async fn discover_by_identity_key(
        &self,
        args: DiscoverByIdentityKeyArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let seek_permission = args.seek_permission.unwrap_or(true);
        if self.config.require_certificate_access_for_discovery {
            ensure::ensure_protocol_permission_with_options(
                self,
                &canonical_orig,
                "identity resolution",
                1,
                "self",
                false,
                "generic",
                seek_permission,
            )
            .await?;
        }
        self.inner
            .discover_by_identity_key(args, Some(&canonical_orig))
            .await
    }

    /// Uses DPACP `[1, "identity resolution"]` (matching TS parity, P1-10).
    async fn discover_by_attributes(
        &self,
        args: DiscoverByAttributesArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
        let canonical_orig = require_canonical_originator(originator)?;
        let seek_permission = args.seek_permission.unwrap_or(true);
        if self.config.require_certificate_access_for_discovery {
            ensure::ensure_protocol_permission_with_options(
                self,
                &canonical_orig,
                "identity resolution",
                1,
                "self",
                false,
                "generic",
                seek_permission,
            )
            .await?;
        }
        self.inner
            .discover_by_attributes(args, Some(&canonical_orig))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WalletError;

    // -----------------------------------------------------------------------
    // MockWalletInterface
    // -----------------------------------------------------------------------

    /// Simple mock wallet for testing the permissions manager.
    /// All methods return `NotImplemented` except `is_authenticated` (returns true).
    struct MockWalletInterface;

    #[async_trait]
    impl WalletInterface for MockWalletInterface {
        async fn is_authenticated(
            &self,
            _originator: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            Ok(AuthenticatedResult {
                authenticated: true,
            })
        }

        async fn wait_for_authentication(
            &self,
            _originator: Option<&str>,
        ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "wait_for_authentication".into(),
            ))
        }

        async fn get_height(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "get_height".into(),
            ))
        }

        async fn get_header_for_height(
            &self,
            _args: GetHeaderArgs,
            _originator: Option<&str>,
        ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "get_header_for_height".into(),
            ))
        }

        async fn get_network(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "get_network".into(),
            ))
        }

        async fn get_version(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "get_version".into(),
            ))
        }

        async fn create_action(
            &self,
            _args: CreateActionArgs,
            _originator: Option<&str>,
        ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "create_action".into(),
            ))
        }

        async fn sign_action(
            &self,
            _args: SignActionArgs,
            _originator: Option<&str>,
        ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "sign_action".into(),
            ))
        }

        async fn abort_action(
            &self,
            _args: AbortActionArgs,
            _originator: Option<&str>,
        ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "abort_action".into(),
            ))
        }

        async fn list_actions(
            &self,
            _args: ListActionsArgs,
            _originator: Option<&str>,
        ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "list_actions".into(),
            ))
        }

        async fn internalize_action(
            &self,
            _args: InternalizeActionArgs,
            _originator: Option<&str>,
        ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "internalize_action".into(),
            ))
        }

        async fn list_outputs(
            &self,
            _args: ListOutputsArgs,
            _originator: Option<&str>,
        ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "list_outputs".into(),
            ))
        }

        async fn relinquish_output(
            &self,
            _args: RelinquishOutputArgs,
            _originator: Option<&str>,
        ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "relinquish_output".into(),
            ))
        }

        async fn get_public_key(
            &self,
            _args: GetPublicKeyArgs,
            _originator: Option<&str>,
        ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "get_public_key".into(),
            ))
        }

        async fn reveal_counterparty_key_linkage(
            &self,
            _args: RevealCounterpartyKeyLinkageArgs,
            _originator: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "reveal_counterparty_key_linkage".into(),
            ))
        }

        async fn reveal_specific_key_linkage(
            &self,
            _args: RevealSpecificKeyLinkageArgs,
            _originator: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "reveal_specific_key_linkage".into(),
            ))
        }

        async fn encrypt(
            &self,
            _args: EncryptArgs,
            _originator: Option<&str>,
        ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "encrypt".into(),
            ))
        }

        async fn decrypt(
            &self,
            _args: DecryptArgs,
            _originator: Option<&str>,
        ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "decrypt".into(),
            ))
        }

        async fn create_hmac(
            &self,
            _args: CreateHmacArgs,
            _originator: Option<&str>,
        ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "create_hmac".into(),
            ))
        }

        async fn verify_hmac(
            &self,
            _args: VerifyHmacArgs,
            _originator: Option<&str>,
        ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "verify_hmac".into(),
            ))
        }

        async fn create_signature(
            &self,
            _args: CreateSignatureArgs,
            _originator: Option<&str>,
        ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "create_signature".into(),
            ))
        }

        async fn verify_signature(
            &self,
            _args: VerifySignatureArgs,
            _originator: Option<&str>,
        ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "verify_signature".into(),
            ))
        }

        async fn acquire_certificate(
            &self,
            _args: AcquireCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<Certificate, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "acquire_certificate".into(),
            ))
        }

        async fn list_certificates(
            &self,
            _args: ListCertificatesArgs,
            _originator: Option<&str>,
        ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "list_certificates".into(),
            ))
        }

        async fn prove_certificate(
            &self,
            _args: ProveCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "prove_certificate".into(),
            ))
        }

        async fn relinquish_certificate(
            &self,
            _args: RelinquishCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "relinquish_certificate".into(),
            ))
        }

        async fn discover_by_identity_key(
            &self,
            _args: DiscoverByIdentityKeyArgs,
            _originator: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "discover_by_identity_key".into(),
            ))
        }

        async fn discover_by_attributes(
            &self,
            _args: DiscoverByAttributesArgs,
            _originator: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "discover_by_attributes".into(),
            ))
        }
    }

    fn make_manager(admin: &str) -> WalletPermissionsManager {
        WalletPermissionsManager::new(
            Arc::new(MockWalletInterface),
            admin.to_string(),
            PermissionsManagerConfig::default(),
        )
    }

    #[tokio::test]
    async fn test_admin_bypasses_all() {
        let mgr = make_manager("admin.example.com");
        // Admin originator should pass through to inner wallet
        let result = mgr.is_authenticated(Some("admin.example.com")).await;
        assert!(result.is_ok());
        let auth = result.unwrap();
        assert!(auth.authenticated);
    }

    #[tokio::test]
    async fn test_non_admin_delegates() {
        let mgr = make_manager("admin.example.com");
        // Non-admin originator should also delegate (stubs pass through)
        let result = mgr.is_authenticated(Some("other.example.com")).await;
        assert!(result.is_ok());
        let auth = result.unwrap();
        assert!(auth.authenticated);
    }

    #[tokio::test]
    async fn test_p_module_registration() {
        let mut mgr = make_manager("admin.example.com");
        assert!(mgr.permission_modules.is_empty());

        // Create a simple test module
        struct TestModule;

        #[async_trait]
        impl PermissionsModule for TestModule {
            async fn on_request(
                &self,
                _request: &types::PermissionRequest,
                _originator: &str,
            ) -> Result<types::PermissionResponse, WalletError> {
                Ok(types::PermissionResponse::EphemeralGrant)
            }

            async fn on_response(
                &self,
                _request: &types::PermissionRequest,
                result: serde_json::Value,
                _originator: &str,
            ) -> Result<serde_json::Value, WalletError> {
                Ok(result)
            }
        }

        mgr.register_module("test-scheme".to_string(), Arc::new(TestModule));
        assert_eq!(mgr.permission_modules.len(), 1);
        assert!(mgr.permission_modules.contains_key("test-scheme"));
        assert!(mgr.has_permission_module("test-scheme"));
        assert!(!mgr.has_permission_module("other-scheme"));
    }

    #[tokio::test]
    async fn test_admin_normalization() {
        // Admin with port 443 should be normalized to canonical portless domain
        let mgr = make_manager("ADMIN.EXAMPLE.COM:443");
        assert!(mgr.is_admin(Some("admin.example.com")));
        assert!(mgr.is_admin(Some("ADMIN.EXAMPLE.COM")));
        assert!(mgr.is_admin(Some("admin.example.com:8080")));
        assert!(!mgr.is_admin(Some("https://admin.example.com:443")));
        assert!(!mgr.is_admin(Some("evil.com@admin.example.com/foo")));
        assert!(!mgr.is_admin(Some("other.com")));
        assert!(!mgr.is_admin(None));
    }

    #[tokio::test]
    async fn test_admin_originator_accessor() {
        let mgr = make_manager("admin.example.com");
        assert_eq!(mgr.admin_originator(), "admin.example.com");
    }

    #[tokio::test]
    async fn test_deny_permission_via_manager() {
        let mgr = make_manager("admin.example.com");
        let req = types::PermissionRequest {
            permission_type: types::PermissionType::ProtocolPermission,
            originator: "example.com".to_string(),
            privileged: None,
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
        };
        let resp = mgr.deny_permission(&req);
        match resp {
            types::PermissionResponse::Deny { reason } => {
                assert!(reason.contains("Protocol permission denied"));
            }
            _ => panic!("Expected Deny response"),
        }
    }
}

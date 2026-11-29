//! Permission management for wallet operations.
//!
//! Provides the `WalletPermissionsManager` which wraps an inner
//! `WalletInterface` implementation and intercepts calls to enforce
//! permission checks based on originator identity.
//!
//! ## Known difference from TypeScript `getVersion`
//!
//! Unlike `@bsv/wallet-toolbox-client`, which installs a built-in
//! `brc177-nosend` permission module (advertising `brc177-nosend=2` in
//! `getVersion`), Rust installs no built-in `brc177-nosend` module. Unless a
//! caller registers one explicitly, `get_version` output will differ from
//! TypeScript by the absence of that attribute.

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

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use indexmap::IndexMap;

use bsv::transaction::beef::Beef;
use bsv::transaction::transaction_input::TransactionInput;
use bsv::transaction::Transaction;

use bsv::wallet::interfaces::{
    AbortActionArgs, AbortActionResult, AcquireCertificateArgs, ActionResultStatus,
    AuthenticatedResult, Certificate, CreateActionArgs, CreateActionOptions, CreateActionResult,
    CreateHmacArgs, CreateHmacResult, CreateSignatureArgs, CreateSignatureResult, DecryptArgs,
    DecryptResult, DiscoverByAttributesArgs, DiscoverByIdentityKeyArgs, DiscoverCertificatesResult,
    EncryptArgs, EncryptResult, GetHeaderArgs, GetHeaderResult, GetHeightResult, GetNetworkResult,
    GetPublicKeyArgs, GetPublicKeyResult, GetVersionResult, InternalizeActionArgs,
    InternalizeActionResult, InternalizeOutput, ListActionsArgs, ListActionsResult,
    ListCertificatesArgs, ListCertificatesResult, ListOutputsArgs, ListOutputsResult,
    ProveCertificateArgs, ProveCertificateResult, RelinquishCertificateArgs,
    RelinquishCertificateResult, RelinquishOutputArgs, RelinquishOutputResult,
    RevealCounterpartyKeyLinkageArgs, RevealCounterpartyKeyLinkageResult,
    RevealSpecificKeyLinkageArgs, RevealSpecificKeyLinkageResult, SendWithResult, SignActionArgs,
    SignActionOptions, SignActionResult, SignActionSpend, VerifyHmacArgs, VerifyHmacResult,
    VerifySignatureArgs, VerifySignatureResult, WalletInterface,
};
use bsv::wallet::types::{BooleanDefaultFalse, BooleanDefaultTrue};

use config::PermissionsManagerConfig;
pub use p_module::{
    with_brc205_capabilities, PermissionsModule, PermissionsModuleAction, PermissionsModuleArgs,
    PermissionsModuleNext, PermissionsModuleRequest, PermissionsModuleResponseContext,
    PermissionsModuleResult,
};
use types::{
    GroupedPermissions, PermissionRequest, PermissionResponse, PermissionToken, PermissionType,
};

// ---------------------------------------------------------------------------
// WalletPermissionsManager
// ---------------------------------------------------------------------------

struct NoSendActionRecord {
    originator: String,
    references: HashSet<Vec<u8>>,
}

/// Pending action and signed `noSend` state tracked across `createAction`,
/// `signAction`, and `abortAction`.
///
/// Entries are not expired or bounded (matching TypeScript `WalletPermissionsManager`).
#[derive(Default)]
struct PendingActionState {
    originators: HashMap<Vec<u8>, String>,
    /// Blocked references after a failed authorization or signing step.
    ///
    /// A concurrent failed `signAction` on a reference already signed and cleared
    /// by another call can leave that reference blocked if the wallet refuses to
    /// abort it (matching TypeScript `WalletPermissionsManager`).
    blocked: HashSet<Vec<u8>>,
    no_send: HashSet<Vec<u8>>,
    modules: HashMap<Vec<u8>, Vec<Arc<dyn PermissionsModule>>>,
    create_args: HashMap<Vec<u8>, CreateActionArgs>,
    templates: HashMap<Vec<u8>, Transaction>,
    no_send_actions: HashMap<String, NoSendActionRecord>,
    no_send_action_references: HashMap<Vec<u8>, String>,
}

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
    /// Pending `createAction` state keyed by `signableTransaction.reference`.
    ///
    /// Pending entries are not expired (matching TypeScript), and a concurrent
    /// failed `signAction` can leave an already-cleared reference in `blocked`
    /// (matching TypeScript).
    pending_actions: Mutex<PendingActionState>,
    /// Optional async callbacks for permission request events.
    callbacks: Option<Arc<dyn callbacks::PermissionCallbacks>>,
    /// Permission cache for manifest entries, recent grants, and deduplication.
    cache: cache::PermissionCache,
}

impl WalletPermissionsManager {
    /// Create a new `WalletPermissionsManager` wrapping the given wallet.
    ///
    /// The `admin_originator` domain (normalized) will bypass all permission
    /// checks for all methods.
    pub fn new(
        inner: Arc<dyn WalletInterface + Send + Sync>,
        admin_originator: String,
        config: PermissionsManagerConfig,
    ) -> Self {
        let normalized_admin = originator::normalize_originator(&admin_originator);
        Self {
            inner,
            admin_originator: if normalized_admin.is_empty() {
                admin_originator
            } else {
                normalized_admin
            },
            config,
            permission_modules: HashMap::new(),
            pending_actions: Mutex::new(PendingActionState::default()),
            callbacks: None,
            cache: cache::PermissionCache::new(),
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
    /// When a protocol or basket name starts with `"p <scheme_id>"`, the
    /// corresponding module's `on_request`/`on_response` methods will be called.
    pub fn register_module(&mut self, scheme_id: String, module: Arc<dyn PermissionsModule>) {
        self.permission_modules.insert(scheme_id, module);
    }

    /// Check if a P-Module is registered for the given scheme ID.
    pub fn has_permission_module(&self, scheme_id: &str) -> bool {
        self.permission_modules.contains_key(scheme_id)
    }

    /// Look up and record a P-module by `scheme_id`, returning an error if unregistered.
    fn add_p_module_by_scheme(
        &self,
        scheme_id: &str,
        kind: &str,
        out: &mut IndexMap<String, Arc<dyn PermissionsModule>>,
    ) -> Result<(), bsv::wallet::error::WalletError> {
        if out.contains_key(scheme_id) {
            return Ok(());
        }
        let module = self
            .permission_modules
            .get(scheme_id)
            .cloned()
            .ok_or_else(|| {
                bsv::wallet::error::WalletError::InvalidParameter(format!(
                    "Unsupported P-{kind} scheme: p {scheme_id}"
                ))
            })?;
        out.insert(scheme_id.to_string(), module);
        Ok(())
    }

    /// Splits labels into non-P labels and registers any P-modules referenced by
    /// BRC-111 P-labels (`p <moduleId> <payload>`).
    fn split_labels_by_permission_module(
        &self,
        labels: Option<&[String]>,
        out: &mut IndexMap<String, Arc<dyn PermissionsModule>>,
    ) -> Result<Vec<String>, bsv::wallet::error::WalletError> {
        let mut non_p_labels = Vec::new();
        let Some(labels) = labels else {
            return Ok(non_p_labels);
        };
        for label in labels {
            if let Some(remainder) = label.strip_prefix("p ") {
                let Some(sep) = remainder.find(' ') else {
                    return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                        "Invalid P-label format: {label}"
                    )));
                };
                if sep == 0 || sep == remainder.len() - 1 || remainder.as_bytes()[sep + 1] == b' ' {
                    return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                        "Invalid P-label format: {label}"
                    )));
                }
                let scheme_id = &remainder[..sep];
                self.add_p_module_by_scheme(scheme_id, "label", out)?;
            } else {
                non_p_labels.push(label.clone());
            }
        }
        Ok(non_p_labels)
    }

    /// Delegates a single-scheme P-protocol or P-basket request to its registered
    /// [`PermissionsModule`], following TypeScript `delegateToPModuleIfNeeded`.
    ///
    /// When the module handles the request via [`PermissionsModule::handle_request`],
    /// `on_request` and `on_response` are not invoked. Otherwise the manager runs
    /// `on_request` -> `underlying_call` -> `on_response`.
    async fn delegate_to_p_module<F, Fut>(
        &self,
        basket_or_protocol_name: &str,
        method: &str,
        args: PermissionsModuleArgs,
        originator: &str,
        underlying_call: F,
    ) -> Result<PermissionsModuleResult, bsv::wallet::error::WalletError>
    where
        F: FnOnce(PermissionsModuleArgs) -> Fut + Send + 'static,
        Fut: std::future::Future<
                Output = Result<PermissionsModuleResult, bsv::wallet::error::WalletError>,
            > + Send
            + 'static,
    {
        let scheme_id = p_module::extract_p_scheme(basket_or_protocol_name);
        let module = self
            .permission_modules
            .get(scheme_id)
            .cloned()
            .ok_or_else(|| {
                bsv::wallet::error::WalletError::InvalidParameter(format!(
                    "Unsupported P-module scheme: p {scheme_id}"
                ))
            })?;

        let request = PermissionsModuleRequest {
            method: method.to_string(),
            args,
            originator: originator.to_string(),
            action: None,
        };

        let next_slot: Arc<Mutex<Option<p_module::NextFn>>> =
            Arc::new(Mutex::new(Some(Box::new(move |a| {
                Box::pin(underlying_call(a))
            }))));
        let next = PermissionsModuleNext::from_slot(scheme_id.to_string(), Arc::clone(&next_slot));

        if let Some(handled) = module.handle_request(&request, next).await? {
            let _ = next_slot.lock().unwrap().take();
            return Ok(handled);
        }

        let transformed_args = module.on_request(request).await?;
        let call = next_slot.lock().unwrap().take().ok_or_else(|| {
            bsv::wallet::error::WalletError::Internal(format!(
                "P-module p {scheme_id} invoked next and returned None from handle_request"
            ))
        })?;
        let raw_result = call(transformed_args).await?;
        module
            .on_response(
                raw_result,
                PermissionsModuleResponseContext {
                    method: method.to_string(),
                    originator: originator.to_string(),
                    action: None,
                },
            )
            .await
    }

    /// Enforces `signAndProcess=false` unless the admin originator explicitly requests `true`.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.enforceSignAndProcess`.
    fn enforce_sign_and_process(
        &self,
        options: Option<CreateActionOptions>,
        originator: Option<&str>,
    ) -> Result<CreateActionOptions, bsv::wallet::error::WalletError> {
        let mut modified = options.unwrap_or_else(|| CreateActionOptions {
            sign_and_process: BooleanDefaultTrue::none(),
            accept_delayed_broadcast: BooleanDefaultTrue::none(),
            trust_self: None,
            known_txids: None,
            return_txid_only: BooleanDefaultFalse::none(),
            no_send: BooleanDefaultFalse::none(),
            no_send_change: None,
            send_with: None,
            randomize_outputs: BooleanDefaultTrue::none(),
        });
        if modified.sign_and_process.0 != Some(true) {
            modified.sign_and_process = BooleanDefaultTrue(Some(false));
        } else if !self.is_admin(originator) {
            return Err(bsv::wallet::error::WalletError::InvalidParameter(
                "Only the admin originator can set signAndProcess=true explicitly.".to_string(),
            ));
        }
        Ok(modified)
    }

    /// Binds a pending signable action reference to its originator and any P-modules.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.bindPendingAction`.
    fn bind_pending_action(
        &self,
        reference: Vec<u8>,
        originator: &str,
        no_send: bool,
        p_modules: Vec<Arc<dyn PermissionsModule>>,
        create_args: Option<CreateActionArgs>,
    ) -> Result<(), bsv::wallet::error::WalletError> {
        let mut state = self.pending_actions.lock().unwrap();
        if state.originators.contains_key(&reference) {
            return Err(bsv::wallet::error::WalletError::Internal(
                "The action reference is already pending.".to_string(),
            ));
        }
        state
            .originators
            .insert(reference.clone(), originator.to_string());
        if no_send {
            state.no_send.insert(reference.clone());
        }
        if !p_modules.is_empty() {
            state.modules.insert(reference.clone(), p_modules);
            if let Some(ca) = create_args {
                state.create_args.insert(reference, ca);
            }
        }
        Ok(())
    }

    /// Verifies that `reference` was issued to `originator` and is not blocked.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.assertPendingActionOriginator`.
    fn assert_pending_action_originator(
        &self,
        reference: &[u8],
        originator: &str,
        allow_blocked: bool,
    ) -> Result<(), bsv::wallet::error::WalletError> {
        let state = self.pending_actions.lock().unwrap();
        if !allow_blocked && state.blocked.contains(reference) {
            return Err(bsv::wallet::error::WalletError::Internal(
                "This action was blocked after a failed authorization check.".to_string(),
            ));
        }
        let Some(expected) = state.originators.get(reference) else {
            return Err(bsv::wallet::error::WalletError::Internal(
                "The action reference was not issued by this permissions manager.".to_string(),
            ));
        };
        if expected != originator {
            return Err(bsv::wallet::error::WalletError::Internal(
                "The action reference belongs to a different originator.".to_string(),
            ));
        }
        Ok(())
    }

    /// Removes all pending state for `reference`.
    fn clear_pending_action(&self, reference: &[u8]) {
        let mut state = self.pending_actions.lock().unwrap();
        state.originators.remove(reference);
        state.templates.remove(reference);
        state.blocked.remove(reference);
        state.no_send.remove(reference);
        state.modules.remove(reference);
        state.create_args.remove(reference);
    }

    /// Blocks `reference` and asks the inner wallet to abort it. Never errors:
    /// callers rethrow their own failure. If the wallet refuses to abort, the
    /// reference remains in the blocked set.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.blockAndAbortAction`.
    async fn block_and_abort_action(&self, reference: &[u8]) {
        self.pending_actions
            .lock()
            .unwrap()
            .blocked
            .insert(reference.to_vec());
        if let Ok(res) = self
            .inner
            .abort_action(
                AbortActionArgs {
                    reference: reference.to_vec(),
                },
                None,
            )
            .await
        {
            if res.aborted {
                self.clear_pending_action(reference);
            }
        }
    }

    /// Lets the originator that created a signed `noSend` action, and only it,
    /// abort it later by txid (or by its original signable reference when signed
    /// via `signAction`).
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.recordNoSendAction` (TS 46935-46946).
    fn record_no_send_action(&self, txid: &str, originator: &str, reference: Option<&[u8]>) {
        let key = txid.to_ascii_lowercase();
        let mut state = self.pending_actions.lock().unwrap();
        let entry =
            state
                .no_send_actions
                .entry(key.clone())
                .or_insert_with(|| NoSendActionRecord {
                    originator: originator.to_string(),
                    references: HashSet::new(),
                });
        entry.originator = originator.to_string();
        if let Some(ref_bytes) = reference {
            let ref_vec = ref_bytes.to_vec();
            entry.references.insert(ref_vec.clone());
            state.no_send_action_references.insert(ref_vec, key);
        }
    }

    /// Removes a tracked `noSend` action and any associated reference aliases.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.forgetNoSendAction` (TS 46947-46952).
    fn forget_no_send_action(&self, key: &str) {
        let mut state = self.pending_actions.lock().unwrap();
        if let Some(action) = state.no_send_actions.remove(key) {
            for reference in action.references {
                if state
                    .no_send_action_references
                    .get(&reference)
                    .is_some_and(|k| k == key)
                {
                    state.no_send_action_references.remove(&reference);
                }
            }
        }
    }

    /// Positive broadcast/queue results (`sending` or `unproven`) retire `noSend`
    /// ownership; `failed` entries remain retryable and abortable.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.forgetSentNoSendActions` (TS 46954-46956).
    fn forget_sent_no_send_actions(&self, results: Option<&[SendWithResult]>) {
        let Some(results) = results else {
            return;
        };
        for result in results {
            if matches!(
                result.status,
                ActionResultStatus::Sending | ActionResultStatus::Unproven
            ) {
                self.forget_no_send_action(&result.txid.to_ascii_lowercase());
            }
        }
    }

    /// Retires tracked `noSend` actions reported as `sending` or `unproven`
    /// inside a `WERR_REVIEW_ACTIONS` error payload.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.forgetSentNoSendActionsInError` (TS 46957-46959).
    /// Because `bsv::wallet::error::WalletError::ReviewActions(String)` carries
    /// a string payload rather than a typed `Vec<SendWithResult>`, this parses a
    /// JSON `sendWithResults` field when present (produced by `wallet::to_sdk_error`
    /// for `crate::error::WalletError::ReviewActions`). Note that local
    /// `error_helpers::throw_if_any_unsuccessful_*` currently emits plain-text
    /// `WalletError::Internal`, so this path is inert for those local errors until
    /// the inner wallet emits a JSON `ReviewActions` payload.
    fn forget_sent_no_send_actions_in_error(&self, err: &bsv::wallet::error::WalletError) {
        if let bsv::wallet::error::WalletError::ReviewActions(payload) = err {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct ReviewPayload {
                send_with_results: Option<Vec<SendWithResult>>,
            }
            if let Ok(parsed) = serde_json::from_str::<ReviewPayload>(payload) {
                self.forget_sent_no_send_actions(parsed.send_with_results.as_deref());
            }
        }
    }

    /// Resolves an `abortAction` reference to its lowercased `noSend` txid key.
    ///
    /// Checks recorded signable-reference aliases first, then direct UTF-8 txid
    /// bytes, and finally the canonical base64 re-encoding of 48-byte wire
    /// references (matching `storage::methods::abort_action` for TS clients).
    fn resolve_no_send_key(state: &PendingActionState, reference: &[u8]) -> Option<String> {
        if let Some(key) = state.no_send_action_references.get(reference) {
            return Some(key.clone());
        }
        if let Ok(text) = std::str::from_utf8(reference) {
            let lower = text.to_ascii_lowercase();
            if state.no_send_actions.contains_key(&lower) {
                return Some(lower);
            }
        }
        if reference.len() == 48 {
            let b64 = BASE64_STANDARD.encode(reference).to_ascii_lowercase();
            if state.no_send_actions.contains_key(&b64) {
                return Some(b64);
            }
        }
        None
    }

    /// Parses Atomic BEEF bytes into the subject `Transaction`.
    ///
    /// Uses `Beef::from_binary_strict` (rejecting trailing bytes), requires the
    /// Atomic BEEF prefix (`atomic_txid.is_some()`), verifies `beef.is_atomic(None)`
    /// (rejecting unrelated or duplicate transactions, matching TS
    /// `Transaction.fromAtomicBEEF` at `Transaction.js:200-213`), and checks
    /// `atomic_txid` against `expected_txid` when the caller knows it.
    fn parse_atomic_beef_tx(
        bytes: &[u8],
        label: &str,
        expected_txid: Option<&str>,
    ) -> Result<Transaction, bsv::wallet::error::WalletError> {
        let beef = Beef::from_binary_strict(bytes).map_err(|e| {
            bsv::wallet::error::WalletError::Internal(format!("Failed to parse {label} BEEF: {e}"))
        })?;
        let atomic_txid = beef.atomic_txid.as_deref().ok_or_else(|| {
            bsv::wallet::error::WalletError::Internal(format!(
                "{label} BEEF is missing the Atomic BEEF prefix"
            ))
        })?;
        if let Some(expected) = expected_txid {
            if !atomic_txid.eq_ignore_ascii_case(expected) {
                return Err(bsv::wallet::error::WalletError::Internal(format!(
                    "{label} Atomic BEEF txid does not match expected transaction ID"
                )));
            }
        }
        if !beef.is_atomic(None) {
            return Err(bsv::wallet::error::WalletError::Internal(format!(
                "{label} Atomic BEEF contains unrelated or non-atomic transaction data"
            )));
        }
        beef.into_transaction().map_err(|e| {
            bsv::wallet::error::WalletError::Internal(format!(
                "Failed to extract transaction from {label} BEEF: {e}"
            ))
        })
    }

    /// Computes `<txid>.<vout>` for template-binding comparison on an input.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.inputOutpointForBinding` (TS 46850-46858).
    fn input_outpoint_for_binding(
        input: &TransactionInput,
    ) -> Result<String, bsv::wallet::error::WalletError> {
        let embedded_txid = match input.source_transaction.as_ref() {
            Some(tx) => Some(
                tx.id()
                    .map_err(|e| {
                        bsv::wallet::error::WalletError::Internal(format!(
                            "Failed to compute source transaction ID: {e}"
                        ))
                    })?
                    .to_ascii_lowercase(),
            ),
            None => None,
        };
        let explicit_txid = input.source_txid.as_deref().map(str::to_ascii_lowercase);
        if let (Some(ref explicit), Some(ref embedded)) = (&explicit_txid, &embedded_txid) {
            if explicit != embedded {
                return Err(bsv::wallet::error::WalletError::Internal(
                    "Wallet action input source transaction is inconsistent.".to_string(),
                ));
            }
        }
        let txid = explicit_txid.or(embedded_txid).ok_or_else(|| {
            bsv::wallet::error::WalletError::Internal(
                "Wallet action input transaction ID is invalid.".to_string(),
            )
        })?;
        if txid.len() != 64 || !txid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(bsv::wallet::error::WalletError::Internal(
                "Wallet action input transaction ID is invalid.".to_string(),
            ));
        }
        Ok(format!("{txid}.{}", input.source_output_index))
    }

    /// Validates caller `spends` against the authorized template before signing
    /// and returns `(authorized_template, sequence_overrides)`.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.authorizedSpendSequences` (TS 46865-46883).
    fn authorized_spend_sequences(
        &self,
        reference: &[u8],
        spends: &HashMap<u32, SignActionSpend>,
    ) -> Result<(Transaction, HashMap<usize, u32>), bsv::wallet::error::WalletError> {
        let authorized = self
            .pending_actions
            .lock()
            .unwrap()
            .templates
            .get(reference)
            .cloned()
            .ok_or_else(|| {
                bsv::wallet::error::WalletError::Internal(
                    "The authorized action template is unavailable.".to_string(),
                )
            })?;
        let mut sequences = HashMap::new();
        for (&index, spend) in spends {
            let idx = usize::try_from(index).map_err(|_| {
                bsv::wallet::error::WalletError::Internal(
                    "Signed input index is invalid.".to_string(),
                )
            })?;
            if authorized.inputs.get(idx).is_none() {
                return Err(bsv::wallet::error::WalletError::Internal(
                    "Signed input index is invalid.".to_string(),
                ));
            }
            if let Some(seq) = spend.sequence_number {
                sequences.insert(idx, seq);
            }
        }
        Ok((authorized, sequences))
    }

    /// Binds a wallet's finalized `signAction` result to the exact template
    /// that passed authorization at `createAction`.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.assertAuthorizedSignResult` (TS 46885-46899).
    fn assert_authorized_sign_result(
        &self,
        reference: &[u8],
        spends: &HashMap<u32, SignActionSpend>,
        result: &SignActionResult,
    ) -> Result<(), bsv::wallet::error::WalletError> {
        let (authorized, sequences) = self.authorized_spend_sequences(reference, spends)?;
        let tx_bytes = result.tx.as_deref().ok_or_else(|| {
            bsv::wallet::error::WalletError::Internal(
                "Wallet finalization omitted transaction data required for binding.".to_string(),
            )
        })?;
        let finalized =
            Self::parse_atomic_beef_tx(tx_bytes, "signAction result", result.txid.as_deref())?;
        if finalized.version != authorized.version
            || finalized.lock_time != authorized.lock_time
            || finalized.inputs.len() != authorized.inputs.len()
            || finalized.outputs.len() != authorized.outputs.len()
        {
            return Err(bsv::wallet::error::WalletError::Internal(
                "Wallet finalization substituted the authorized transaction template.".to_string(),
            ));
        }
        for index in 0..authorized.inputs.len() {
            let expected_seq = sequences
                .get(&index)
                .copied()
                .unwrap_or(authorized.inputs[index].sequence);
            if Self::input_outpoint_for_binding(&finalized.inputs[index])?
                != Self::input_outpoint_for_binding(&authorized.inputs[index])?
                || finalized.inputs[index].sequence != expected_seq
            {
                return Err(bsv::wallet::error::WalletError::Internal(
                    "Wallet finalization substituted an authorized transaction input.".to_string(),
                ));
            }
            let authorized_script = authorized.inputs[index]
                .unlocking_script
                .as_ref()
                .map(|s| s.to_binary())
                .unwrap_or_default();
            if !authorized_script.is_empty() {
                let finalized_script = finalized.inputs[index]
                    .unlocking_script
                    .as_ref()
                    .map(|s| s.to_binary())
                    .unwrap_or_default();
                if finalized_script != authorized_script {
                    return Err(bsv::wallet::error::WalletError::Internal(
                        "Wallet finalization substituted an existing unlocking script.".to_string(),
                    ));
                }
            }
        }
        for index in 0..authorized.outputs.len() {
            if finalized.outputs[index].satoshis != authorized.outputs[index].satoshis
                || finalized.outputs[index].locking_script.to_binary()
                    != authorized.outputs[index].locking_script.to_binary()
            {
                return Err(bsv::wallet::error::WalletError::Internal(
                    "Wallet finalization substituted an authorized transaction output.".to_string(),
                ));
            }
        }
        for (&index, spend) in spends {
            let idx = index as usize;
            let finalized_script = finalized.inputs[idx]
                .unlocking_script
                .as_ref()
                .map(|s| s.to_binary())
                .unwrap_or_default();
            if finalized_script != spend.unlocking_script {
                return Err(bsv::wallet::error::WalletError::Internal(
                    "Wallet finalization substituted an authorized unlocking script.".to_string(),
                ));
            }
        }
        let finalized_txid = finalized.id().map_err(|e| {
            bsv::wallet::error::WalletError::Internal(format!(
                "Failed to compute finalized transaction ID: {e}"
            ))
        })?;
        if let Some(ref result_txid) = result.txid {
            if !result_txid.eq_ignore_ascii_case(&finalized_txid) {
                return Err(bsv::wallet::error::WalletError::Internal(
                    "Wallet finalization transaction ID does not match its transaction data."
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Builds the `PermissionsModuleAction` context for `signAction` from stored state.
    fn signing_action(&self, reference: &[u8], no_send: bool) -> Option<PermissionsModuleAction> {
        let state = self.pending_actions.lock().unwrap();
        let transaction = state.templates.get(reference)?.clone();
        let create_args = state.create_args.get(reference).cloned();
        Some(PermissionsModuleAction {
            reference: reference.to_vec(),
            transaction,
            no_send,
            create_args,
        })
    }

    /// Passes `signAction` args through P-modules in request order.
    async fn sign_action_args_through_p_modules(
        p_modules: &[Arc<dyn PermissionsModule>],
        mut args: SignActionArgs,
        action: Option<&PermissionsModuleAction>,
        originator: &str,
    ) -> Result<SignActionArgs, bsv::wallet::error::WalletError> {
        for module in p_modules {
            match module
                .on_request(PermissionsModuleRequest {
                    method: "signAction".to_string(),
                    args: PermissionsModuleArgs::SignAction(args),
                    originator: originator.to_string(),
                    action: action.cloned(),
                })
                .await?
            {
                PermissionsModuleArgs::SignAction(next_args) => args = next_args,
                other => {
                    return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                        "P-module returned {} args for signAction",
                        other.method()
                    )));
                }
            }
        }
        Ok(args)
    }

    /// Passes a `signAction` result back through P-modules in reverse order.
    async fn sign_action_result_through_p_modules(
        p_modules: &[Arc<dyn PermissionsModule>],
        mut result: SignActionResult,
        action: Option<&PermissionsModuleAction>,
        originator: &str,
    ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
        for module in p_modules.iter().rev() {
            match module
                .on_response(
                    PermissionsModuleResult::SignAction(result),
                    PermissionsModuleResponseContext {
                        method: "signAction".to_string(),
                        originator: originator.to_string(),
                        action: action.cloned(),
                    },
                )
                .await?
            {
                PermissionsModuleResult::SignAction(next_res) => result = next_res,
                _ => {
                    return Err(bsv::wallet::error::WalletError::Internal(
                        "P-module returned mismatched result type for signAction".into(),
                    ));
                }
            }
        }
        Ok(result)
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

    /// Revoke a single permission token.
    ///
    /// This is a consumer-facing administrative operation: wallet owners or
    /// permission UIs call it when explicitly withdrawing a stored grant.
    /// Expiry and renewal flows do not invoke it automatically.
    pub async fn revoke_permission(
        &self,
        txid: &str,
        output_index: u32,
        permission_type: PermissionType,
    ) -> Result<(), bsv::wallet::error::WalletError> {
        let basket = match permission_type {
            PermissionType::ProtocolPermission => types::BASKET_DPACP,
            PermissionType::BasketAccess => types::BASKET_DBAP,
            PermissionType::CertificateAccess => types::BASKET_DCAP,
            PermissionType::SpendingAuthorization => types::BASKET_DSAP,
        };
        token_crud::revoke_permission_token(
            self.inner.as_ref(),
            txid,
            output_index,
            basket,
            &self.admin_originator,
        )
        .await
    }

    /// Revoke all permission tokens for an originator.
    pub async fn revoke_all_for_originator(
        &self,
        originator_domain: &str,
    ) -> Result<u32, bsv::wallet::error::WalletError> {
        token_crud::revoke_all_for_originator(
            self.inner.as_ref(),
            originator_domain,
            &self.admin_originator,
        )
        .await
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

/// Resolve originator, defaulting to empty string if None.
fn orig(originator: Option<&str>) -> &str {
    originator.unwrap_or("")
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

    let tx = WalletPermissionsManager::parse_atomic_beef_tx(
        tx_atomic_beef,
        "signableTransaction",
        None,
    )?;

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
        result.version =
            p_module::with_brc205_capabilities(&result.version, &self.permission_modules);
        Ok(result)
    }

    // -----------------------------------------------------------------------
    // Action methods
    // -----------------------------------------------------------------------

    /// Checks basket/label permissions, routes P-baskets and P-labels through
    /// registered permission modules, checks spending authorization, and encrypts
    /// metadata if configured.
    async fn create_action(
        &self,
        mut args: CreateActionArgs,
        originator: Option<&str>,
    ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);

        // Collect P-modules referenced by P-baskets and P-labels (matches TS createAction).
        let mut p_modules_by_scheme: IndexMap<String, Arc<dyn PermissionsModule>> = IndexMap::new();
        let mut non_p_baskets: Vec<String> = Vec::new();
        for output in args.outputs.as_deref().unwrap_or(&[]) {
            if let Some(ref basket) = output.basket {
                if basket.starts_with("p ") {
                    let scheme_id = p_module::extract_p_scheme(basket);
                    self.add_p_module_by_scheme(scheme_id, "basket", &mut p_modules_by_scheme)?;
                } else {
                    non_p_baskets.push(basket.clone());
                }
            }
        }
        let non_p_labels = self
            .split_labels_by_permission_module(args.labels.as_deref(), &mut p_modules_by_scheme)?;

        // Mirror TS validateCreateActionArgs().isSignAction before enforceSignAndProcess
        // rewrites signAndProcess to false.
        let orig_options = args.options.clone();
        let is_sign_action = crate::signer::types::compute_create_action_flags(
            args.inputs.as_deref().unwrap_or(&[]),
            args.outputs.as_deref().unwrap_or(&[]),
            orig_options.as_ref(),
        )
        .is_sign_action;

        // Authorize non-P baskets and non-P labels.
        for basket in &non_p_baskets {
            ensure::ensure_basket_access(self, o, basket, "insertion").await?;
        }
        if !non_p_labels.is_empty() {
            ensure::ensure_label_access(self, o, &non_p_labels, "apply").await?;
        }

        args.options = Some(self.enforce_sign_and_process(args.options.take(), originator)?);

        // Check spending authorization if there are outputs with satoshis.
        let total_output_sats: u64 = args
            .outputs
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|out| out.satoshis)
            .sum();
        if total_output_sats > 0 {
            ensure::ensure_spending_authorization(self, o, total_output_sats).await?;
        }

        // Encrypt description and non-P-basket custom instructions if configured.
        if self.config.encrypt_wallet_metadata {
            args.description = metadata::encrypt_action_metadata(
                self.inner.as_ref(),
                &args.description,
                &self.admin_originator,
            )
            .await?;
            if let Some(outputs) = args.outputs.as_mut() {
                for output in outputs.iter_mut() {
                    let is_p_basket = output
                        .basket
                        .as_deref()
                        .is_some_and(|b| b.starts_with("p "));
                    if !is_p_basket {
                        if let Some(ref ci) = output.custom_instructions {
                            output.custom_instructions = Some(
                                metadata::encrypt_action_metadata(
                                    self.inner.as_ref(),
                                    ci,
                                    &self.admin_originator,
                                )
                                .await?,
                            );
                        }
                    }
                }
            }
        }

        // Stamp the action with admin originator + month labels so
        // `query_spent_since` can accumulate this originator's monthly spend and
        // enforce the DSAP cap (matches TS createAction).
        let labels = args.labels.get_or_insert_with(Vec::new);
        labels.push(format!("admin originator {o}"));
        labels.push(format!(
            "admin month {}",
            token_crud::current_month_year_utc()
        ));

        let no_send = args.options.as_ref().is_some_and(|opts| *opts.no_send);
        let p_modules: Vec<Arc<dyn PermissionsModule>> =
            p_modules_by_scheme.into_values().collect();

        let create_step = async {
            if !p_modules.is_empty() {
                let mut transformed = args;
                for module in &p_modules {
                    match module
                        .on_request(PermissionsModuleRequest {
                            method: "createAction".to_string(),
                            args: PermissionsModuleArgs::CreateAction(transformed),
                            originator: o.to_string(),
                            action: None,
                        })
                        .await?
                    {
                        PermissionsModuleArgs::CreateAction(next_args) => transformed = next_args,
                        other => {
                            return Err(bsv::wallet::error::WalletError::InvalidParameter(
                                format!(
                                    "P-module returned {} args for createAction",
                                    other.method()
                                ),
                            ));
                        }
                    }
                }
                let module_args = transformed.clone();

                // Encrypt P-basket custom instructions as the permission modules left them.
                if self.config.encrypt_wallet_metadata {
                    if let Some(outputs) = transformed.outputs.as_mut() {
                        for output in outputs.iter_mut() {
                            let is_p_basket = output
                                .basket
                                .as_deref()
                                .is_some_and(|b| b.starts_with("p "));
                            if is_p_basket {
                                if let Some(ref ci) = output.custom_instructions {
                                    output.custom_instructions = Some(
                                        metadata::encrypt_action_metadata(
                                            self.inner.as_ref(),
                                            ci,
                                            &self.admin_originator,
                                        )
                                        .await?,
                                    );
                                }
                            }
                        }
                    }
                }

                let requested_outputs: Vec<(Option<Vec<u8>>, u64)> = transformed
                    .outputs
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .map(|out| (out.locking_script.clone(), out.satoshis))
                    .collect();

                let mut create_result = self.inner.create_action(transformed, originator).await?;

                for module in p_modules.iter().rev() {
                    match module
                        .on_response(
                            PermissionsModuleResult::CreateAction(create_result),
                            PermissionsModuleResponseContext {
                                method: "createAction".to_string(),
                                originator: o.to_string(),
                                action: None,
                            },
                        )
                        .await?
                    {
                        PermissionsModuleResult::CreateAction(next_res) => create_result = next_res,
                        _ => {
                            return Err(bsv::wallet::error::WalletError::Internal(
                                "P-module returned mismatched result type for createAction".into(),
                            ));
                        }
                    }
                }

                Ok::<_, bsv::wallet::error::WalletError>((
                    create_result,
                    Some(module_args),
                    requested_outputs,
                ))
            } else {
                // Capture the caller-requested (locking script, satoshis) pairs before
                // `args` is consumed.
                let requested_outputs: Vec<(Option<Vec<u8>>, u64)> = args
                    .outputs
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .map(|out| (out.locking_script.clone(), out.satoshis))
                    .collect();

                let create_result = self.inner.create_action(args, originator).await?;

                Ok::<_, bsv::wallet::error::WalletError>((create_result, None, requested_outputs))
            }
        }
        .await;
        let (mut result, module_args, requested_outputs) = match create_step {
            Ok(v) => v,
            Err(err) => {
                self.forget_sent_no_send_actions_in_error(&err);
                return Err(err);
            }
        };
        self.forget_sent_no_send_actions(result.send_with_results.as_deref());
        if let Some(signable) = result.signable_transaction.as_ref() {
            let reference = signable.reference.clone();
            self.bind_pending_action(
                reference.clone(),
                o,
                no_send,
                p_modules.clone(),
                module_args,
            )?;

            // SECURITY (GHSA-36f9-7rg5-cpf8) defense-in-depth: confirm every
            // caller-requested output actually appears in the signable transaction.
            if let Err(e) = verify_requested_outputs_present(&signable.tx, &requested_outputs) {
                self.block_and_abort_action(&reference).await;
                return Err(e);
            }

            match Self::parse_atomic_beef_tx(&signable.tx, "signableTransaction", None) {
                Ok(transaction) => {
                    self.pending_actions
                        .lock()
                        .unwrap()
                        .templates
                        .insert(reference.clone(), transaction);
                }
                Err(err) => {
                    self.block_and_abort_action(&reference).await;
                    return Err(err);
                }
            }

            if !is_sign_action {
                let action = self.signing_action(&reference, no_send);
                let sign_options = SignActionOptions {
                    accept_delayed_broadcast: orig_options
                        .as_ref()
                        .map(|opts| opts.accept_delayed_broadcast.clone())
                        .unwrap_or_else(BooleanDefaultTrue::none),
                    return_txid_only: BooleanDefaultFalse(Some(false)),
                    no_send: orig_options
                        .as_ref()
                        .map(|opts| opts.no_send.clone())
                        .unwrap_or_else(BooleanDefaultFalse::none),
                    send_with: orig_options
                        .as_ref()
                        .and_then(|opts| opts.send_with.clone()),
                };
                let initial_sign_args = SignActionArgs {
                    reference: reference.clone(),
                    spends: HashMap::new(),
                    options: Some(sign_options),
                };
                let sign_step = async {
                    let sign_args = Self::sign_action_args_through_p_modules(
                        &p_modules,
                        initial_sign_args,
                        action.as_ref(),
                        o,
                    )
                    .await?;
                    let spends = sign_args.spends.clone();
                    let sign_result = self.inner.sign_action(sign_args, originator).await?;
                    self.assert_authorized_sign_result(&reference, &spends, &sign_result)?;
                    self.clear_pending_action(&reference);
                    if no_send {
                        if let Some(ref txid) = sign_result.txid {
                            self.record_no_send_action(txid, o, None);
                        }
                    }
                    self.forget_sent_no_send_actions(sign_result.send_with_results.as_deref());
                    Ok::<SignActionResult, bsv::wallet::error::WalletError>(sign_result)
                }
                .await;
                let sign_result = match sign_step {
                    Ok(r) => r,
                    Err(err) => {
                        self.forget_sent_no_send_actions_in_error(&err);
                        self.block_and_abort_action(&reference).await;
                        return Err(err);
                    }
                };
                let sign_result = Self::sign_action_result_through_p_modules(
                    &p_modules,
                    sign_result,
                    action.as_ref(),
                    o,
                )
                .await?;
                if sign_result.txid.is_some() {
                    result.txid = sign_result.txid;
                }
                if sign_result.tx.is_some() {
                    result.tx = sign_result.tx;
                }
                if sign_result.send_with_results.is_some() {
                    result.send_with_results = sign_result.send_with_results;
                }
                if let (Some(ref mut outpoints), Some(ref txid)) =
                    (&mut result.no_send_change, &result.txid)
                {
                    for outpoint in outpoints.iter_mut() {
                        let suffix = outpoint
                            .rsplit_once('.')
                            .map(|(_, idx)| idx)
                            .unwrap_or(outpoint.as_str());
                        *outpoint = format!("{txid}.{suffix}");
                    }
                }
                result.signable_transaction = None;
            }
        }

        Ok(result)
    }

    /// Passes `signAction` through any P-modules that handled the action's `createAction`.
    async fn sign_action(
        &self,
        args: SignActionArgs,
        originator: Option<&str>,
    ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        let reference = args.reference.clone();
        self.assert_pending_action_originator(&reference, o, false)?;

        let (no_send, p_modules) = {
            let state = self.pending_actions.lock().unwrap();
            let pending_no_send = state.no_send.contains(&reference);
            let no_send = args
                .options
                .as_ref()
                .and_then(|opts| opts.no_send.0)
                .unwrap_or(pending_no_send);
            let modules = state.modules.get(&reference).cloned().unwrap_or_default();
            (no_send, modules)
        };
        let action = self.signing_action(&reference, no_send);

        let mut sign_args = args;
        sign_args
            .options
            .get_or_insert_with(crate::signer::types::unset_sign_action_options)
            .return_txid_only = BooleanDefaultFalse(Some(false));

        let sign_step = async {
            let transformed =
                Self::sign_action_args_through_p_modules(&p_modules, sign_args, action.as_ref(), o)
                    .await?;
            self.authorized_spend_sequences(&reference, &transformed.spends)?;
            let spends = transformed.spends.clone();
            let result = self.inner.sign_action(transformed, originator).await?;
            self.assert_authorized_sign_result(&reference, &spends, &result)?;
            self.clear_pending_action(&reference);
            if no_send {
                if let Some(ref txid) = result.txid {
                    self.record_no_send_action(txid, o, Some(&reference));
                }
            }
            self.forget_sent_no_send_actions(result.send_with_results.as_deref());
            Ok::<SignActionResult, bsv::wallet::error::WalletError>(result)
        }
        .await;

        let result = match sign_step {
            Ok(r) => r,
            Err(err) => {
                self.forget_sent_no_send_actions_in_error(&err);
                self.block_and_abort_action(&reference).await;
                return Err(err);
            }
        };

        Self::sign_action_result_through_p_modules(&p_modules, result, action.as_ref(), o).await
    }

    /// Aborts a pending action and clears any associated pending state.
    async fn abort_action(
        &self,
        args: AbortActionArgs,
        originator: Option<&str>,
    ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        let reference = args.reference.clone();
        let (no_send_key, no_send_originator) = {
            let state = self.pending_actions.lock().unwrap();
            let key = Self::resolve_no_send_key(&state, &reference);
            let owner = key
                .as_deref()
                .and_then(|k| state.no_send_actions.get(k))
                .map(|rec| rec.originator.clone());
            (key, owner)
        };
        if !self.is_admin(originator) {
            match no_send_originator {
                None => self.assert_pending_action_originator(&reference, o, true)?,
                Some(expected) if expected != o => {
                    return Err(bsv::wallet::error::WalletError::Internal(
                        "The action reference belongs to a different originator.".to_string(),
                    ));
                }
                Some(_) => {}
            }
        }
        let result = self.inner.abort_action(args, originator).await?;
        if result.aborted {
            self.clear_pending_action(&reference);
            if let Some(ref key) = no_send_key {
                self.forget_no_send_action(key);
            }
        }
        Ok(result)
    }

    /// Parses BRC-114 time labels, routes P-labels through registered modules,
    /// checks label access for non-P labels, and decrypts metadata if configured.
    async fn list_actions(
        &self,
        args: ListActionsArgs,
        originator: Option<&str>,
    ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);

        let parsed = brc114::parse_brc114_action_time_labels(&args.labels)
            .map_err(|e| bsv::wallet::error::WalletError::InvalidParameter(e.to_string()))?;

        let mut p_modules_by_scheme: IndexMap<String, Arc<dyn PermissionsModule>> = IndexMap::new();
        let non_p_labels = self.split_labels_by_permission_module(
            Some(&parsed.remaining_labels),
            &mut p_modules_by_scheme,
        )?;

        if !non_p_labels.is_empty() {
            ensure::ensure_label_access(self, o, &non_p_labels, "list").await?;
        }

        let mut result = if !p_modules_by_scheme.is_empty() {
            let p_modules: Vec<Arc<dyn PermissionsModule>> =
                p_modules_by_scheme.into_values().collect();
            let mut transformed = args;
            for module in &p_modules {
                match module
                    .on_request(PermissionsModuleRequest {
                        method: "listActions".to_string(),
                        args: PermissionsModuleArgs::ListActions(transformed),
                        originator: o.to_string(),
                        action: None,
                    })
                    .await?
                {
                    PermissionsModuleArgs::ListActions(next_args) => transformed = next_args,
                    other => {
                        return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                            "P-module returned {} args for listActions",
                            other.method()
                        )));
                    }
                }
            }
            let mut results = self.inner.list_actions(transformed, originator).await?;
            for module in p_modules.iter().rev() {
                match module
                    .on_response(
                        PermissionsModuleResult::ListActions(results),
                        PermissionsModuleResponseContext {
                            method: "listActions".to_string(),
                            originator: o.to_string(),
                            action: None,
                        },
                    )
                    .await?
                {
                    PermissionsModuleResult::ListActions(next_res) => results = next_res,
                    _ => {
                        return Err(bsv::wallet::error::WalletError::Internal(
                            "P-module returned mismatched result type for listActions".into(),
                        ));
                    }
                }
            }
            results
        } else {
            self.inner.list_actions(args, originator).await?
        };

        // Decrypt metadata if configured
        if self.config.encrypt_wallet_metadata {
            for action in &mut result.actions {
                action.description = metadata::decrypt_action_metadata(
                    self.inner.as_ref(),
                    &action.description,
                    &self.admin_originator,
                )
                .await?;
            }
        }

        Ok(result)
    }

    /// Routes P-baskets and P-labels through registered modules and checks basket/label
    /// access for non-P targets.
    async fn internalize_action(
        &self,
        mut args: InternalizeActionArgs,
        originator: Option<&str>,
    ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);

        let mut p_modules_by_scheme: IndexMap<String, Arc<dyn PermissionsModule>> = IndexMap::new();
        let mut non_p_baskets: Vec<(usize, String)> = Vec::new();
        for (idx, output) in args.outputs.iter().enumerate() {
            if let InternalizeOutput::BasketInsertion { insertion, .. } = output {
                if insertion.basket.starts_with("p ") {
                    let scheme_id = p_module::extract_p_scheme(&insertion.basket);
                    self.add_p_module_by_scheme(scheme_id, "basket", &mut p_modules_by_scheme)?;
                } else {
                    non_p_baskets.push((idx, insertion.basket.clone()));
                }
            }
        }
        let non_p_labels = self
            .split_labels_by_permission_module(args.labels.as_deref(), &mut p_modules_by_scheme)?;

        for (idx, basket) in non_p_baskets {
            ensure::ensure_basket_access(self, o, &basket, "insertion").await?;
            if self.config.encrypt_wallet_metadata {
                if let InternalizeOutput::BasketInsertion {
                    ref mut insertion, ..
                } = args.outputs[idx]
                {
                    if let Some(ref ci) = insertion.custom_instructions {
                        if !ci.is_empty() {
                            insertion.custom_instructions = Some(
                                metadata::encrypt_action_metadata(
                                    self.inner.as_ref(),
                                    ci,
                                    &self.admin_originator,
                                )
                                .await?,
                            );
                        }
                    }
                }
            }
        }
        if !non_p_labels.is_empty() {
            ensure::ensure_label_access(self, o, &non_p_labels, "apply").await?;
        }

        if !p_modules_by_scheme.is_empty() {
            let p_modules: Vec<Arc<dyn PermissionsModule>> =
                p_modules_by_scheme.into_values().collect();
            let mut transformed = args;
            for module in &p_modules {
                match module
                    .on_request(PermissionsModuleRequest {
                        method: "internalizeAction".to_string(),
                        args: PermissionsModuleArgs::InternalizeAction(transformed),
                        originator: o.to_string(),
                        action: None,
                    })
                    .await?
                {
                    PermissionsModuleArgs::InternalizeAction(next_args) => transformed = next_args,
                    other => {
                        return Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                            "P-module returned {} args for internalizeAction",
                            other.method()
                        )));
                    }
                }
            }
            if self.config.encrypt_wallet_metadata {
                for output in &mut transformed.outputs {
                    if let InternalizeOutput::BasketInsertion {
                        ref mut insertion, ..
                    } = output
                    {
                        if insertion.basket.starts_with("p ") {
                            if let Some(ref ci) = insertion.custom_instructions {
                                if !ci.is_empty() {
                                    insertion.custom_instructions = Some(
                                        metadata::encrypt_action_metadata(
                                            self.inner.as_ref(),
                                            ci,
                                            &self.admin_originator,
                                        )
                                        .await?,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            let mut result = self
                .inner
                .internalize_action(transformed, originator)
                .await?;
            for module in p_modules.iter().rev() {
                match module
                    .on_response(
                        PermissionsModuleResult::InternalizeAction(result),
                        PermissionsModuleResponseContext {
                            method: "internalizeAction".to_string(),
                            originator: o.to_string(),
                            action: None,
                        },
                    )
                    .await?
                {
                    PermissionsModuleResult::InternalizeAction(next_res) => result = next_res,
                    _ => {
                        return Err(bsv::wallet::error::WalletError::Internal(
                            "P-module returned mismatched result type for internalizeAction".into(),
                        ));
                    }
                }
            }
            return Ok(result);
        }

        self.inner.internalize_action(args, originator).await
    }

    // -----------------------------------------------------------------------
    // Output methods
    // -----------------------------------------------------------------------

    /// Delegates P-baskets to their registered module, otherwise checks basket
    /// access and decrypts metadata if configured.
    async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        originator: Option<&str>,
    ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if args.basket.starts_with("p ") {
            let basket = args.basket.clone();
            let inner = Arc::clone(&self.inner);
            let orig_owned = originator.map(str::to_string);
            let encrypt_metadata = self.config.encrypt_wallet_metadata;
            let admin = self.admin_originator.clone();
            let result = self
                .delegate_to_p_module(
                    &basket,
                    "listOutputs",
                    PermissionsModuleArgs::ListOutputs(args),
                    o,
                    move |transformed| async move {
                        match transformed {
                            PermissionsModuleArgs::ListOutputs(a) => {
                                let mut res = inner.list_outputs(a, orig_owned.as_deref()).await?;
                                if encrypt_metadata {
                                    for output in &mut res.outputs {
                                        if let Some(ref instructions) = output.custom_instructions {
                                            output.custom_instructions = Some(
                                                metadata::decrypt_action_metadata(
                                                    inner.as_ref(),
                                                    instructions,
                                                    &admin,
                                                )
                                                .await?,
                                            );
                                        }
                                    }
                                }
                                Ok(PermissionsModuleResult::ListOutputs(res))
                            }
                            other => {
                                Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                                    "P-module returned {} args for listOutputs",
                                    other.method()
                                )))
                            }
                        }
                    },
                )
                .await?;
            return match result {
                PermissionsModuleResult::ListOutputs(r) => Ok(r),
                _ => Err(bsv::wallet::error::WalletError::Internal(
                    "P-module returned mismatched result type for listOutputs".into(),
                )),
            };
        }

        ensure::ensure_basket_access(self, o, &args.basket, "listing").await?;

        let mut result = self.inner.list_outputs(args, originator).await?;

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

        Ok(result)
    }

    /// Delegates P-baskets to their registered module, otherwise checks basket access.
    async fn relinquish_output(
        &self,
        args: RelinquishOutputArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if args.basket.starts_with("p ") {
            let basket = args.basket.clone();
            let inner = Arc::clone(&self.inner);
            let orig_owned = originator.map(str::to_string);
            let result = self
                .delegate_to_p_module(
                    &basket,
                    "relinquishOutput",
                    PermissionsModuleArgs::RelinquishOutput(args),
                    o,
                    move |transformed| async move {
                        match transformed {
                            PermissionsModuleArgs::RelinquishOutput(a) => inner
                                .relinquish_output(a, orig_owned.as_deref())
                                .await
                                .map(PermissionsModuleResult::RelinquishOutput),
                            other => {
                                Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                                    "P-module returned {} args for relinquishOutput",
                                    other.method()
                                )))
                            }
                        }
                    },
                )
                .await?;
            return match result {
                PermissionsModuleResult::RelinquishOutput(r) => Ok(r),
                _ => Err(bsv::wallet::error::WalletError::Internal(
                    "P-module returned mismatched result type for relinquishOutput".into(),
                )),
            };
        }

        ensure::ensure_basket_access(self, o, &args.basket, "relinquishing").await?;
        self.inner.relinquish_output(args, originator).await
    }

    // -----------------------------------------------------------------------
    // Key/Crypto methods
    // -----------------------------------------------------------------------

    /// Delegates P-protocols to their registered module, otherwise checks protocol permission.
    async fn get_public_key(
        &self,
        args: GetPublicKeyArgs,
        originator: Option<&str>,
    ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if let Some(ref proto) = args.protocol_id {
            if proto.protocol.starts_with("p ") {
                let proto_name = proto.protocol.clone();
                let inner = Arc::clone(&self.inner);
                let orig_owned = originator.map(str::to_string);
                let result = self
                    .delegate_to_p_module(
                        &proto_name,
                        "getPublicKey",
                        PermissionsModuleArgs::GetPublicKey(args),
                        o,
                        move |transformed| async move {
                            match transformed {
                                PermissionsModuleArgs::GetPublicKey(a) => inner
                                    .get_public_key(a, orig_owned.as_deref())
                                    .await
                                    .map(PermissionsModuleResult::GetPublicKey),
                                other => {
                                    Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                                        "P-module returned {} args for getPublicKey",
                                        other.method()
                                    )))
                                }
                            }
                        },
                    )
                    .await?;
                return match result {
                    PermissionsModuleResult::GetPublicKey(r) => Ok(r),
                    _ => Err(bsv::wallet::error::WalletError::Internal(
                        "P-module returned mismatched result type for getPublicKey".into(),
                    )),
                };
            }

            let (name, sec) = protocol_info(proto);
            let cpty = args
                .counterparty
                .as_ref()
                .map(counterparty_str)
                .unwrap_or_default();
            ensure::ensure_protocol_permission(
                self,
                o,
                &name,
                sec,
                &cpty,
                args.privileged,
                "publicKey",
            )
            .await?;
        }
        if args.identity_key {
            ensure::ensure_protocol_permission(
                self,
                o,
                "identity key retrieval",
                1,
                "self",
                args.privileged,
                "identityKey",
            )
            .await?;
        }
        self.inner.get_public_key(args, originator).await
    }

    /// Checks protocol permission for counterparty key linkage revelation.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.revealCounterpartyKeyLinkage`:
    /// protocol `[2, "counterparty key linkage revelation <counterparty>"]`,
    /// counterparty `args.verifier`, usage `"linkageRevelation"`.
    async fn reveal_counterparty_key_linkage(
        &self,
        args: RevealCounterpartyKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        let protocol = format!(
            "counterparty key linkage revelation {}",
            args.counterparty.to_der_hex()
        );
        let verifier = args.verifier.to_der_hex();
        let privileged = args.privileged.unwrap_or(false);
        ensure::ensure_protocol_permission(
            self,
            o,
            &protocol,
            2,
            &verifier,
            privileged,
            "linkageRevelation",
        )
        .await?;
        self.inner
            .reveal_counterparty_key_linkage(args, originator)
            .await
    }

    /// Checks protocol permission for specific key linkage revelation.
    ///
    /// Mirrors TypeScript `WalletPermissionsManager.revealSpecificKeyLinkage`:
    /// protocol `[2, "specific key linkage revelation <name> <keyID|all>"]`,
    /// counterparty `args.verifier`, usage `"linkageRevelation"`.
    async fn reveal_specific_key_linkage(
        &self,
        args: RevealSpecificKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        let (name, sec) = protocol_info(&args.protocol_id);
        let key_part = if sec == 2 {
            args.key_id.as_str()
        } else {
            "all"
        };
        let protocol = format!("specific key linkage revelation {name} {key_part}");
        let verifier = args.verifier.to_der_hex();
        let privileged = args.privileged.unwrap_or(false);
        ensure::ensure_protocol_permission(
            self,
            o,
            &protocol,
            2,
            &verifier,
            privileged,
            "linkageRevelation",
        )
        .await?;
        self.inner
            .reveal_specific_key_linkage(args, originator)
            .await
    }

    /// Delegates P-protocols to their registered module, otherwise checks protocol permission.
    async fn encrypt(
        &self,
        args: EncryptArgs,
        originator: Option<&str>,
    ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if args.protocol_id.protocol.starts_with("p ") {
            let proto_name = args.protocol_id.protocol.clone();
            let inner = Arc::clone(&self.inner);
            let orig_owned = originator.map(str::to_string);
            let result = self
                .delegate_to_p_module(
                    &proto_name,
                    "encrypt",
                    PermissionsModuleArgs::Encrypt(args),
                    o,
                    move |transformed| async move {
                        match transformed {
                            PermissionsModuleArgs::Encrypt(a) => inner
                                .encrypt(a, orig_owned.as_deref())
                                .await
                                .map(PermissionsModuleResult::Encrypt),
                            other => Err(bsv::wallet::error::WalletError::InvalidParameter(
                                format!("P-module returned {} args for encrypt", other.method()),
                            )),
                        }
                    },
                )
                .await?;
            return match result {
                PermissionsModuleResult::Encrypt(r) => Ok(r),
                _ => Err(bsv::wallet::error::WalletError::Internal(
                    "P-module returned mismatched result type for encrypt".into(),
                )),
            };
        }

        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        ensure::ensure_protocol_permission(
            self,
            o,
            &name,
            sec,
            &cpty,
            args.privileged,
            "encrypting",
        )
        .await?;
        self.inner.encrypt(args, originator).await
    }

    /// Delegates P-protocols to their registered module, otherwise checks protocol permission.
    async fn decrypt(
        &self,
        args: DecryptArgs,
        originator: Option<&str>,
    ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if args.protocol_id.protocol.starts_with("p ") {
            let proto_name = args.protocol_id.protocol.clone();
            let inner = Arc::clone(&self.inner);
            let orig_owned = originator.map(str::to_string);
            let result = self
                .delegate_to_p_module(
                    &proto_name,
                    "decrypt",
                    PermissionsModuleArgs::Decrypt(args),
                    o,
                    move |transformed| async move {
                        match transformed {
                            PermissionsModuleArgs::Decrypt(a) => inner
                                .decrypt(a, orig_owned.as_deref())
                                .await
                                .map(PermissionsModuleResult::Decrypt),
                            other => Err(bsv::wallet::error::WalletError::InvalidParameter(
                                format!("P-module returned {} args for decrypt", other.method()),
                            )),
                        }
                    },
                )
                .await?;
            return match result {
                PermissionsModuleResult::Decrypt(r) => Ok(r),
                _ => Err(bsv::wallet::error::WalletError::Internal(
                    "P-module returned mismatched result type for decrypt".into(),
                )),
            };
        }

        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        ensure::ensure_protocol_permission(
            self,
            o,
            &name,
            sec,
            &cpty,
            args.privileged,
            "decryption",
        )
        .await?;
        self.inner.decrypt(args, originator).await
    }

    /// Delegates P-protocols to their registered module, otherwise checks protocol permission.
    async fn create_hmac(
        &self,
        args: CreateHmacArgs,
        originator: Option<&str>,
    ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if args.protocol_id.protocol.starts_with("p ") {
            let proto_name = args.protocol_id.protocol.clone();
            let inner = Arc::clone(&self.inner);
            let orig_owned = originator.map(str::to_string);
            let result = self
                .delegate_to_p_module(
                    &proto_name,
                    "createHmac",
                    PermissionsModuleArgs::CreateHmac(args),
                    o,
                    move |transformed| async move {
                        match transformed {
                            PermissionsModuleArgs::CreateHmac(a) => inner
                                .create_hmac(a, orig_owned.as_deref())
                                .await
                                .map(PermissionsModuleResult::CreateHmac),
                            other => Err(bsv::wallet::error::WalletError::InvalidParameter(
                                format!("P-module returned {} args for createHmac", other.method()),
                            )),
                        }
                    },
                )
                .await?;
            return match result {
                PermissionsModuleResult::CreateHmac(r) => Ok(r),
                _ => Err(bsv::wallet::error::WalletError::Internal(
                    "P-module returned mismatched result type for createHmac".into(),
                )),
            };
        }

        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        ensure::ensure_protocol_permission(self, o, &name, sec, &cpty, args.privileged, "hmac")
            .await?;
        self.inner.create_hmac(args, originator).await
    }

    /// Delegates P-protocols to their registered module, otherwise checks protocol permission.
    async fn verify_hmac(
        &self,
        args: VerifyHmacArgs,
        originator: Option<&str>,
    ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if args.protocol_id.protocol.starts_with("p ") {
            let proto_name = args.protocol_id.protocol.clone();
            let inner = Arc::clone(&self.inner);
            let orig_owned = originator.map(str::to_string);
            let result = self
                .delegate_to_p_module(
                    &proto_name,
                    "verifyHmac",
                    PermissionsModuleArgs::VerifyHmac(args),
                    o,
                    move |transformed| async move {
                        match transformed {
                            PermissionsModuleArgs::VerifyHmac(a) => inner
                                .verify_hmac(a, orig_owned.as_deref())
                                .await
                                .map(PermissionsModuleResult::VerifyHmac),
                            other => Err(bsv::wallet::error::WalletError::InvalidParameter(
                                format!("P-module returned {} args for verifyHmac", other.method()),
                            )),
                        }
                    },
                )
                .await?;
            return match result {
                PermissionsModuleResult::VerifyHmac(r) => Ok(r),
                _ => Err(bsv::wallet::error::WalletError::Internal(
                    "P-module returned mismatched result type for verifyHmac".into(),
                )),
            };
        }

        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        ensure::ensure_protocol_permission(
            self,
            o,
            &name,
            sec,
            &cpty,
            args.privileged,
            "hmacVerification",
        )
        .await?;
        self.inner.verify_hmac(args, originator).await
    }

    /// Delegates P-protocols to their registered module, otherwise checks protocol permission.
    async fn create_signature(
        &self,
        args: CreateSignatureArgs,
        originator: Option<&str>,
    ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if args.protocol_id.protocol.starts_with("p ") {
            let proto_name = args.protocol_id.protocol.clone();
            let inner = Arc::clone(&self.inner);
            let orig_owned = originator.map(str::to_string);
            let result = self
                .delegate_to_p_module(
                    &proto_name,
                    "createSignature",
                    PermissionsModuleArgs::CreateSignature(args),
                    o,
                    move |transformed| async move {
                        match transformed {
                            PermissionsModuleArgs::CreateSignature(a) => inner
                                .create_signature(a, orig_owned.as_deref())
                                .await
                                .map(PermissionsModuleResult::CreateSignature),
                            other => {
                                Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                                    "P-module returned {} args for createSignature",
                                    other.method()
                                )))
                            }
                        }
                    },
                )
                .await?;
            return match result {
                PermissionsModuleResult::CreateSignature(r) => Ok(r),
                _ => Err(bsv::wallet::error::WalletError::Internal(
                    "P-module returned mismatched result type for createSignature".into(),
                )),
            };
        }

        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        ensure::ensure_protocol_permission(self, o, &name, sec, &cpty, args.privileged, "signing")
            .await?;
        self.inner.create_signature(args, originator).await
    }

    /// Delegates P-protocols to their registered module, otherwise checks protocol permission.
    async fn verify_signature(
        &self,
        args: VerifySignatureArgs,
        originator: Option<&str>,
    ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if args.protocol_id.protocol.starts_with("p ") {
            let proto_name = args.protocol_id.protocol.clone();
            let inner = Arc::clone(&self.inner);
            let orig_owned = originator.map(str::to_string);
            let result = self
                .delegate_to_p_module(
                    &proto_name,
                    "verifySignature",
                    PermissionsModuleArgs::VerifySignature(args),
                    o,
                    move |transformed| async move {
                        match transformed {
                            PermissionsModuleArgs::VerifySignature(a) => inner
                                .verify_signature(a, orig_owned.as_deref())
                                .await
                                .map(PermissionsModuleResult::VerifySignature),
                            other => {
                                Err(bsv::wallet::error::WalletError::InvalidParameter(format!(
                                    "P-module returned {} args for verifySignature",
                                    other.method()
                                )))
                            }
                        }
                    },
                )
                .await?;
            return match result {
                PermissionsModuleResult::VerifySignature(r) => Ok(r),
                _ => Err(bsv::wallet::error::WalletError::Internal(
                    "P-module returned mismatched result type for verifySignature".into(),
                )),
            };
        }

        let (name, sec) = protocol_info(&args.protocol_id);
        let cpty = counterparty_str(&args.counterparty);
        ensure::ensure_protocol_permission(
            self,
            o,
            &name,
            sec,
            &cpty,
            args.privileged,
            "signatureVerification",
        )
        .await?;
        self.inner.verify_signature(args, originator).await
    }

    // -----------------------------------------------------------------------
    // Certificate methods
    // -----------------------------------------------------------------------

    /// Checks protocol permission for certificate acquisition before delegating.
    ///
    /// If `config.require_certificate_access_for_acquisition` is true,
    /// calls `ensure_protocol_permission` with protocol
    /// `"certificate acquisition {base64(cert_type)}"`.
    async fn acquire_certificate(
        &self,
        args: AcquireCertificateArgs,
        originator: Option<&str>,
    ) -> Result<Certificate, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if self.config.require_certificate_access_for_acquisition {
            let cert_type_str = BASE64_STANDARD.encode(args.cert_type.0);
            ensure::ensure_protocol_permission(
                self,
                o,
                &format!("certificate acquisition {cert_type_str}"),
                1,
                "self",
                args.privileged,
                "generic",
            )
            .await?;
        }
        self.inner.acquire_certificate(args, originator).await
    }

    /// Checks protocol permission for certificate listing before delegating.
    ///
    /// If `config.require_certificate_access_for_listing` is true,
    /// calls `ensure_protocol_permission` with protocol `"certificate list"`.
    async fn list_certificates(
        &self,
        args: ListCertificatesArgs,
        originator: Option<&str>,
    ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if self.config.require_certificate_access_for_listing {
            ensure::ensure_protocol_permission(
                self,
                o,
                "certificate list",
                1,
                "self",
                *args.privileged,
                "generic",
            )
            .await?;
        }
        self.inner.list_certificates(args, originator).await
    }

    /// Checks certificate access permission before proving a certificate.
    ///
    /// Always calls `ensure_certificate_access` with the certificate type,
    /// fields to reveal, and verifier public key.
    async fn prove_certificate(
        &self,
        args: ProveCertificateArgs,
        originator: Option<&str>,
    ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        let cert_type_str = args
            .certificate
            .cert_type
            .as_ref()
            .map(|ct| BASE64_STANDARD.encode(ct.0))
            .unwrap_or_default();
        let verifier_hex = args.verifier.to_der_hex();
        ensure::ensure_certificate_access(
            self,
            o,
            &cert_type_str,
            Some(&args.fields_to_reveal),
            Some(&verifier_hex),
            *args.privileged,
            "disclosure",
        )
        .await?;
        self.inner.prove_certificate(args, originator).await
    }

    /// Checks protocol permission for certificate relinquishment before delegating.
    ///
    /// If `config.require_certificate_access_for_relinquishing` is true,
    /// calls `ensure_protocol_permission` with protocol
    /// `"certificate relinquishment {base64(cert_type)}"`.
    async fn relinquish_certificate(
        &self,
        args: RelinquishCertificateArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
        let o = orig(originator);
        if self.config.require_certificate_access_for_relinquishing {
            let cert_type_str = BASE64_STANDARD.encode(args.cert_type.0);
            ensure::ensure_protocol_permission(
                self,
                o,
                &format!("certificate relinquishment {cert_type_str}"),
                1,
                "self",
                false,
                "generic",
            )
            .await?;
        }
        self.inner.relinquish_certificate(args, originator).await
    }

    // -----------------------------------------------------------------------
    // Discovery methods
    // -----------------------------------------------------------------------

    /// Checks certificate access if config flag is set.
    /// Discovery args don't specify cert_type, so we use a generic "discovery" check.
    async fn discover_by_identity_key(
        &self,
        args: DiscoverByIdentityKeyArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
        if self.config.require_certificate_access_for_discovery {
            let o = orig(originator);
            ensure::ensure_certificate_access(self, o, "*", None, None, false, "discovery").await?;
        }
        self.inner.discover_by_identity_key(args, originator).await
    }

    /// Checks certificate access if config flag is set.
    async fn discover_by_attributes(
        &self,
        args: DiscoverByAttributesArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
        if self.config.require_certificate_access_for_discovery {
            let o = orig(originator);
            ensure::ensure_certificate_access(self, o, "*", None, None, false, "discovery").await?;
        }
        self.inner.discover_by_attributes(args, originator).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                req: PermissionsModuleRequest,
            ) -> Result<PermissionsModuleArgs, bsv::wallet::error::WalletError> {
                Ok(req.args)
            }

            async fn on_response(
                &self,
                res: PermissionsModuleResult,
                _context: PermissionsModuleResponseContext,
            ) -> Result<PermissionsModuleResult, bsv::wallet::error::WalletError> {
                Ok(res)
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
        // Admin with port 443 should be normalized
        let mgr = make_manager("https://admin.example.com:443");
        assert!(mgr.is_admin(Some("admin.example.com")));
        assert!(mgr.is_admin(Some("ADMIN.EXAMPLE.COM")));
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

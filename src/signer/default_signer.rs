//! DefaultWalletSigner -- the production implementation of WalletSigner.
//!
//! Coordinates between the storage layer, BSV SDK signing, and wallet services
//! to implement the full createAction/signAction/internalizeAction/abortAction
//! lifecycle.

use std::collections::{HashMap, VecDeque};
use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;

use bsv::primitives::public_key::PublicKey;
use bsv::transaction::transaction::Transaction;
use bsv::wallet::interfaces::AbortActionResult;
use bsv::wallet::KeyDeriverApi;

use crate::error::{WalletError, WalletResult};
use crate::services::traits::WalletServices;
use crate::signer::backend::SigningBackend;
use crate::signer::signing_context::SigningContext;
use crate::signer::signing_provider::SigningProvider;
use crate::signer::traits::WalletSigner;
use crate::signer::types::{
    OutpointInfo, PendingSignAction, PendingStorageInput, SignerCreateActionResult,
    SignerInternalizeActionResult, SignerSignActionResult, ValidAbortActionArgs,
    ValidCreateActionArgs, ValidCreateActionInput, ValidInternalizeActionArgs, ValidSignActionArgs,
};
use crate::status::TransactionStatus;
use crate::storage::action_types::StorageCreateActionResult;
use crate::storage::find_args::{
    FindOutputsArgs, FindTransactionsArgs, OutputPartial, TransactionPartial,
};
use crate::storage::manager::WalletStorageManager;
use crate::types::Chain;

/// Default TTL for cached in-memory pending sign actions before eviction.
const PENDING_SIGN_ACTION_TTL: Duration = Duration::from_secs(3600);

/// Maximum number of concurrent cached pending sign actions retained in memory.
/// Older entries beyond this cap are evicted on insert (they remain recoverable
/// from storage via `recover_pending_sign_action`).
const MAX_PENDING_SIGN_ACTIONS: usize = 256;

/// Maximum cumulative estimated byte footprint of cached pending sign actions
/// (32 MiB). Prevents large transactions or BEEF payloads from exhausting RAM;
/// evicted or oversized entries are transparently recovered from storage on
/// `sign_action`.
const MAX_PENDING_SIGN_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of lightweight option-metadata sidecar entries retained when
/// full `PendingSignAction` payloads are evicted or exceed `MAX_PENDING_SIGN_BYTES`.
const MAX_EVICTED_OPTIONS: usize = 2048;

/// Lightweight execution options persisted for a pending signAction so cache
/// eviction or process restart never silently loses `is_delayed`, `sendWith`,
/// `known_txids`, or `return_txid_only` (P1-1).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct PersistedPendingSignOptions {
    is_delayed: bool,
    is_send_with: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    send_with: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    known_txids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    return_txid_only: Option<bool>,
}

impl PersistedPendingSignOptions {
    fn from_args(args: &ValidCreateActionArgs) -> Self {
        Self {
            is_delayed: args.is_delayed,
            is_send_with: args.is_send_with,
            send_with: args.options.send_with.clone(),
            known_txids: args.options.known_txids.clone(),
            return_txid_only: args.options.return_txid_only.0,
        }
    }
}

fn pending_options_event_name(identity_key: &str, reference: &str) -> String {
    format!("PendingSignActionOptions:{identity_key}:{reference}")
}

/// Cached pending sign action with insertion timestamp and byte estimate for
/// bounded eviction.
#[derive(Debug, Clone)]
struct PendingSignActionEntry {
    action: PendingSignAction,
    created_at: Instant,
    estimated_bytes: usize,
}

fn estimate_pending_action_bytes(action: &PendingSignAction) -> usize {
    action.tx.len()
        + action.dcr.input_beef.as_ref().map_or(0, Vec::len)
        + action.args.input_beef.as_ref().map_or(0, Vec::len)
        + action.pdi.len() * 256
        + 1024
}

/// Bounded in-memory cache of delayed-signing actions enforcing TTL, entry
/// count, and total byte-budget ceilings with hysteretic capacity shrinking.
#[derive(Debug, Default)]
struct PendingSignActionCache {
    entries: HashMap<String, PendingSignActionEntry>,
    /// Bounded lightweight options fallback for entries evicted due to RAM/count
    /// caps (durable storage in `monitor_events` handles full restarts).
    /// Each entry stores `(options, created_at, generation)` for O(1) FIFO eviction.
    evicted_options: HashMap<String, (PersistedPendingSignOptions, Instant, u64)>,
    evicted_order: VecDeque<(String, u64)>,
    evicted_next_gen: u64,
    total_bytes: usize,
}

impl PendingSignActionCache {
    fn new() -> Self {
        Self::default()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn compact_evicted_order(&mut self) {
        if self.evicted_order.len() > self.evicted_options.len().saturating_mul(2) + 64 {
            let opts = &self.evicted_options;
            self.evicted_order
                .retain(|(k, g)| opts.get(k).is_some_and(|(_, _, cur_g)| cur_g == g));
            self.evicted_order
                .shrink_to(self.evicted_options.len() + 64);
        }
    }

    fn record_evicted_options(
        &mut self,
        reference: String,
        opts: PersistedPendingSignOptions,
        now: Instant,
    ) {
        if self.evicted_options.len() >= MAX_EVICTED_OPTIONS
            && !self.evicted_options.contains_key(&reference)
        {
            while let Some((oldest_key, oldest_gen)) = self.evicted_order.pop_front() {
                if self
                    .evicted_options
                    .get(&oldest_key)
                    .is_some_and(|(_, _, g)| *g == oldest_gen)
                {
                    self.evicted_options.remove(&oldest_key);
                    break;
                }
            }
        }
        let gen = self.evicted_next_gen;
        self.evicted_next_gen = self.evicted_next_gen.wrapping_add(1);
        self.evicted_order.push_back((reference.clone(), gen));
        self.evicted_options.insert(reference, (opts, now, gen));
        self.compact_evicted_order();
    }

    fn evict_expired(&mut self, now: Instant) {
        let mut removed_bytes = 0usize;
        self.entries.retain(|_, entry| {
            let keep = now.duration_since(entry.created_at) < PENDING_SIGN_ACTION_TTL;
            if !keep {
                removed_bytes = removed_bytes.saturating_add(entry.estimated_bytes);
            }
            keep
        });
        self.evicted_options
            .retain(|_, (_, ts, _)| now.duration_since(*ts) < PENDING_SIGN_ACTION_TTL);
        self.compact_evicted_order();
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        crate::utility::maybe_shrink_map(&mut self.entries);
        crate::utility::maybe_shrink_map(&mut self.evicted_options);
    }

    fn insert(&mut self, mut action: PendingSignAction) {
        // `signer_sign_action` only reads `pending.dcr.input_beef`; drop any
        // duplicate copy carried on `args.input_beef` to halve memory footprint.
        action.args.input_beef = None;

        let now = Instant::now();
        self.evict_expired(now);

        if let Some(prev) = self.entries.remove(&action.reference) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.estimated_bytes);
        }

        let estimated_bytes = estimate_pending_action_bytes(&action);
        if estimated_bytes > MAX_PENDING_SIGN_BYTES {
            // Single entry exceeds cache budget; skip caching the heavy payload
            // while retaining lightweight execution options for recovery.
            let opts = PersistedPendingSignOptions::from_args(&action.args);
            self.record_evicted_options(action.reference, opts, now);
            crate::utility::maybe_shrink_map(&mut self.entries);
            return;
        }

        while self.entries.len() >= MAX_PENDING_SIGN_ACTIONS
            || self.total_bytes.saturating_add(estimated_bytes) > MAX_PENDING_SIGN_BYTES
        {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.created_at)
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    if let Some(removed) = self.entries.remove(&k) {
                        self.total_bytes = self.total_bytes.saturating_sub(removed.estimated_bytes);
                        let opts = PersistedPendingSignOptions::from_args(&removed.action.args);
                        self.record_evicted_options(k, opts, removed.created_at);
                    }
                }
                None => break,
            }
        }

        let reference = action.reference.clone();
        self.evicted_options.remove(&reference);
        self.entries.insert(
            reference,
            PendingSignActionEntry {
                action,
                created_at: now,
                estimated_bytes,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(estimated_bytes);
        crate::utility::maybe_shrink_map(&mut self.entries);
    }

    fn get_cloned(&mut self, reference: &str) -> Option<PendingSignAction> {
        self.evict_expired(Instant::now());
        self.entries.get(reference).map(|e| e.action.clone())
    }

    fn get_evicted_options(&mut self, reference: &str) -> Option<PersistedPendingSignOptions> {
        self.evict_expired(Instant::now());
        self.evicted_options
            .get(reference)
            .map(|(opts, _, _)| opts.clone())
    }

    fn remove(&mut self, reference: &str) {
        if let Some(removed) = self.entries.remove(reference) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.estimated_bytes);
            crate::utility::maybe_shrink_map(&mut self.entries);
        }
        if self.evicted_options.remove(reference).is_some() {
            crate::utility::maybe_shrink_map(&mut self.evicted_options);
            self.compact_evicted_order();
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to(0);
        self.evicted_options.clear();
        self.evicted_options.shrink_to(0);
        self.evicted_order.clear();
        self.evicted_order.shrink_to_fit();
        self.evicted_next_gen = 0;
        self.total_bytes = 0;
    }
}

/// Production implementation of the WalletSigner trait.
///
/// Holds references to storage, services, and key material. Manages
/// in-memory PendingSignAction state for the delayed signing flow.
///
/// This is the **only** signer a [`Wallet`] owns, and it holds the **only**
/// `pending_sign_actions` map. A delegated custody backend is injected *into*
/// it as `signing_provider` rather than wrapped around it — a second signer
/// alongside this one would split that map, and a `signAction` would look for
/// its reference in the map the matching `createAction` never wrote to.
///
/// [`Wallet`]: crate::wallet::wallet::Wallet
pub struct DefaultWalletSigner {
    /// The storage manager for database operations.
    pub storage: Arc<WalletStorageManager>,
    /// The wallet services for network operations (broadcast, chain tracker, etc).
    pub services: Arc<dyn WalletServices>,
    /// The key deriver for BRC-42/BRC-29 key derivation.
    pub key_deriver: Arc<dyn KeyDeriverApi>,
    /// The chain being operated on.
    pub chain: Chain,
    /// The wallet's identity public key.
    pub identity_key: PublicKey,
    /// Optional delegated custody backend. When `Some`, every change-output
    /// derivation and input signature comes from the provider and `key_deriver`
    /// is never asked for a root key on the action path.
    signing_provider: Option<Arc<dyn SigningProvider>>,
    /// Bounded in-memory store for pending sign actions (delayed signing).
    /// Uses tokio::sync::Mutex for async access.
    pending_sign_actions: tokio::sync::Mutex<PendingSignActionCache>,
}

impl DefaultWalletSigner {
    /// Create a new DefaultWalletSigner.
    ///
    /// Pass `signing_provider: None` for a local-key wallet. Pass `Some` to
    /// delegate derivation and signing to a custody backend that holds no
    /// local root key.
    pub fn new(
        storage: Arc<WalletStorageManager>,
        services: Arc<dyn WalletServices>,
        key_deriver: Arc<dyn KeyDeriverApi>,
        chain: Chain,
        identity_key: PublicKey,
        signing_provider: Option<Arc<dyn SigningProvider>>,
    ) -> Self {
        Self {
            storage,
            services,
            key_deriver,
            chain,
            identity_key,
            signing_provider,
            pending_sign_actions: tokio::sync::Mutex::new(PendingSignActionCache::new()),
        }
    }

    /// The injected delegated custody backend, if any.
    pub fn signing_provider(&self) -> Option<&Arc<dyn SigningProvider>> {
        self.signing_provider.as_ref()
    }

    /// Return the current number of cached in-memory pending sign actions.
    pub async fn pending_sign_action_count(&self) -> usize {
        self.pending_sign_actions.lock().await.len()
    }

    /// The custody backend for this signer: the injected provider if there is
    /// one, otherwise local derivation from `key_deriver`'s root key.
    fn backend(&self) -> SigningBackend<'_> {
        match &self.signing_provider {
            Some(provider) => SigningBackend::Delegated(provider.as_ref()),
            None => SigningBackend::Local {
                key_deriver: self.key_deriver.as_ref(),
                identity_pub_key: &self.identity_key,
            },
        }
    }

    /// The auth string used for storage operations (identity key hex).
    fn auth(&self) -> String {
        self.identity_key.to_der_hex()
    }

    /// Recover a PendingSignAction from storage for out-of-session signAction calls.
    ///
    /// When the in-memory HashMap does not contain the reference (e.g. after a
    /// process restart), this method reconstructs the PendingSignAction by:
    /// 1. Looking up the Transaction record by reference.
    /// 2. Verifying the transaction is still awaiting signatures.
    /// 3. Parsing the stored unsigned raw_tx to get input outpoints.
    /// 4. Looking up the Output records for each spent input to get derivation
    ///    data needed for BRC-29 signing.
    /// 5. Assembling a PendingSignAction with all fields required by signer_sign_action.
    async fn recover_pending_sign_action(
        &self,
        reference: &str,
    ) -> WalletResult<PendingSignAction> {
        let auth = self.auth();

        // --- Step 1: Find the user ---
        let user = self
            .storage
            .find_user_by_identity_key(&auth)
            .await?
            .ok_or_else(|| WalletError::Unauthorized("User not found".to_string()))?;

        // --- Step 2: Find the transaction by reference ---
        let txs = self
            .storage
            .find_transactions(&FindTransactionsArgs {
                partial: TransactionPartial {
                    user_id: Some(user.user_id),
                    reference: Some(reference.to_string()),
                    ..Default::default()
                },
                no_raw_tx: false,
                ..Default::default()
            })
            .await?;

        let tx_record = txs
            .into_iter()
            .next()
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: "reference".to_string(),
                must_be: "a reference for an existing unsigned transaction".to_string(),
            })?;

        // --- Step 3: Verify the transaction is in a signable state ---
        let signable_statuses = [TransactionStatus::Unsigned, TransactionStatus::Nosend];
        if !signable_statuses.contains(&tx_record.status) {
            return Err(WalletError::InvalidOperation(format!(
                "Transaction '{}' has status '{}' and cannot be signed",
                reference, tx_record.status
            )));
        }

        // --- Step 4: Get raw_tx and input_beef from the transaction ---
        let raw_tx_bytes = tx_record.raw_tx.ok_or_else(|| {
            WalletError::Internal(format!(
                "Transaction '{reference}' has no raw_tx stored for signing recovery"
            ))
        })?;
        let input_beef = tx_record.input_beef;

        // --- Step 5: Parse the unsigned transaction to get input outpoints ---
        let mut cursor = Cursor::new(&raw_tx_bytes);
        let unsigned_tx = Transaction::from_binary(&mut cursor).map_err(|e| {
            WalletError::Internal(format!(
                "Failed to parse stored unsigned transaction for reference '{reference}': {e}"
            ))
        })?;

        // --- Step 6: Find all Output records spent by this transaction ---
        let spent_outputs = self
            .storage
            .find_outputs_storage(&FindOutputsArgs {
                partial: OutputPartial {
                    spent_by: Some(tx_record.transaction_id),
                    ..Default::default()
                },
                no_script: false,
                ..Default::default()
            })
            .await?;

        // --- Step 7: Build PendingStorageInput entries and caller input metadata ---
        // For each input in the unsigned transaction, find the matching spent output
        // (matched by txid + vout) to get the derivation data needed for signing.
        let mut pdi: Vec<PendingStorageInput> = Vec::new();
        let mut recovered_caller_inputs: Vec<ValidCreateActionInput> = Vec::new();

        for (vin, input) in unsigned_tx.inputs.iter().enumerate() {
            let source_txid = input.source_txid.as_deref().unwrap_or("");
            let source_vout = input.source_output_index;

            // Find the matching spent output record
            let spent_output = spent_outputs
                .iter()
                .find(|o| o.txid.as_deref() == Some(source_txid) && o.vout == source_vout as i32);

            let mut is_storage_input = false;
            if let Some(output) = spent_output {
                // Only storage-provided (BRC-29/P2PKH) inputs need signing derivation data.
                let derivation_prefix = output.derivation_prefix.clone().unwrap_or_default();
                let derivation_suffix = output.derivation_suffix.clone().unwrap_or_default();

                if !derivation_prefix.is_empty() || !derivation_suffix.is_empty() {
                    is_storage_input = true;
                    let locking_script_hex = output
                        .locking_script
                        .as_ref()
                        .map(|b| {
                            b.iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<String>()
                        })
                        .unwrap_or_default();

                    pdi.push(PendingStorageInput {
                        vin: vin as u32,
                        derivation_prefix,
                        derivation_suffix,
                        unlocker_pub_key: output.sender_identity_key.clone(),
                        source_satoshis: output.satoshis as u64,
                        locking_script: locking_script_hex,
                    });
                }
            }

            if !is_storage_input {
                let existing_script = input
                    .unlocking_script
                    .as_ref()
                    .map(|s| s.to_binary())
                    .filter(|b| !b.is_empty());
                recovered_caller_inputs.push(ValidCreateActionInput {
                    outpoint: OutpointInfo {
                        txid: source_txid.to_string(),
                        vout: source_vout,
                    },
                    input_description: String::new(),
                    unlocking_script_length: existing_script
                        .as_ref()
                        .map(|s| s.len())
                        .unwrap_or(usize::MAX),
                    unlocking_script: existing_script,
                    sequence_number: input.sequence,
                });
            }
        }

        // --- Step 8: Build a minimal StorageCreateActionResult ---
        // Only input_beef is used by signer_sign_action (for build_beef_bytes).
        let dcr = StorageCreateActionResult {
            reference: reference.to_string(),
            version: tx_record.version.unwrap_or(1) as u32,
            lock_time: tx_record.lock_time.unwrap_or(0) as u32,
            inputs: vec![],
            outputs: vec![],
            derivation_prefix: String::new(),
            input_beef,
            no_send_change_output_vouts: None,
        };

        // --- Step 9: Recover persisted execution options (in-memory eviction fallback or monitor_events) ---
        let persisted_opts = {
            let from_cache = self
                .pending_sign_actions
                .lock()
                .await
                .get_evicted_options(reference);
            if let Some(opts) = from_cache {
                opts
            } else {
                use crate::storage::find_args::{
                    FindMonitorEventsArgs, MonitorEventPartial, Paged,
                };
                let event_name = pending_options_event_name(&auth, reference);
                let mut events = self
                    .storage
                    .find_monitor_events(&FindMonitorEventsArgs {
                        partial: MonitorEventPartial {
                            event: Some(event_name),
                            ..Default::default()
                        },
                        since: None,
                        paged: Some(Paged {
                            limit: 5,
                            offset: 0,
                        }),
                    })
                    .await?;
                events.sort_by_key(|e| std::cmp::Reverse(e.id));
                match events.into_iter().find_map(|ev| {
                    ev.details
                        .as_deref()
                        .and_then(|d| serde_json::from_str::<PersistedPendingSignOptions>(d).ok())
                }) {
                    Some(opts) => opts,
                    None => {
                        tracing::warn!(
                            reference = %reference,
                            "No persisted PendingSignActionOptions found for recovered pending signAction; falling back to defaults"
                        );
                        PersistedPendingSignOptions::default()
                    }
                }
            }
        };

        // --- Step 10: Build a recovered ValidCreateActionArgs ---
        use bsv::wallet::interfaces::CreateActionOptions;
        use bsv::wallet::types::BooleanDefaultFalse;
        let recovered_options = CreateActionOptions {
            send_with: persisted_opts.send_with,
            known_txids: persisted_opts.known_txids,
            return_txid_only: BooleanDefaultFalse(persisted_opts.return_txid_only),
            ..CreateActionOptions::default()
        };
        let args_stub = ValidCreateActionArgs {
            description: tx_record.description,
            inputs: recovered_caller_inputs,
            outputs: vec![],
            lock_time: dcr.lock_time,
            version: dcr.version,
            labels: vec![],
            options: recovered_options,
            input_beef: None,
            is_new_tx: true,
            is_sign_action: true,
            is_no_send: tx_record.status == TransactionStatus::Nosend,
            is_delayed: persisted_opts.is_delayed,
            is_send_with: persisted_opts.is_send_with,
        };

        Ok(PendingSignAction {
            reference: reference.to_string(),
            dcr,
            args: args_stub,
            tx: raw_tx_bytes,
            amount: 0, // not used by signer_sign_action
            pdi,
        })
    }
}

#[async_trait]
impl WalletSigner for DefaultWalletSigner {
    async fn create_action(
        &self,
        args: ValidCreateActionArgs,
        ctx: &SigningContext,
    ) -> WalletResult<SignerCreateActionResult> {
        let auth = self.auth();
        let (result, pending) = crate::signer::methods::create_action::signer_create_action(
            self.storage.as_ref(),
            self.services.as_ref(),
            &self.backend(),
            &auth,
            &args,
            ctx,
        )
        .await?;

        // If delayed signing, persist lightweight execution options durably
        // (survives cache eviction and restarts) and cache the pending action.
        if let Some(p) = pending {
            let opts = PersistedPendingSignOptions::from_args(&p.args);
            if let Ok(details) = serde_json::to_string(&opts) {
                let now = chrono::Utc::now().naive_utc();
                let event = crate::tables::MonitorEvent {
                    created_at: now,
                    updated_at: now,
                    id: 0,
                    event: pending_options_event_name(&auth, &p.reference),
                    details: Some(details),
                };
                if let Err(e) = self.storage.insert_monitor_event(&event).await {
                    tracing::debug!(
                        reference = %p.reference,
                        "Best-effort persist of pending signAction options skipped: {e}"
                    );
                }
            }
            self.pending_sign_actions.lock().await.insert(p);
        }

        Ok(result)
    }

    async fn sign_action(
        &self,
        args: ValidSignActionArgs,
        ctx: &SigningContext,
    ) -> WalletResult<SignerSignActionResult> {
        let auth = self.auth();
        // Clone (do NOT remove) from in-memory state so a failed sign_action
        // attempt (e.g., invalid spends or transient failure) does not destroy
        // the pending state before the caller can retry or abort.
        let pending = self
            .pending_sign_actions
            .lock()
            .await
            .get_cloned(&args.reference);

        let pending = match pending {
            Some(p) => p,
            None => self.recover_pending_sign_action(&args.reference).await?,
        };

        let result = crate::signer::methods::sign_action::signer_sign_action(
            self.storage.as_ref(),
            self.services.as_ref(),
            &self.backend(),
            &auth,
            &args,
            &pending,
            ctx,
        )
        .await?;

        // Only remove from pending cache and persisted options after signing & storage commit succeed.
        self.pending_sign_actions
            .lock()
            .await
            .remove(&args.reference);
        let _ = self
            .storage
            .delete_monitor_events_before_id(
                &pending_options_event_name(&auth, &args.reference),
                i64::MAX,
            )
            .await;

        Ok(result)
    }

    async fn internalize_action(
        &self,
        args: ValidInternalizeActionArgs,
    ) -> WalletResult<SignerInternalizeActionResult> {
        crate::signer::methods::internalize_action::signer_internalize_action(
            self.storage.as_ref(),
            self.services.as_ref(),
            self.key_deriver.as_ref(),
            &self.auth(),
            &args,
            // With no injected provider this derives locally via key_deriver,
            // identical to the pre-provider path. With one, the provider owns
            // the BRC-29 wallet-payment derivation.
            self.signing_provider.as_deref(),
        )
        .await
    }

    async fn abort_action(&self, args: ValidAbortActionArgs) -> WalletResult<AbortActionResult> {
        let auth = self.auth();
        let result = crate::signer::methods::abort_action::signer_abort_action(
            self.storage.as_ref(),
            &auth,
            &args,
        )
        .await?;

        // Only remove from pending cache and persisted options after storage abort succeeds (P2-NEW-1).
        self.pending_sign_actions
            .lock()
            .await
            .remove(&args.reference);
        let _ = self
            .storage
            .delete_monitor_events_before_id(
                &pending_options_event_name(&auth, &args.reference),
                i64::MAX,
            )
            .await;

        Ok(result)
    }

    async fn clear_pending_sign_actions(&self) {
        self.pending_sign_actions.lock().await.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv::wallet::interfaces::CreateActionOptions;

    fn make_pending(
        reference: &str,
        tx_bytes: usize,
        dcr_beef_bytes: usize,
        args_beef_bytes: usize,
    ) -> PendingSignAction {
        PendingSignAction {
            reference: reference.to_string(),
            dcr: StorageCreateActionResult {
                reference: reference.to_string(),
                version: 1,
                lock_time: 0,
                inputs: vec![],
                outputs: vec![],
                derivation_prefix: String::new(),
                input_beef: (dcr_beef_bytes > 0).then(|| vec![0xAA; dcr_beef_bytes]),
                no_send_change_output_vouts: None,
            },
            args: ValidCreateActionArgs {
                description: "test".to_string(),
                inputs: vec![],
                outputs: vec![],
                lock_time: 0,
                version: 1,
                labels: vec![],
                options: CreateActionOptions::default(),
                input_beef: (args_beef_bytes > 0).then(|| vec![0xBB; args_beef_bytes]),
                is_new_tx: true,
                is_sign_action: true,
                is_no_send: false,
                is_delayed: true,
                is_send_with: false,
            },
            tx: vec![0x01; tx_bytes],
            amount: 0,
            pdi: vec![],
        }
    }

    #[test]
    fn pending_cache_strips_redundant_args_input_beef_and_enforces_byte_budget() {
        let mut cache = PendingSignActionCache::new();

        // Insert a 10 MiB action that carries a duplicate 10 MiB args.input_beef.
        cache.insert(make_pending(
            "ref-0",
            1024,
            10 * 1024 * 1024,
            10 * 1024 * 1024,
        ));
        let fetched = cache.get_cloned("ref-0").expect("present");
        assert!(
            fetched.args.input_beef.is_none(),
            "redundant args.input_beef must be stripped on cache insert"
        );
        assert_eq!(
            fetched.dcr.input_beef.as_ref().map(Vec::len),
            Some(10 * 1024 * 1024)
        );
        assert!(cache.total_bytes < 11 * 1024 * 1024);

        // Insert 5 more 10 MiB entries -> total_bytes must never exceed MAX_PENDING_SIGN_BYTES (32 MiB).
        for i in 1..=5 {
            cache.insert(make_pending(&format!("ref-{i}"), 1024, 10 * 1024 * 1024, 0));
            assert!(
                cache.total_bytes <= MAX_PENDING_SIGN_BYTES,
                "byte cap exceeded after insert {i}: {}",
                cache.total_bytes
            );
            assert!(cache.len() <= 3);
        }

        // Single oversized entry (>32 MiB) is skipped without evicting cache into broken state.
        cache.insert(make_pending(
            "oversized",
            1024,
            MAX_PENDING_SIGN_BYTES + 1,
            0,
        ));
        assert!(cache.get_cloned("oversized").is_none());
        assert!(cache.total_bytes <= MAX_PENDING_SIGN_BYTES);

        // Clear shrinks capacity to 0 and zeroes total_bytes.
        cache.clear();
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.total_bytes, 0);
        assert_eq!(cache.entries.capacity(), 0);
    }
}

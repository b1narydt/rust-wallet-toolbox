//! DefaultWalletSigner -- the production implementation of WalletSigner.
//!
//! Coordinates between the storage layer, BSV SDK signing, and wallet services
//! to implement the full createAction/signAction/internalizeAction/abortAction
//! lifecycle.

use std::collections::HashMap;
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

/// Cached pending sign action with insertion timestamp for bounded eviction.
#[derive(Debug, Clone)]
struct PendingSignActionEntry {
    action: PendingSignAction,
    created_at: Instant,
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
    pending_sign_actions: tokio::sync::Mutex<HashMap<String, PendingSignActionEntry>>,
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
            pending_sign_actions: tokio::sync::Mutex::new(HashMap::new()),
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

    /// Evict expired entries and enforce `MAX_PENDING_SIGN_ACTIONS`.
    fn evict_stale_pending(map: &mut HashMap<String, PendingSignActionEntry>) {
        let now = Instant::now();
        map.retain(|_, entry| now.duration_since(entry.created_at) < PENDING_SIGN_ACTION_TTL);
        while map.len() >= MAX_PENDING_SIGN_ACTIONS {
            let oldest_key = map
                .iter()
                .min_by_key(|(_, entry)| entry.created_at)
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    map.remove(&k);
                }
                None => break,
            }
        }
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

        // --- Step 9: Build a recovered ValidCreateActionArgs ---
        use bsv::wallet::interfaces::CreateActionOptions;
        let args_stub = ValidCreateActionArgs {
            description: tx_record.description,
            inputs: recovered_caller_inputs,
            outputs: vec![],
            lock_time: dcr.lock_time,
            version: dcr.version,
            labels: vec![],
            options: CreateActionOptions::default(),
            input_beef: None,
            is_new_tx: true,
            is_sign_action: true,
            is_no_send: tx_record.status == TransactionStatus::Nosend,
            is_delayed: false,
            is_send_with: false,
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
        let (result, pending) = crate::signer::methods::create_action::signer_create_action(
            self.storage.as_ref(),
            self.services.as_ref(),
            &self.backend(),
            &self.auth(),
            &args,
            ctx,
        )
        .await?;

        // If delayed signing, store the pending sign action with bounded eviction.
        if let Some(p) = pending {
            let mut map = self.pending_sign_actions.lock().await;
            Self::evict_stale_pending(&mut map);
            map.insert(
                p.reference.clone(),
                PendingSignActionEntry {
                    action: p,
                    created_at: Instant::now(),
                },
            );
        }

        Ok(result)
    }

    async fn sign_action(
        &self,
        args: ValidSignActionArgs,
        ctx: &SigningContext,
    ) -> WalletResult<SignerSignActionResult> {
        // Clone (do NOT remove) from in-memory state so a failed sign_action
        // attempt (e.g., invalid spends or transient failure) does not destroy
        // the pending state before the caller can retry or abort.
        let pending = {
            let mut map = self.pending_sign_actions.lock().await;
            Self::evict_stale_pending(&mut map);
            map.get(&args.reference).map(|e| e.action.clone())
        };

        let pending = match pending {
            Some(p) => p,
            None => self.recover_pending_sign_action(&args.reference).await?,
        };

        let result = crate::signer::methods::sign_action::signer_sign_action(
            self.storage.as_ref(),
            self.services.as_ref(),
            &self.backend(),
            &self.auth(),
            &args,
            &pending,
            ctx,
        )
        .await?;

        // Only remove from pending cache after signing & storage commit succeed.
        {
            let mut map = self.pending_sign_actions.lock().await;
            map.remove(&args.reference);
        }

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
        // Remove from in-memory pending map if present
        {
            let mut map = self.pending_sign_actions.lock().await;
            map.remove(&args.reference);
        }

        crate::signer::methods::abort_action::signer_abort_action(
            self.storage.as_ref(),
            &self.auth(),
            &args,
        )
        .await
    }

    async fn clear_pending_sign_actions(&self) {
        self.pending_sign_actions.lock().await.clear();
    }
}

//! Authentication manager for WAB-based wallet authentication.
//!
//! Provides `WalletAuthenticationManager` which wraps an inner wallet with
//! WAB-based authentication flow. Before authentication completes, all
//! WalletInterface methods (except `is_authenticated` and `wait_for_authentication`)
//! return `WERR_NOT_ACTIVE`. After successful auth, calls delegate to the inner wallet.
//!
//! Composes CWI base class logic (UMP tokens, PBKDF2 key derivation, password +
//! presentation key management) and R-Puzzle faucet funding.

/// CWI-style key derivation functions (PBKDF2, XOR, identity key derivation).
pub mod cwi_logic;
/// Authentication state types, snapshot, and profile.
pub mod types;
/// UMP token struct and overlay lookup/creation.
pub mod ump_token;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore};

/// Process-wide semaphore bounding concurrent Argon2id key derivations.
///
/// Each Argon2id invocation allocates ~64 MiB of working memory (OWASP
/// interactive parameters). Capping concurrency to `(cpus / 2).clamp(2, 8)`
/// prevents unbounded RAM spikes under burst authentication load while
/// scaling throughput on multi-core pods.
static ARGON2_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

/// Maximum time an auth request waits for an Argon2id derivation slot.
const ARGON2_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(30);

/// Return the process-wide semaphore limiting concurrent Argon2id derivations.
pub(crate) fn argon2_semaphore() -> &'static Arc<Semaphore> {
    ARGON2_SEMAPHORE.get_or_init(|| {
        let permits = std::thread::available_parallelism()
            .map(|n| n.get() / 2)
            .unwrap_or(2)
            .clamp(2, 8);
        Arc::new(Semaphore::new(permits))
    })
}

/// Acquire an owned permit for a single Argon2id derivation with a bounded wait.
///
/// Callers must move the returned permit into the `spawn_blocking` closure so
/// concurrency stays bounded even if the awaiting async task is cancelled.
pub(crate) async fn acquire_argon2_permit() -> Result<OwnedSemaphorePermit, WalletError> {
    tokio::time::timeout(
        ARGON2_ACQUIRE_TIMEOUT,
        Arc::clone(argon2_semaphore()).acquire_owned(),
    )
    .await
    .map_err(|_| {
        WalletError::Internal(
            "Timed out waiting for Argon2id key derivation slot (server busy)".to_string(),
        )
    })?
    .map_err(|_| WalletError::Internal("Argon2id semaphore unexpectedly closed".to_string()))
}

use bsv::primitives::big_number::BigNumber;
use bsv::primitives::hash::sha256;
use bsv::primitives::private_key::PrivateKey;
use bsv::script::op::Op;
use bsv::script::templates::r_puzzle::{RPuzzle, RPuzzleType};
use bsv::wallet::interfaces::{
    AbortActionArgs, AbortActionResult, AcquireCertificateArgs, AuthenticatedResult, Certificate,
    CreateActionArgs, CreateActionResult, CreateHmacArgs, CreateHmacResult, CreateSignatureArgs,
    CreateSignatureResult, DecryptArgs, DecryptResult, DiscoverByAttributesArgs,
    DiscoverByIdentityKeyArgs, DiscoverCertificatesResult, EncryptArgs, EncryptResult,
    GetHeaderArgs, GetHeaderResult, GetHeightResult, GetNetworkResult, GetPublicKeyArgs,
    GetPublicKeyResult, GetVersionResult, InternalizeActionArgs, InternalizeActionResult,
    ListActionsArgs, ListActionsResult, ListCertificatesArgs, ListCertificatesResult,
    ListOutputsArgs, ListOutputsResult, ProveCertificateArgs, ProveCertificateResult,
    RelinquishCertificateArgs, RelinquishCertificateResult, RelinquishOutputArgs,
    RelinquishOutputResult, RevealCounterpartyKeyLinkageArgs, RevealCounterpartyKeyLinkageResult,
    RevealSpecificKeyLinkageArgs, RevealSpecificKeyLinkageResult, SignActionArgs, SignActionResult,
    VerifyHmacArgs, VerifyHmacResult, VerifySignatureArgs, VerifySignatureResult, WalletInterface,
};
use bsv::wallet::proto_wallet::ProtoWallet;

use crate::wab_client::interactors::AuthMethodInteractor;
use crate::wab_client::types::{FaucetResponse, StartAuthResponse, WabResponse};
use crate::wab_client::WABClient;
use crate::wallet::privileged::{NoOpPrivilegedKeyManager, PrivilegedKeyManager};
use crate::WalletError;

use types::{AuthState, StateSnapshot, WalletBuilderFn};
use ump_token::{PasswordKdf, UMPToken, UMPTokenInteractor};

// ============================================================================
// LocalPrivilegedKeyManager (backed by ProtoWallet with destroy_key support)
// ============================================================================

/// Real [`PrivilegedKeyManager`] backed by an in-memory `ProtoWallet` derived
/// from the user's `root_privileged_key`.
///
/// Calling [`PrivilegedKeyManager::destroy_key`] immediately drops the underlying
/// `ProtoWallet` so all subsequent privileged crypto operations fail closed.
pub struct LocalPrivilegedKeyManager {
    wallet: RwLock<Option<ProtoWallet>>,
}

impl LocalPrivilegedKeyManager {
    /// Construct a `LocalPrivilegedKeyManager` from a 32-byte root privileged key.
    pub fn from_bytes(root_privileged_key: &[u8]) -> Result<Self, WalletError> {
        if root_privileged_key.len() != 32 {
            return Err(WalletError::InvalidParameter {
                parameter: "root_privileged_key".to_string(),
                must_be: format!("32 bytes, got {}", root_privileged_key.len()),
            });
        }
        let pk = PrivateKey::from_bytes(root_privileged_key).map_err(|e| {
            WalletError::Internal(format!("Invalid root privileged key bytes: {e}"))
        })?;
        Ok(Self {
            wallet: RwLock::new(Some(ProtoWallet::new(pk))),
        })
    }

    fn destroyed_err() -> bsv::wallet::error::WalletError {
        bsv::wallet::error::WalletError::Internal(
            "Privileged key has been destroyed; re-authentication required".to_string(),
        )
    }
}

#[async_trait]
impl PrivilegedKeyManager for LocalPrivilegedKeyManager {
    async fn get_public_key(
        &self,
        mut args: GetPublicKeyArgs,
    ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
        let guard = self.wallet.read().await;
        let w = guard.as_ref().ok_or_else(Self::destroyed_err)?;
        // `w` is already initialized with the privileged root key; ProtoWallet
        // rejects `privileged: true` because it has no nested privileged manager.
        args.privileged = false;
        args.privileged_reason = None;
        WalletInterface::get_public_key(w, args, None).await
    }

    async fn encrypt(
        &self,
        mut args: EncryptArgs,
    ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
        let guard = self.wallet.read().await;
        let w = guard.as_ref().ok_or_else(Self::destroyed_err)?;
        args.privileged = false;
        args.privileged_reason = None;
        WalletInterface::encrypt(w, args, None).await
    }

    async fn decrypt(
        &self,
        mut args: DecryptArgs,
    ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
        let guard = self.wallet.read().await;
        let w = guard.as_ref().ok_or_else(Self::destroyed_err)?;
        args.privileged = false;
        args.privileged_reason = None;
        WalletInterface::decrypt(w, args, None).await
    }

    async fn create_hmac(
        &self,
        mut args: CreateHmacArgs,
    ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
        let guard = self.wallet.read().await;
        let w = guard.as_ref().ok_or_else(Self::destroyed_err)?;
        args.privileged = false;
        args.privileged_reason = None;
        WalletInterface::create_hmac(w, args, None).await
    }

    async fn verify_hmac(
        &self,
        mut args: VerifyHmacArgs,
    ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
        let guard = self.wallet.read().await;
        let w = guard.as_ref().ok_or_else(Self::destroyed_err)?;
        args.privileged = false;
        args.privileged_reason = None;
        WalletInterface::verify_hmac(w, args, None).await
    }

    async fn create_signature(
        &self,
        mut args: CreateSignatureArgs,
    ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
        let guard = self.wallet.read().await;
        let w = guard.as_ref().ok_or_else(Self::destroyed_err)?;
        args.privileged = false;
        args.privileged_reason = None;
        WalletInterface::create_signature(w, args, None).await
    }

    async fn verify_signature(
        &self,
        mut args: VerifySignatureArgs,
    ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
        let guard = self.wallet.read().await;
        let w = guard.as_ref().ok_or_else(Self::destroyed_err)?;
        args.privileged = false;
        args.privileged_reason = None;
        WalletInterface::verify_signature(w, args, None).await
    }

    async fn reveal_counterparty_key_linkage(
        &self,
        mut args: RevealCounterpartyKeyLinkageArgs,
    ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
        let guard = self.wallet.read().await;
        let w = guard.as_ref().ok_or_else(Self::destroyed_err)?;
        args.privileged = Some(false);
        args.privileged_reason = None;
        WalletInterface::reveal_counterparty_key_linkage(w, args, None).await
    }

    async fn reveal_specific_key_linkage(
        &self,
        mut args: RevealSpecificKeyLinkageArgs,
    ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
        let guard = self.wallet.read().await;
        let w = guard.as_ref().ok_or_else(Self::destroyed_err)?;
        args.privileged = Some(false);
        args.privileged_reason = None;
        WalletInterface::reveal_specific_key_linkage(w, args, None).await
    }

    async fn destroy_key(&self) -> Result<(), bsv::wallet::error::WalletError> {
        let mut guard = self.wallet.write().await;
        *guard = None;
        Ok(())
    }
}

/// Macro to delegate a WalletInterface method to the inner wallet, or return
/// `WERR_NOT_ACTIVE` if no inner wallet is available (pre-authentication).
macro_rules! delegate_or_not_active {
    ($self:ident, $method:ident, $args:expr, $originator:expr) => {{
        let guard = $self.inner.read().await;
        match guard.as_ref() {
            Some(w) => w.$method($args, $originator).await,
            None => Err(bsv::wallet::error::WalletError::Internal(
                "WERR_NOT_ACTIVE: Wallet is not authenticated".into(),
            )),
        }
    }};
    // Variant without args (for get_height, get_network, get_version)
    ($self:ident, $method:ident, $originator:expr) => {{
        let guard = $self.inner.read().await;
        match guard.as_ref() {
            Some(w) => w.$method($originator).await,
            None => Err(bsv::wallet::error::WalletError::Internal(
                "WERR_NOT_ACTIVE: Wallet is not authenticated".into(),
            )),
        }
    }};
}

/// WalletAuthenticationManager wraps a wallet with WAB-based authentication.
///
/// Before authentication completes, all WalletInterface methods except
/// `is_authenticated` and `wait_for_authentication` return `WERR_NOT_ACTIVE`.
/// After authentication, all calls are delegated to the inner wallet.
///
/// The authentication flow:
/// 1. Application calls `start_auth()` with an auth method interactor and payload
/// 2. WAB server initiates verification (e.g., sends SMS code)
/// 3. Application calls `complete_auth()` with verification payload
/// 4. Manager determines new vs existing user via UMP token lookup
/// 5. Root primary & privileged keys are recovered from the UMP token (or minted for new users)
/// 6. Inner wallet is constructed via `wallet_builder` with a real `LocalPrivilegedKeyManager`
/// 7. For new users, the UMP token is published via the configured `UMPTokenInteractor`
/// 8. `wait_for_authentication` resolvers are notified
pub struct WalletAuthenticationManager {
    /// The inner wallet; `None` before authentication, `Some` after.
    inner: RwLock<Option<Arc<dyn WalletInterface + Send + Sync>>>,
    /// Sender to signal authentication completion.
    auth_tx: tokio::sync::watch::Sender<bool>,
    /// Receiver to wait for authentication completion.
    auth_rx: tokio::sync::watch::Receiver<bool>,
    /// WAB HTTP client for authentication API calls.
    wab_client: WABClient,
    /// Async closure to construct the inner wallet from root key material.
    wallet_builder: WalletBuilderFn,
    /// Admin originator domain for privileged operations.
    admin_originator: String,
    /// Current authentication state.
    state: Mutex<AuthState>,
    /// Generated or restored presentation key (hex).
    presentation_key: Mutex<Option<String>>,
    /// Optional UMP token lookup/publishing interactor for existing-user recovery
    /// and new-user token persistence.
    ump_interactor: Option<Arc<dyn UMPTokenInteractor>>,
    /// Currently active UMP token (loaded or minted during authentication).
    current_ump_token: Mutex<Option<UMPToken>>,
    /// KDF configuration used when minting new-user UMP v3 tokens (defaults to
    /// TS-matching Argon2id defaults).
    new_user_kdf: PasswordKdf,
}

impl WalletAuthenticationManager {
    /// Create a new `WalletAuthenticationManager`.
    ///
    /// Note: if `state_snapshot` contains `AuthState::Authenticated`, the
    /// initial state is safely normalized to `AuthState::Unauthenticated`
    /// because the inner wallet has not yet been reconstructed from root key
    /// material (preventing an inconsistent `Authenticated` state with
    /// `inner == None`). Use [`Self::restore_from_snapshot`] with an encrypted
    /// binary snapshot to reconstruct the inner wallet.
    pub fn new(
        wab_client: WABClient,
        wallet_builder: WalletBuilderFn,
        admin_originator: String,
        state_snapshot: Option<Vec<u8>>,
    ) -> Result<Self, WalletError> {
        let (auth_tx, auth_rx) = tokio::sync::watch::channel(false);

        let (initial_state, initial_key) = if let Some(snapshot_bytes) = state_snapshot {
            let snapshot: StateSnapshot = serde_json::from_slice(&snapshot_bytes)?;
            let key = snapshot
                .presentation_key
                .as_ref()
                .filter(|k| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()))
                .cloned();
            // Never enter `Authenticated` when `inner` is `None`.
            let safe_state = match &snapshot.auth_state {
                AuthState::Authenticated => AuthState::Unauthenticated,
                other => other.clone(),
            };
            (safe_state, key)
        } else {
            (AuthState::Unauthenticated, None)
        };

        Ok(Self {
            inner: RwLock::new(None),
            auth_tx,
            auth_rx,
            wab_client,
            wallet_builder,
            admin_originator,
            state: Mutex::new(initial_state),
            presentation_key: Mutex::new(initial_key),
            ump_interactor: None,
            current_ump_token: Mutex::new(None),
            new_user_kdf: PasswordKdf::argon2id_default(),
        })
    }

    /// Attach a [`UMPTokenInteractor`] so `complete_auth` looks up existing
    /// UMP tokens before creating new ones and publishes newly minted UMP tokens.
    pub fn with_ump_interactor(mut self, interactor: Arc<dyn UMPTokenInteractor>) -> Self {
        self.ump_interactor = Some(interactor);
        self
    }

    /// Override the KDF parameters used for newly minted UMP v3 tokens after
    /// validating them against [`cwi_logic::validate_password_kdf`].
    pub fn with_new_user_kdf(mut self, kdf: PasswordKdf) -> Result<Self, WalletError> {
        cwi_logic::validate_password_kdf(&kdf)?;
        self.new_user_kdf = kdf;
        Ok(self)
    }

    /// Return the current authentication state.
    pub async fn auth_state(&self) -> AuthState {
        self.state.lock().await.clone()
    }

    /// Return the currently active UMP token, if authentication has completed.
    pub async fn current_ump_token(&self) -> Option<UMPToken> {
        self.current_ump_token.lock().await.clone()
    }

    /// Restore an authenticated inner wallet from an encrypted binary V1/V2
    /// snapshot created by [`cwi_logic::save_snapshot`].
    pub async fn restore_from_snapshot(
        &self,
        snapshot_bytes: &[u8],
        root_privileged_key: Option<&[u8]>,
    ) -> Result<(), WalletError> {
        let (root_key, _active_profile_id) =
            cwi_logic::restore_root_key_from_snapshot_bytes(snapshot_bytes)?;

        let priv_key_manager: Arc<dyn PrivilegedKeyManager> = match root_privileged_key {
            Some(pk_bytes) => Arc::new(LocalPrivilegedKeyManager::from_bytes(pk_bytes)?),
            None => Arc::new(NoOpPrivilegedKeyManager),
        };

        let wallet = (self.wallet_builder)(root_key, priv_key_manager).await?;
        {
            let mut inner = self.inner.write().await;
            *inner = Some(wallet);
        }
        {
            let mut state = self.state.lock().await;
            *state = AuthState::Authenticated;
        }
        let _ = self.auth_tx.send(true);
        Ok(())
    }

    // ========================================================================
    // Auth flow methods (not part of WalletInterface)
    // ========================================================================

    /// Start the WAB authentication flow.
    ///
    /// Generates a temporary presentation key if none is set, then calls
    /// `start_auth_method` on the WAB client with the chosen interactor's method type.
    pub async fn start_auth(
        &self,
        interactor: &dyn AuthMethodInteractor,
        payload: serde_json::Value,
    ) -> Result<StartAuthResponse, WalletError> {
        // Generate presentation key if not already set
        {
            let mut pk = self.presentation_key.lock().await;
            if pk.is_none() {
                *pk = Some(WABClient::generate_random_presentation_key()?);
            }
        }

        let pk = self.presentation_key.lock().await;
        let presentation_key = pk
            .as_ref()
            .ok_or_else(|| WalletError::Internal("Presentation key missing".to_string()))?;

        // Update state to Authenticating
        {
            let mut state = self.state.lock().await;
            *state = AuthState::Authenticating;
        }

        let method_type = interactor.method_type();
        self.wab_client
            .start_auth_method(presentation_key, method_type, payload)
            .await
    }

    /// Helper to transition state to `Failed(msg)` and return `Err(WalletError::Internal(msg))`.
    async fn fail_auth(&self, msg: String) -> WalletError {
        let mut state = self.state.lock().await;
        *state = AuthState::Failed(msg.clone());
        WalletError::Internal(msg)
    }

    /// Complete the WAB authentication flow.
    ///
    /// On success:
    /// 1. Retrieves final presentation key from WAB
    /// 2. Looks up any existing UMP token by `SHA-256(presentation_key)` via the
    ///    configured `UMPTokenInteractor` (never silently overwriting an existing
    ///    user's keys on wrong password or re-login)
    /// 3. For existing users: recovers `root_primary_key` and `root_privileged_key`
    ///    from the existing UMP token using `presentation_key` + `password`
    /// 4. For new users: mints a fresh UMP v3 (Argon2id) token with BRC-2 admin
    ///    key wrapping and recovers `root_primary_key` + `root_privileged_key`
    /// 5. Constructs a real [`LocalPrivilegedKeyManager`] from `root_privileged_key`
    ///    and builds the inner wallet via `wallet_builder`
    /// 6. Publishes the new-user UMP token if an interactor is configured
    /// 7. Signals authentication completion
    pub async fn complete_auth(
        &self,
        interactor: &dyn AuthMethodInteractor,
        payload: serde_json::Value,
        password: &str,
    ) -> Result<(), WalletError> {
        let temp_key = {
            let mut pk = self.presentation_key.lock().await;
            pk.take().ok_or_else(|| {
                WalletError::Internal("No presentation key; call start_auth first".to_string())
            })?
        };

        let method_type = interactor.method_type();
        let result = match self
            .wab_client
            .complete_auth_method(&temp_key, method_type, payload)
            .await
        {
            Ok(r) => r,
            Err(e) => return Err(self.fail_auth(e.to_string()).await),
        };

        if !result.success {
            let msg = result
                .message
                .unwrap_or_else(|| "Failed to complete WAB auth".to_string());
            return Err(self.fail_auth(msg).await);
        }

        let presentation_key_hex = match result.presentation_key {
            Some(pk) => pk,
            None => {
                return Err(self
                    .fail_auth("No presentation key returned from WAB".to_string())
                    .await)
            }
        };

        // Store the final presentation key
        {
            let mut pk = self.presentation_key.lock().await;
            *pk = Some(presentation_key_hex.clone());
        }

        let presentation_key_bytes = match hex_to_bytes(&presentation_key_hex) {
            Ok(b) if b.len() == 32 => b,
            Ok(_) => {
                return Err(self
                    .fail_auth("Presentation key must be 32 bytes for root key derivation".into())
                    .await);
            }
            Err(e) => return Err(self.fail_auth(e.to_string()).await),
        };

        let presentation_hash = sha256(&presentation_key_bytes);
        let presentation_hash_hex: String = presentation_hash
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        // Check for an existing UMP token before deciding whether this is a new
        // or existing user. Never overwrite an existing user's UMP token!
        let existing_token = if let Some(ref ump) = self.ump_interactor {
            match ump
                .find_by_presentation_key_hash(&presentation_hash_hex)
                .await
            {
                Ok(found) => found,
                Err(e) => {
                    return Err(self
                        .fail_auth(format!("Failed to query existing UMP token: {e}"))
                        .await);
                }
            }
        } else {
            use subtle::ConstantTimeEq;
            let cached = self.current_ump_token.lock().await;
            cached
                .as_ref()
                .filter(|t| bool::from(t.presentation_hash.ct_eq(presentation_hash.as_slice())))
                .cloned()
        };

        // Run CPU/memory-heavy Argon2id ONCE on a blocking worker thread and
        // zeroize all intermediate secret buffers on drop.
        let pres_key_owned = zeroize::Zeroizing::new(presentation_key_bytes);
        let password_owned = zeroize::Zeroizing::new(password.as_bytes().to_vec());
        let new_user_kdf = self.new_user_kdf.clone();

        let (token, is_new_user, root_key, root_privileged_key) = match existing_token {
            Some(tok) => {
                use subtle::ConstantTimeEq;
                if !bool::from(tok.presentation_hash.ct_eq(presentation_hash.as_slice())) {
                    return Err(self
                        .fail_auth(
                            "Looked-up UMP token presentation_hash does not match presentation key"
                                .to_string(),
                        )
                        .await);
                }
                let kdf_permit = match acquire_argon2_permit().await {
                    Ok(permit) => permit,
                    Err(e) => return Err(self.fail_auth(e.to_string()).await),
                };
                let derive_res = tokio::task::spawn_blocking(move || {
                    let _permit = kdf_permit;
                    let password_key = zeroize::Zeroizing::new(cwi_logic::derive_password_key(
                        &tok.password_salt,
                        &password_owned,
                        tok.password_kdf.as_ref(),
                    )?);
                    let root_key = zeroize::Zeroizing::new(
                        cwi_logic::derive_root_primary_key_with_password_key(
                            &tok,
                            &pres_key_owned,
                            &password_key,
                        )?,
                    );
                    let root_priv_key = zeroize::Zeroizing::new(
                        cwi_logic::derive_root_privileged_key_with_password_key(
                            &tok,
                            &root_key,
                            &password_key,
                        )?,
                    );
                    Ok::<_, WalletError>((tok, root_key, root_priv_key))
                })
                .await
                .map_err(|e| WalletError::Internal(format!("Auth KDF worker join error: {e}")));

                let (tok, rk, rpk) = match derive_res {
                    Ok(Ok(tuple)) => tuple,
                    Ok(Err(e)) => {
                        return Err(self
                            .fail_auth(format!("Failed to derive root keys during auth: {e}"))
                            .await);
                    }
                    Err(e) => return Err(self.fail_auth(e.to_string()).await),
                };
                (tok, false, rk, rpk)
            }
            None => {
                let kdf_permit = match acquire_argon2_permit().await {
                    Ok(permit) => permit,
                    Err(e) => return Err(self.fail_auth(e.to_string()).await),
                };
                let mint_res = tokio::task::spawn_blocking(move || {
                    let _permit = kdf_permit;
                    let (minted, password_key) = ump_token::build_new_user_ump_token_with_key(
                        &pres_key_owned,
                        &password_owned,
                        &new_user_kdf,
                    )?;
                    let root_key = zeroize::Zeroizing::new(
                        cwi_logic::derive_root_primary_key_with_password_key(
                            &minted,
                            &pres_key_owned,
                            &password_key,
                        )?,
                    );
                    let root_priv_key = zeroize::Zeroizing::new(
                        cwi_logic::derive_root_privileged_key_with_password_key(
                            &minted,
                            &root_key,
                            &password_key,
                        )?,
                    );
                    Ok::<_, WalletError>((minted, root_key, root_priv_key))
                })
                .await
                .map_err(|e| WalletError::Internal(format!("Auth KDF worker join error: {e}")));

                let (minted, rk, rpk) = match mint_res {
                    Ok(Ok(tuple)) => tuple,
                    Ok(Err(e)) => {
                        return Err(self
                            .fail_auth(format!("Failed to mint UMP token during auth: {e}"))
                            .await);
                    }
                    Err(e) => return Err(self.fail_auth(e.to_string()).await),
                };
                (minted, true, rk, rpk)
            }
        };

        // Wire a real LocalPrivilegedKeyManager backed by root_privileged_key.
        let priv_key_manager: Arc<dyn PrivilegedKeyManager> =
            match LocalPrivilegedKeyManager::from_bytes(&root_privileged_key) {
                Ok(m) => Arc::new(m),
                Err(e) => return Err(self.fail_auth(e.to_string()).await),
            };
        drop(root_privileged_key);

        // Construct inner wallet (transfer owned Vec<u8> while ensuring our copy is zeroized).
        let root_key_vec = root_key.to_vec();
        drop(root_key);
        let wallet = match (self.wallet_builder)(root_key_vec, priv_key_manager).await {
            Ok(w) => w,
            Err(e) => return Err(self.fail_auth(e.to_string()).await),
        };

        // Persist newly minted UMP token via the configured interactor.
        if is_new_user {
            if let Some(ref ump) = self.ump_interactor {
                if let Err(e) = ump.publish_ump_token(&token).await {
                    return Err(self
                        .fail_auth(format!("Failed to publish new user UMP token: {e}"))
                        .await);
                }
            }
        }

        // Store active UMP token and inner wallet
        {
            let mut active_tok = self.current_ump_token.lock().await;
            *active_tok = Some(token);
        }
        {
            let mut inner = self.inner.write().await;
            *inner = Some(wallet);
        }

        // Update state
        {
            let mut state = self.state.lock().await;
            *state = AuthState::Authenticated;
        }

        // Signal authentication completion
        let _ = self.auth_tx.send(true);

        Ok(())
    }

    /// Serialize current non-secret state metadata to a JSON byte vector.
    ///
    /// # Security
    ///
    /// `presentation_key` is intentionally omitted (`None`) because it is one of
    /// the two cryptographic factors required to decrypt the user's UMP root key
    /// and MUST NOT be persisted in plaintext metadata snapshots.
    pub async fn get_state_snapshot(&self) -> Result<Vec<u8>, WalletError> {
        let state = self.state.lock().await.clone();
        let snapshot = StateSnapshot {
            presentation_key: None,
            auth_state: state,
            profile: None,
            is_new_user: None,
        };
        serde_json::to_vec(&snapshot)
            .map_err(|e| WalletError::Internal(format!("Failed to serialize state snapshot: {e}")))
    }

    // ========================================================================
    // R-Puzzle faucet redemption
    // ========================================================================

    /// Redeem a faucet UTXO using R-Puzzle.
    ///
    /// Validates the faucet response schema, bounds-checks the source output
    /// index (never panicking on out-of-bounds `vout`), verifies positive
    /// satoshis and non-empty locking script, unlocks with `RPuzzle::from_k()`,
    /// and completes signing via `wallet.sign_action()`.
    pub async fn redeem_faucet(
        &self,
        wallet: &(dyn WalletInterface + Send + Sync),
        faucet_response: &FaucetResponse,
    ) -> Result<(), WalletError> {
        faucet_response.validate()?;
        if faucet_response.success == Some(false) {
            return Err(WalletError::Internal(
                faucet_response
                    .message
                    .clone()
                    .unwrap_or_else(|| "Faucet request did not succeed".to_string()),
            ));
        }

        let k_hex = faucet_response
            .k
            .as_ref()
            .ok_or_else(|| WalletError::Internal("Faucet response missing k value".to_string()))?;
        let txid = faucet_response
            .txid
            .as_ref()
            .ok_or_else(|| WalletError::Internal("Faucet response missing txid".to_string()))?;
        let tx_hex = faucet_response
            .tx
            .as_ref()
            .ok_or_else(|| WalletError::Internal("Faucet response missing tx data".to_string()))?;

        // Parse k-value before staging any wallet action.
        let k = BigNumber::from_hex(k_hex)
            .map_err(|e| WalletError::Internal(format!("Failed to parse faucet k value: {e}")))?;
        if k.is_zero() {
            return Err(WalletError::InvalidParameter {
                parameter: "faucet_response.k".to_string(),
                must_be: "a non-zero scalar".to_string(),
            });
        }

        // Parse the faucet transaction BEEF
        let tx_bytes = hex_to_bytes(tx_hex)?;

        // Create action with faucet UTXO as input
        let create_args = CreateActionArgs {
            input_beef: Some(tx_bytes),
            inputs: Some(vec![bsv::wallet::interfaces::CreateActionInput {
                outpoint: format!("{txid}.0"),
                unlocking_script_length: Some(108),
                input_description: "Fund from faucet".to_string(),
                unlocking_script: None,
                sequence_number: None,
            }]),
            description: "Fund wallet".to_string(),
            outputs: None,
            labels: None,
            lock_time: None,
            version: None,
            options: Some(bsv::wallet::interfaces::CreateActionOptions {
                accept_delayed_broadcast: bsv::wallet::types::BooleanDefaultTrue(Some(false)),
                ..Default::default()
            }),
            reference: None,
        };

        let create_result = wallet
            .create_action(create_args, Some(&self.admin_originator))
            .await
            .map_err(|e| WalletError::Internal(format!("Faucet create_action failed: {e}")))?;

        let signable = create_result.signable_transaction.ok_or_else(|| {
            WalletError::Internal("No signable transaction from faucet create_action".to_string())
        })?;

        let random_key = PrivateKey::from_random().map_err(|e| {
            WalletError::Internal(format!("Failed to generate random key for RPuzzle: {e}"))
        })?;

        // Create RPuzzle unlocking template with k value
        // The puzzle type is Raw since faucet uses raw R-value matching
        let puzzle = RPuzzle::from_k(RPuzzleType::Raw, vec![], k, random_key);

        // Convert signable.tx bytes to hex for Transaction::from_beef
        let tx_hex_str: String = signable.tx.iter().map(|b| format!("{b:02x}")).collect();

        // Parse the signable transaction BEEF
        let tx = bsv::transaction::Transaction::from_beef(&tx_hex_str).map_err(|e| {
            WalletError::Internal(format!("Failed to parse signable transaction BEEF: {e}"))
        })?;

        // Bounds-checked lookup of source output on input 0 (never panics on OOB vout).
        let input0 = tx
            .inputs
            .first()
            .ok_or_else(|| WalletError::Internal("Faucet signable tx has no inputs".to_string()))?;
        let stx = input0.source_transaction.as_ref().ok_or_else(|| {
            WalletError::Internal(
                "Faucet signable tx missing source transaction on input 0".to_string(),
            )
        })?;
        let vout = input0.source_output_index as usize;
        let source_output = stx.outputs.get(vout).ok_or_else(|| {
            WalletError::Internal(format!(
                "Faucet signable tx input 0 output index {vout} out of bounds (source tx has {} outputs)",
                stx.outputs.len()
            ))
        })?;

        let source_sats = source_output.satoshis.ok_or_else(|| {
            WalletError::Internal("Faucet source output missing satoshis".to_string())
        })?;
        if source_sats == 0 {
            return Err(WalletError::Internal(
                "Faucet source output has 0 satoshis".to_string(),
            ));
        }

        let source_script = source_output.locking_script.clone();
        let chunks = source_script.chunks();
        if chunks.is_empty() || !chunks.iter().any(|c| c.op == Op::OpCheckSig) {
            return Err(WalletError::Internal(
                "Faucet source output locking script is not a valid R-Puzzle script".to_string(),
            ));
        }

        // Generate the sighash preimage for input 0
        let preimage = tx
            .sighash_preimage(
                0,
                bsv::primitives::transaction_signature::SIGHASH_ALL
                    | bsv::primitives::transaction_signature::SIGHASH_FORKID,
                source_sats,
                &source_script,
            )
            .map_err(|e| {
                WalletError::Internal(format!("Failed to compute sighash preimage: {e}"))
            })?;

        // Unlock with RPuzzle (produces DER signature + sighash byte)
        let unlocking_script = puzzle
            .unlock(&preimage)
            .map_err(|e| WalletError::Internal(format!("RPuzzle unlock failed: {e}")))?;

        // Sign the action with the RPuzzle unlocking script (binary bytes)
        let mut spends = std::collections::HashMap::new();
        spends.insert(
            0u32,
            bsv::wallet::interfaces::SignActionSpend {
                unlocking_script: unlocking_script.to_binary(),
                sequence_number: None,
            },
        );

        let _sign_result = wallet
            .sign_action(
                SignActionArgs {
                    reference: signable.reference,
                    spends,
                    options: None,
                },
                Some(&self.admin_originator),
            )
            .await
            .map_err(|e| WalletError::Internal(format!("Faucet sign_action failed: {e}")))?;

        Ok(())
    }
}

/// Convert a hex string to bytes.
fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, WalletError> {
    if !hex.len().is_multiple_of(2) {
        return Err(WalletError::Internal(format!(
            "Invalid hex string length: {}",
            hex.len()
        )));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|e| WalletError::Internal(format!("Invalid hex at position {i}: {e}")))
        })
        .collect()
}

// ============================================================================
// WalletInterface implementation
// ============================================================================

#[async_trait]
impl WalletInterface for WalletAuthenticationManager {
    async fn is_authenticated(
        &self,
        _originator: Option<&str>,
    ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
        let guard = self.inner.read().await;
        Ok(AuthenticatedResult {
            authenticated: guard.is_some(),
        })
    }

    async fn wait_for_authentication(
        &self,
        _originator: Option<&str>,
    ) -> Result<AuthenticatedResult, bsv::wallet::error::WalletError> {
        let mut rx = self.auth_rx.clone();
        // If already authenticated, return immediately
        if *rx.borrow() {
            return Ok(AuthenticatedResult {
                authenticated: true,
            });
        }
        // Wait for auth signal
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return Ok(AuthenticatedResult {
                    authenticated: true,
                });
            }
        }
        // Channel closed without auth -- should not happen in normal flow
        Ok(AuthenticatedResult {
            authenticated: false,
        })
    }

    async fn get_height(
        &self,
        originator: Option<&str>,
    ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, get_height, originator)
    }

    async fn get_header_for_height(
        &self,
        args: GetHeaderArgs,
        originator: Option<&str>,
    ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, get_header_for_height, args, originator)
    }

    async fn get_network(
        &self,
        originator: Option<&str>,
    ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, get_network, originator)
    }

    async fn get_version(
        &self,
        originator: Option<&str>,
    ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, get_version, originator)
    }

    async fn create_action(
        &self,
        args: CreateActionArgs,
        originator: Option<&str>,
    ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, create_action, args, originator)
    }

    async fn sign_action(
        &self,
        args: SignActionArgs,
        originator: Option<&str>,
    ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, sign_action, args, originator)
    }

    async fn abort_action(
        &self,
        args: AbortActionArgs,
        originator: Option<&str>,
    ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, abort_action, args, originator)
    }

    async fn list_actions(
        &self,
        args: ListActionsArgs,
        originator: Option<&str>,
    ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, list_actions, args, originator)
    }

    async fn internalize_action(
        &self,
        args: InternalizeActionArgs,
        originator: Option<&str>,
    ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, internalize_action, args, originator)
    }

    async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        originator: Option<&str>,
    ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, list_outputs, args, originator)
    }

    async fn relinquish_output(
        &self,
        args: RelinquishOutputArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, relinquish_output, args, originator)
    }

    async fn get_public_key(
        &self,
        args: GetPublicKeyArgs,
        originator: Option<&str>,
    ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, get_public_key, args, originator)
    }

    async fn reveal_counterparty_key_linkage(
        &self,
        args: RevealCounterpartyKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, reveal_counterparty_key_linkage, args, originator)
    }

    async fn reveal_specific_key_linkage(
        &self,
        args: RevealSpecificKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, reveal_specific_key_linkage, args, originator)
    }

    async fn encrypt(
        &self,
        args: EncryptArgs,
        originator: Option<&str>,
    ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, encrypt, args, originator)
    }

    async fn decrypt(
        &self,
        args: DecryptArgs,
        originator: Option<&str>,
    ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, decrypt, args, originator)
    }

    async fn create_hmac(
        &self,
        args: CreateHmacArgs,
        originator: Option<&str>,
    ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, create_hmac, args, originator)
    }

    async fn verify_hmac(
        &self,
        args: VerifyHmacArgs,
        originator: Option<&str>,
    ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, verify_hmac, args, originator)
    }

    async fn create_signature(
        &self,
        args: CreateSignatureArgs,
        originator: Option<&str>,
    ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, create_signature, args, originator)
    }

    async fn verify_signature(
        &self,
        args: VerifySignatureArgs,
        originator: Option<&str>,
    ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, verify_signature, args, originator)
    }

    async fn acquire_certificate(
        &self,
        args: AcquireCertificateArgs,
        originator: Option<&str>,
    ) -> Result<Certificate, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, acquire_certificate, args, originator)
    }

    async fn list_certificates(
        &self,
        args: ListCertificatesArgs,
        originator: Option<&str>,
    ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, list_certificates, args, originator)
    }

    async fn prove_certificate(
        &self,
        args: ProveCertificateArgs,
        originator: Option<&str>,
    ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, prove_certificate, args, originator)
    }

    async fn relinquish_certificate(
        &self,
        args: RelinquishCertificateArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, relinquish_certificate, args, originator)
    }

    async fn discover_by_identity_key(
        &self,
        args: DiscoverByIdentityKeyArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, discover_by_identity_key, args, originator)
    }

    async fn discover_by_attributes(
        &self,
        args: DiscoverByAttributesArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
        delegate_or_not_active!(self, discover_by_attributes, args, originator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simple mock wallet for auth manager testing.
    /// `is_authenticated` returns true; all other methods return NotImplemented.
    struct MockWallet;

    #[async_trait]
    impl WalletInterface for MockWallet {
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
            Ok(AuthenticatedResult {
                authenticated: true,
            })
        }

        async fn get_height(
            &self,
            _o: Option<&str>,
        ) -> Result<GetHeightResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn get_header_for_height(
            &self,
            _a: GetHeaderArgs,
            _o: Option<&str>,
        ) -> Result<GetHeaderResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn get_network(
            &self,
            _o: Option<&str>,
        ) -> Result<GetNetworkResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn get_version(
            &self,
            _o: Option<&str>,
        ) -> Result<GetVersionResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn create_action(
            &self,
            _a: CreateActionArgs,
            _o: Option<&str>,
        ) -> Result<CreateActionResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn sign_action(
            &self,
            _a: SignActionArgs,
            _o: Option<&str>,
        ) -> Result<SignActionResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn abort_action(
            &self,
            _a: AbortActionArgs,
            _o: Option<&str>,
        ) -> Result<AbortActionResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn list_actions(
            &self,
            _a: ListActionsArgs,
            _o: Option<&str>,
        ) -> Result<ListActionsResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn internalize_action(
            &self,
            _a: InternalizeActionArgs,
            _o: Option<&str>,
        ) -> Result<InternalizeActionResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn list_outputs(
            &self,
            _a: ListOutputsArgs,
            _o: Option<&str>,
        ) -> Result<ListOutputsResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn relinquish_output(
            &self,
            _a: RelinquishOutputArgs,
            _o: Option<&str>,
        ) -> Result<RelinquishOutputResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn get_public_key(
            &self,
            _a: GetPublicKeyArgs,
            _o: Option<&str>,
        ) -> Result<GetPublicKeyResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            _a: RevealCounterpartyKeyLinkageArgs,
            _o: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn reveal_specific_key_linkage(
            &self,
            _a: RevealSpecificKeyLinkageArgs,
            _o: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn encrypt(
            &self,
            _a: EncryptArgs,
            _o: Option<&str>,
        ) -> Result<EncryptResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn decrypt(
            &self,
            _a: DecryptArgs,
            _o: Option<&str>,
        ) -> Result<DecryptResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn create_hmac(
            &self,
            _a: CreateHmacArgs,
            _o: Option<&str>,
        ) -> Result<CreateHmacResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn verify_hmac(
            &self,
            _a: VerifyHmacArgs,
            _o: Option<&str>,
        ) -> Result<VerifyHmacResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn create_signature(
            &self,
            _a: CreateSignatureArgs,
            _o: Option<&str>,
        ) -> Result<CreateSignatureResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn verify_signature(
            &self,
            _a: VerifySignatureArgs,
            _o: Option<&str>,
        ) -> Result<VerifySignatureResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn acquire_certificate(
            &self,
            _a: AcquireCertificateArgs,
            _o: Option<&str>,
        ) -> Result<Certificate, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn list_certificates(
            &self,
            _a: ListCertificatesArgs,
            _o: Option<&str>,
        ) -> Result<ListCertificatesResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn prove_certificate(
            &self,
            _a: ProveCertificateArgs,
            _o: Option<&str>,
        ) -> Result<ProveCertificateResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn relinquish_certificate(
            &self,
            _a: RelinquishCertificateArgs,
            _o: Option<&str>,
        ) -> Result<RelinquishCertificateResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn discover_by_identity_key(
            &self,
            _a: DiscoverByIdentityKeyArgs,
            _o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
        async fn discover_by_attributes(
            &self,
            _a: DiscoverByAttributesArgs,
            _o: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, bsv::wallet::error::WalletError> {
            Err(bsv::wallet::error::WalletError::NotImplemented(
                "mock".into(),
            ))
        }
    }

    fn make_builder() -> WalletBuilderFn {
        Box::new(|_root_key, _pkm| {
            Box::pin(async move {
                let mock: Arc<dyn WalletInterface + Send + Sync> = Arc::new(MockWallet);
                Ok(mock)
            })
        })
    }

    #[tokio::test]
    async fn test_auth_manager_not_active_before_auth() {
        let wab = WABClient::new("http://localhost:3000");
        let mgr = WalletAuthenticationManager::new(
            wab,
            make_builder(),
            "admin.example.com".to_string(),
            None,
        )
        .unwrap();

        // create_action should return NotActive before authentication
        let result = mgr
            .create_action(
                CreateActionArgs {
                    description: "test action".to_string(),
                    inputs: None,
                    outputs: None,
                    labels: None,
                    lock_time: None,
                    version: None,
                    options: None,
                    input_beef: None,
                    reference: None,
                },
                Some("test.com"),
            )
            .await;

        assert!(result.is_err());
        let err = result.unwrap_err();
        let err_str = err.to_string();
        assert!(
            err_str.contains("not authenticated") || err_str.contains("NOT_ACTIVE"),
            "Expected NOT_ACTIVE error, got: {err_str}"
        );
    }

    #[tokio::test]
    async fn test_is_authenticated_before_and_after() {
        let wab = WABClient::new("http://localhost:3000");
        let mgr = WalletAuthenticationManager::new(
            wab,
            make_builder(),
            "admin.example.com".to_string(),
            None,
        )
        .unwrap();

        // Before auth
        let auth = mgr.is_authenticated(None).await.unwrap();
        assert!(!auth.authenticated, "Should not be authenticated initially");

        // Manually set inner wallet to simulate auth completion
        {
            let mock: Arc<dyn WalletInterface + Send + Sync> = Arc::new(MockWallet);
            let mut inner = mgr.inner.write().await;
            *inner = Some(mock);
        }

        // After auth
        let auth = mgr.is_authenticated(None).await.unwrap();
        assert!(
            auth.authenticated,
            "Should be authenticated after setting inner"
        );
    }

    #[tokio::test]
    async fn test_argon2_semaphore_bounds_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let max_permits = argon2_semaphore().available_permits();
        assert!(
            (2..=8).contains(&max_permits),
            "expected 2..=8 Argon2 permits, got {max_permits}"
        );

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();

        for _ in 0..(max_permits * 3) {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            handles.push(tokio::spawn(async move {
                let _permit = acquire_argon2_permit().await.expect("permit acquired");
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(25)).await;
                active.fetch_sub(1, Ordering::SeqCst);
            }));
        }

        for h in handles {
            h.await.expect("task succeeded");
        }

        let observed_peak = peak.load(Ordering::SeqCst);
        assert!(
            observed_peak <= max_permits,
            "concurrent Argon2 derivations ({observed_peak}) exceeded semaphore cap ({max_permits})"
        );
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }
}

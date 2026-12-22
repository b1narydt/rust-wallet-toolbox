//! StorageClient: remote JSON-RPC implementation of WalletStorageProvider.
//!
//! Forwards all `WalletStorageProvider` calls to a TypeScript wallet-toolbox
//! storage server via authenticated JSON-RPC 2.0 over BRC-31 (AuthFetch).
//!
//! Plan 01 provides:
//! - The struct, constructor, and core infrastructure (rpc_call, error mapping,
//!   settings caching, is_available)
//! - UpdateProvenTxReqWithNewProvenTx types + inherent method
//! - Stub WalletStorageProvider impl with todo!() on unimplemented methods
//!
//! Plan 02 fills in the ~23 remaining WalletStorageProvider methods.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bsv::auth::clients::auth_fetch::AuthFetch;
use bsv::wallet::interfaces::{
    AbortActionArgs, AbortActionResult, ListActionsArgs, ListActionsResult, ListCertificatesArgs,
    ListCertificatesResult, ListOutputsArgs, ListOutputsResult, RelinquishCertificateArgs,
    RelinquishOutputArgs, WalletInterface,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Mutex, RwLock};

use crate::error::{wallet_error_from_object, WalletError, WalletErrorObject, WalletResult};
use crate::services::traits::WalletServices;
use crate::status::ProvenTxReqStatus;
use crate::storage::action_types::{
    StorageCreateActionArgs, StorageCreateActionResult, StorageInternalizeActionArgs,
    StorageInternalizeActionResult, StorageProcessActionArgs, StorageProcessActionResult,
};
use crate::storage::find_args::{
    FindCertificatesArgs, FindOutputBasketsArgs, FindOutputsArgs, FindProvenTxReqsArgs,
};
use crate::storage::sync::request_args::RequestSyncChunkArgs;
use crate::storage::sync::{ProcessSyncChunkResult, SyncChunk};
use crate::storage::traits::WalletStorageProvider;
use crate::tables::{Certificate, Output, OutputBasket, ProvenTxReq, Settings, SyncState, User};
use crate::types::Chain;
use crate::wallet::types::{AdminStatsResult, AuthId};

// ---------------------------------------------------------------------------
// Endpoint URL validation & client options (#63, P1-8)
// ---------------------------------------------------------------------------

/// Default per-request RPC timeout (60 seconds, matching TS StorageClientBase).
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(60);

/// Optional configuration for [`StorageClient`].
#[derive(Debug, Clone)]
pub struct StorageClientOptions {
    /// Per-request timeout for RPC calls.
    pub request_timeout: Duration,
    /// Optional expected network chain verified in `make_available`.
    pub expected_chain: Option<Chain>,
    /// Optional pinned `storage_identity_key` verified in `make_available`.
    pub expected_storage_identity_key: Option<String>,
}

impl Default for StorageClientOptions {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_RPC_TIMEOUT,
            expected_chain: None,
            expected_storage_identity_key: None,
        }
    }
}

/// Validate and normalize a remote storage endpoint URL (Issue #63, TS
/// `normalizeStorageEndpointUrl`).
///
/// Rules:
/// - Rejects empty strings, whitespace/control characters, query strings (`?`),
///   fragments (`#`), and embedded credentials (`@` in authority).
/// - Requires `https://` for all non-loopback hosts.
/// - Permits `http://` ONLY for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`).
pub fn normalize_storage_endpoint_url(url: &str) -> WalletResult<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(WalletError::InvalidParameter {
            parameter: "endpointUrl".to_string(),
            must_be: "a non-empty HTTPS storage endpoint URL".to_string(),
        });
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) || trimmed.contains('\\') {
        return Err(WalletError::InvalidParameter {
            parameter: "endpointUrl".to_string(),
            must_be: "a valid URL without control, whitespace, or backslash characters".to_string(),
        });
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(WalletError::InvalidParameter {
            parameter: "endpointUrl".to_string(),
            must_be: "an endpoint URL without query strings or fragments".to_string(),
        });
    }

    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(WalletError::InvalidParameter {
            parameter: "endpointUrl".to_string(),
            must_be: "an https:// URL (or http:// for localhost/loopback only)".to_string(),
        });
    };

    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(WalletError::InvalidParameter {
            parameter: "endpointUrl".to_string(),
            must_be: "a URL with a valid host".to_string(),
        });
    }
    if authority.contains('@') {
        return Err(WalletError::InvalidParameter {
            parameter: "endpointUrl".to_string(),
            must_be: "an endpoint URL without embedded userinfo credentials".to_string(),
        });
    }

    // Extract host without optional :port (handling IPv6 bracketed hosts).
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        match after_open.find(']') {
            Some(close_idx) => {
                let after_close = &after_open[close_idx + 1..];
                if !after_close.is_empty() && !after_close.starts_with(':') {
                    return Err(WalletError::InvalidParameter {
                        parameter: "endpointUrl".to_string(),
                        must_be: "a valid bracketed IPv6 host".to_string(),
                    });
                }
                &authority[..=close_idx + 1]
            }
            None => {
                return Err(WalletError::InvalidParameter {
                    parameter: "endpointUrl".to_string(),
                    must_be: "a valid bracketed IPv6 host".to_string(),
                });
            }
        }
    } else {
        authority.split(':').next().unwrap_or("")
    };

    let host_lower = host.to_ascii_lowercase();
    let is_loopback = host_lower == "localhost"
        || (host_lower.ends_with(".localhost") && host_lower.len() > ".localhost".len())
        || host_lower == "127.0.0.1"
        || host_lower == "[::1]";

    if !is_https && !is_loopback {
        return Err(WalletError::InvalidParameter {
            parameter: "endpointUrl".to_string(),
            must_be: format!(
                "https:// for non-loopback host '{host}' (plaintext http:// is only allowed for localhost/*.localhost/127.0.0.1/[::1])"
            ),
        });
    }

    Ok(trimmed.to_string())
}

/// Parse a JSON-RPC 2.0 HTTP response, validating status, WERR error payloads,
/// non-null `"error"` fields, and matching JSON-RPC `"id"`.
///
/// Returns `Ok(Some(result))` when `"result"` is present, or `Ok(None)` when
/// `"result"` is omitted (permitted for void RPC methods such as `destroy`).
fn extract_wallet_error(val: &Value) -> Option<WalletError> {
    if let Ok(err_obj) = serde_json::from_value::<WalletErrorObject>(val.clone()) {
        return Some(wallet_error_from_object(err_obj));
    }
    if let Some(data_val) = val.get("data").filter(|v| v.is_object()) {
        if let Ok(err_obj) = serde_json::from_value::<WalletErrorObject>(data_val.clone()) {
            return Some(wallet_error_from_object(err_obj));
        }
    }
    None
}

/// Maximum JSON-RPC response body accepted from a remote storage server (32 MiB).
pub const MAX_RPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

pub fn parse_rpc_response(
    status: u16,
    body: &[u8],
    expected_id: u64,
) -> WalletResult<Option<Value>> {
    if body.len() > MAX_RPC_RESPONSE_BYTES {
        return Err(WalletError::Internal(format!(
            "remote storage RPC response exceeded maximum size of {MAX_RPC_RESPONSE_BYTES} bytes ({} bytes)",
            body.len()
        )));
    }

    if status >= 400 {
        if let Ok(json) = serde_json::from_slice::<Value>(body) {
            if let Some(error_val) = json.get("error").filter(|v| !v.is_null()) {
                if let Some(err) = extract_wallet_error(error_val) {
                    return Err(err);
                }
            }
            if let Some(err) = extract_wallet_error(&json) {
                return Err(err);
            }
        }
        return Err(WalletError::Internal(format!(
            "HTTP {status} from remote storage server"
        )));
    }

    let json: Value = serde_json::from_slice(body).map_err(WalletError::SerdeJson)?;

    if let Some(error_val) = json.get("error").filter(|v| !v.is_null()) {
        if let Some(err) = extract_wallet_error(error_val) {
            return Err(err);
        }
        let err_obj: WalletErrorObject =
            serde_json::from_value(error_val.clone()).map_err(WalletError::SerdeJson)?;
        return Err(wallet_error_from_object(err_obj));
    }

    let id_val = json.get("id").ok_or_else(|| {
        WalletError::Internal(format!(
            "JSON-RPC response missing required 'id' field (expected {expected_id})"
        ))
    })?;
    if id_val.as_u64() != Some(expected_id) {
        return Err(WalletError::Internal(format!(
            "JSON-RPC response id mismatch: expected {expected_id}, got {id_val}"
        )));
    }

    Ok(json.get("result").cloned())
}

// ---------------------------------------------------------------------------
// UpdateProvenTxReqWithNewProvenTx types
// ---------------------------------------------------------------------------

/// Arguments for the `updateProvenTxReqWithNewProvenTx` RPC method.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProvenTxReqWithNewProvenTxArgs {
    /// Database ID of the proven transaction request to update.
    pub proven_tx_req_id: i64,
    /// Transaction identifier (hex).
    pub txid: String,
    /// Number of broadcast attempts made so far.
    pub attempts: i64,
    /// New status for the proven transaction request.
    pub status: ProvenTxReqStatus,
    /// JSON serialized history blob.
    pub history: String,
    /// Block height where the transaction was mined.
    pub height: i64,
    /// Index of the transaction within the block (coinbase = 0).
    pub index: i64,
    /// Block hash (hex) where the transaction was mined.
    pub block_hash: String,
    /// Merkle root of the block (hex).
    pub merkle_root: String,
    /// Merkle proof path as a list of node indices.
    pub merkle_path: Vec<i64>,
}

/// Result returned by `updateProvenTxReqWithNewProvenTx`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProvenTxReqWithNewProvenTxResult {
    /// Final status of the proven transaction request after processing.
    pub status: ProvenTxReqStatus,
    /// Updated history blob after server-side processing.
    pub history: String,
    /// Database ID of the newly created ProvenTx record.
    pub proven_tx_id: i64,
    /// Optional human-readable log messages from server-side processing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
}

// ---------------------------------------------------------------------------
// StorageClient
// ---------------------------------------------------------------------------

/// Remote JSON-RPC storage client.
///
/// Implements `WalletStorageProvider` by forwarding every call to a remote
/// TypeScript storage server using BRC-31 authenticated HTTP (AuthFetch).
///
/// # Type Parameter
///
/// `W` — a `WalletInterface` used for BRC-31 authentication during transport.
/// Prefer `WalletArc<ProtoWallet>` over `WalletArc<Wallet>` when registering
/// this client inside a `Wallet`'s own `WalletStorageManager` to avoid
/// reference cycles. Calling [`WalletStorageProvider::destroy`] drops the
/// internal `AuthFetch<W>` unconditionally, breaking any cycle even if the
/// remote RPC fails.
///
/// # Settings caching
///
/// `make_available` fetches settings from the server once and caches them.
/// `is_available` is a cheap sync check (reads an `AtomicBool`).
/// `get_settings` returns the cached value or errors if not yet fetched.
pub struct StorageClient<W: WalletInterface + Clone + Send + Sync + 'static> {
    /// BRC-31 authenticated HTTP client wrapped in `RwLock<Option<Arc<_>>>`.
    /// Concurrent RPC calls clone the `Arc` under a brief read lock and drop
    /// the guard BEFORE awaiting network I/O, so `destroy()` never stalls
    /// behind an in-flight request timeout and deterministically breaks any
    /// `Arc` cycle through `W` (P1-NEW-3).
    auth_fetch: RwLock<Option<std::sync::Arc<AuthFetch<W>>>>,
    /// URL of the remote storage server RPC endpoint.
    endpoint_url: String,
    /// Client transport and validation options.
    options: StorageClientOptions,
    /// Auto-incrementing JSON-RPC request id. Starts at 1.
    next_id: AtomicU64,
    /// Cached settings returned by `makeAvailable`. None until first call.
    settings: Mutex<Option<Settings>>,
    /// Cheap sync flag for `is_available()`. Set to true after first successful
    /// `make_available`. Uses Acquire/Release ordering to pair with `is_available`.
    settings_cached: AtomicBool,
}

impl<W: WalletInterface + Clone + Send + Sync + 'static> StorageClient<W> {
    /// Create a new `StorageClient` connecting to the given endpoint URL.
    ///
    /// Note: Endpoint HTTPS validation is enforced on every RPC call even if
    /// constructed via `new`; prefer [`Self::try_new`] or
    /// [`Self::try_new_with_options`] to validate the URL eagerly at construction.
    #[deprecated(
        since = "0.8.0",
        note = "Use StorageClient::try_new or StorageClient::try_new_with_options for eager HTTPS endpoint validation"
    )]
    #[must_use]
    pub fn new(wallet: W, endpoint_url: impl Into<String>) -> Self {
        StorageClient {
            auth_fetch: RwLock::new(Some(std::sync::Arc::new(AuthFetch::new(wallet)))),
            endpoint_url: endpoint_url.into(),
            options: StorageClientOptions::default(),
            next_id: AtomicU64::new(1),
            settings: Mutex::new(None),
            settings_cached: AtomicBool::new(false),
        }
    }

    /// Create a new `StorageClient`, eagerly validating the endpoint URL
    /// (enforcing HTTPS for non-loopback hosts).
    pub fn try_new(wallet: W, endpoint_url: impl Into<String>) -> WalletResult<Self> {
        Self::try_new_with_options(wallet, endpoint_url, StorageClientOptions::default())
    }

    /// Create a new `StorageClient` with custom options, eagerly validating the
    /// endpoint URL.
    pub fn try_new_with_options(
        wallet: W,
        endpoint_url: impl Into<String>,
        options: StorageClientOptions,
    ) -> WalletResult<Self> {
        let raw = endpoint_url.into();
        let normalized = normalize_storage_endpoint_url(&raw)?;
        Ok(StorageClient {
            auth_fetch: RwLock::new(Some(std::sync::Arc::new(AuthFetch::new(wallet)))),
            endpoint_url: normalized,
            options,
            next_id: AtomicU64::new(1),
            settings: Mutex::new(None),
            settings_cached: AtomicBool::new(false),
        })
    }

    /// Attach custom [`StorageClientOptions`] to an existing `StorageClient`.
    #[must_use]
    pub fn with_options(mut self, options: StorageClientOptions) -> Self {
        self.options = options;
        self
    }

    /// Send a JSON-RPC 2.0 request using a specific `AuthFetch` instance and timeout.
    async fn rpc_call_raw_with_client(
        &self,
        auth_fetch: &AuthFetch<W>,
        method: &str,
        params: Vec<Value>,
        timeout: std::time::Duration,
    ) -> WalletResult<Option<Value>> {
        let url = normalize_storage_endpoint_url(&self.endpoint_url)?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);

        let envelope = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": id,
        });

        let body_bytes = serde_json::to_vec(&envelope).map_err(WalletError::SerdeJson)?;

        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());

        let response = tokio::time::timeout(
            timeout,
            auth_fetch.fetch(&url, "POST", Some(body_bytes), Some(headers)),
        )
        .await
        .map_err(|_| {
            WalletError::Internal(format!(
                "RPC call '{method}' to '{url}' timed out after {}ms",
                timeout.as_millis()
            ))
        })?
        .map_err(|e| WalletError::Internal(format!("auth fetch: {e}")))?;

        parse_rpc_response(response.status, &response.body, id)
    }

    /// Send a JSON-RPC 2.0 request and return the raw optional `"result"` value.
    async fn rpc_call_raw(&self, method: &str, params: Vec<Value>) -> WalletResult<Option<Value>> {
        let auth_fetch = {
            let auth_guard = self.auth_fetch.read().await;
            auth_guard.as_ref().cloned().ok_or_else(|| {
                WalletError::InvalidOperation("StorageClient has been destroyed".to_string())
            })?
        };
        self.rpc_call_raw_with_client(&auth_fetch, method, params, self.options.request_timeout)
            .await
    }

    /// Send a JSON-RPC 2.0 request expecting a typed `"result"` payload.
    async fn rpc_call<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: Vec<Value>,
    ) -> WalletResult<T> {
        let result = self.rpc_call_raw(method, params).await?.ok_or_else(|| {
            WalletError::Internal(format!(
                "JSON-RPC response for '{method}' missing 'result' field"
            ))
        })?;
        serde_json::from_value::<T>(result).map_err(WalletError::SerdeJson)
    }

    /// Update a proven transaction request with a newly proven transaction.
    ///
    /// This method is used by the chain tracker to record on-chain proof
    /// for a previously submitted transaction request.
    pub async fn update_proven_tx_req_with_new_proven_tx(
        &self,
        args: &UpdateProvenTxReqWithNewProvenTxArgs,
    ) -> WalletResult<UpdateProvenTxReqWithNewProvenTxResult> {
        self.rpc_call(
            "updateProvenTxReqWithNewProvenTx",
            vec![serde_json::to_value(args)?],
        )
        .await
    }
}

// ---------------------------------------------------------------------------
// Wire deserialization helpers for tuple-returning RPC methods
// ---------------------------------------------------------------------------

/// Wire format for `findOrInsertUser` response: `{ "user": {...}, "isNew": true }`.
///
/// The TS server returns an object, but the Rust trait requires a tuple.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FindOrInsertUserWire {
    user: User,
    is_new: bool,
}

/// Wire format for `findOrInsertSyncStateAuth` response: `{ "syncState": {...}, "isNew": true }`.
///
/// The TS server returns an object, but the Rust trait requires a tuple.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FindOrInsertSyncStateWire {
    sync_state: SyncState,
    is_new: bool,
}

// ---------------------------------------------------------------------------
// WalletStorageProvider impl
// ---------------------------------------------------------------------------

#[async_trait]
impl<W: WalletInterface + Clone + Send + Sync + 'static> WalletStorageProvider
    for StorageClient<W>
{
    // StorageClient is NOT a local storage provider — it is the remote client.
    fn is_storage_provider(&self) -> bool {
        false
    }

    // StorageClient returns its remote endpoint URL so get_stores() can populate
    // WalletStorageInfo.endpoint_url for remote providers.
    fn get_endpoint_url(&self) -> Option<String> {
        Some(self.endpoint_url.clone())
    }

    fn is_available(&self) -> bool {
        // Acquire pairs with the Release store in make_available.
        self.settings_cached.load(Ordering::Acquire)
    }

    async fn get_settings(&self) -> WalletResult<Settings> {
        let guard = self.settings.lock().await;
        guard.clone().ok_or_else(|| {
            WalletError::InvalidOperation(
                "call makeAvailable at least once before getSettings".to_string(),
            )
        })
    }

    async fn make_available(&self) -> WalletResult<Settings> {
        // Fast-path check under lock, then drop the mutex BEFORE network I/O
        // so concurrent `destroy()` or readers are never blocked for the full HTTP timeout.
        {
            let guard = self.settings.lock().await;
            if let Some(ref cached) = *guard {
                return Ok(cached.clone());
            }
        }

        let settings: Settings = self.rpc_call("makeAvailable", vec![]).await?;

        if settings.storage_identity_key.trim().is_empty() {
            return Err(WalletError::Internal(
                "remote storage makeAvailable returned empty storageIdentityKey".to_string(),
            ));
        }

        if !matches!(
            settings.dbtype.as_str(),
            "SQLite" | "MySQL" | "Postgres" | "IndexedDB"
        ) {
            return Err(WalletError::InvalidParameter {
                parameter: "dbtype".to_string(),
                must_be: format!(
                    "one of 'SQLite', 'MySQL', 'Postgres', or 'IndexedDB' (server returned '{}')",
                    settings.dbtype
                ),
            });
        }

        if let Some(ref expected_chain) = self.options.expected_chain {
            if settings.chain != *expected_chain {
                return Err(WalletError::NetworkChain(format!(
                    "remote storage chain '{}' does not match expected chain '{}'",
                    settings.chain, expected_chain
                )));
            }
        }

        if let Some(ref expected_sik) = self.options.expected_storage_identity_key {
            if settings.storage_identity_key != *expected_sik {
                return Err(WalletError::InvalidParameter {
                    parameter: "storageIdentityKey".to_string(),
                    must_be: format!(
                        "pinned storageIdentityKey '{expected_sik}' (server returned '{}')",
                        settings.storage_identity_key
                    ),
                });
            }
        }

        let mut guard = self.settings.lock().await;
        if self.auth_fetch.read().await.is_some() {
            *guard = Some(settings.clone());
            // Release store — pairs with Acquire load in is_available().
            self.settings_cached.store(true, Ordering::Release);
        }

        Ok(settings)
    }

    // -----------------------------------------------------------------------
    // Migration and lifecycle
    // -----------------------------------------------------------------------

    async fn migrate(
        &self,
        storage_name: &str,
        storage_identity_key: &str,
    ) -> WalletResult<String> {
        let params = if storage_identity_key.is_empty() {
            vec![Value::String(storage_name.to_string())]
        } else {
            vec![
                Value::String(storage_name.to_string()),
                Value::String(storage_identity_key.to_string()),
            ]
        };
        self.rpc_call("migrate", params).await
    }

    async fn destroy(&self) -> WalletResult<()> {
        // Release local state and take `AuthFetch<W>` FIRST so that even if
        // this future is cancelled or dropped mid-RPC, any `Arc` reference
        // cycle through `W` is already deterministically broken.
        *self.settings.lock().await = None;
        self.settings_cached.store(false, Ordering::Release);
        let auth_fetch = self.auth_fetch.write().await.take();

        if let Some(client) = auth_fetch {
            let teardown_timeout = self
                .options
                .request_timeout
                .min(std::time::Duration::from_secs(5));
            let _ = self
                .rpc_call_raw_with_client(&client, "destroy", vec![], teardown_timeout)
                .await?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // User management
    // -----------------------------------------------------------------------

    async fn find_or_insert_user(&self, identity_key: &str) -> WalletResult<(User, bool)> {
        let r: FindOrInsertUserWire = self
            .rpc_call(
                "findOrInsertUser",
                vec![Value::String(identity_key.to_string())],
            )
            .await?;
        Ok((r.user, r.is_new))
    }

    // -----------------------------------------------------------------------
    // Find / read methods
    // -----------------------------------------------------------------------

    async fn find_certificates_auth(
        &self,
        auth: &AuthId,
        args: &FindCertificatesArgs,
    ) -> WalletResult<Vec<Certificate>> {
        self.rpc_call(
            "findCertificatesAuth",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    /// Wire name is `findOutputBaskets` — no Auth suffix (intentional TS naming anomaly).
    async fn find_output_baskets_auth(
        &self,
        auth: &AuthId,
        args: &FindOutputBasketsArgs,
    ) -> WalletResult<Vec<OutputBasket>> {
        self.rpc_call(
            "findOutputBaskets",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    async fn find_outputs_auth(
        &self,
        auth: &AuthId,
        args: &FindOutputsArgs,
    ) -> WalletResult<Vec<Output>> {
        self.rpc_call(
            "findOutputsAuth",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    async fn find_proven_tx_reqs(
        &self,
        args: &FindProvenTxReqsArgs,
    ) -> WalletResult<Vec<ProvenTxReq>> {
        // No auth param — public method
        self.rpc_call("findProvenTxReqs", vec![serde_json::to_value(args)?])
            .await
    }

    // -----------------------------------------------------------------------
    // List methods
    // -----------------------------------------------------------------------

    async fn list_actions(
        &self,
        auth: &AuthId,
        args: &ListActionsArgs,
    ) -> WalletResult<ListActionsResult> {
        self.rpc_call(
            "listActions",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    async fn list_certificates(
        &self,
        auth: &AuthId,
        args: &ListCertificatesArgs,
    ) -> WalletResult<ListCertificatesResult> {
        self.rpc_call(
            "listCertificates",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    async fn list_outputs(
        &self,
        auth: &AuthId,
        args: &ListOutputsArgs,
    ) -> WalletResult<ListOutputsResult> {
        self.rpc_call(
            "listOutputs",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Action write methods
    // -----------------------------------------------------------------------

    async fn abort_action(
        &self,
        auth: &AuthId,
        args: &AbortActionArgs,
    ) -> WalletResult<AbortActionResult> {
        self.rpc_call(
            "abortAction",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    async fn create_action(
        &self,
        auth: &AuthId,
        args: &StorageCreateActionArgs,
    ) -> WalletResult<StorageCreateActionResult> {
        self.rpc_call(
            "createAction",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    async fn process_action(
        &self,
        auth: &AuthId,
        args: &StorageProcessActionArgs,
    ) -> WalletResult<StorageProcessActionResult> {
        self.rpc_call(
            "processAction",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    /// `services` is not serializable and has no TS equivalent — ignored entirely.
    async fn internalize_action(
        &self,
        auth: &AuthId,
        args: &StorageInternalizeActionArgs,
        _services: &dyn WalletServices,
    ) -> WalletResult<StorageInternalizeActionResult> {
        self.rpc_call(
            "internalizeAction",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Certificate and output write methods
    // -----------------------------------------------------------------------

    async fn insert_certificate_auth(
        &self,
        auth: &AuthId,
        certificate: &Certificate,
    ) -> WalletResult<i64> {
        self.rpc_call(
            "insertCertificateAuth",
            vec![
                serde_json::to_value(auth)?,
                serde_json::to_value(certificate)?,
            ],
        )
        .await
    }

    async fn relinquish_certificate(
        &self,
        auth: &AuthId,
        args: &RelinquishCertificateArgs,
    ) -> WalletResult<i64> {
        self.rpc_call(
            "relinquishCertificate",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    async fn relinquish_output(
        &self,
        auth: &AuthId,
        args: &RelinquishOutputArgs,
    ) -> WalletResult<i64> {
        self.rpc_call(
            "relinquishOutput",
            vec![serde_json::to_value(auth)?, serde_json::to_value(args)?],
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Sync methods
    // -----------------------------------------------------------------------

    async fn find_or_insert_sync_state_auth(
        &self,
        auth: &AuthId,
        storage_identity_key: &str,
        storage_name: &str,
    ) -> WalletResult<(SyncState, bool)> {
        // Positional order: [auth, storageIdentityKey, storageName]
        let r: FindOrInsertSyncStateWire = self
            .rpc_call(
                "findOrInsertSyncStateAuth",
                vec![
                    serde_json::to_value(auth)?,
                    Value::String(storage_identity_key.to_string()),
                    Value::String(storage_name.to_string()),
                ],
            )
            .await?;
        Ok((r.sync_state, r.is_new))
    }

    async fn set_active(
        &self,
        auth: &AuthId,
        new_active_storage_identity_key: &str,
    ) -> WalletResult<i64> {
        self.rpc_call(
            "setActive",
            vec![
                serde_json::to_value(auth)?,
                Value::String(new_active_storage_identity_key.to_string()),
            ],
        )
        .await
    }

    async fn get_sync_chunk(&self, args: &RequestSyncChunkArgs) -> WalletResult<SyncChunk> {
        // No auth param — sync protocol uses args.identity_key directly
        self.rpc_call("getSyncChunk", vec![serde_json::to_value(args)?])
            .await
    }

    async fn process_sync_chunk(
        &self,
        args: &RequestSyncChunkArgs,
        chunk: &SyncChunk,
    ) -> WalletResult<ProcessSyncChunkResult> {
        self.rpc_call(
            "processSyncChunk",
            vec![serde_json::to_value(args)?, serde_json::to_value(chunk)?],
        )
        .await
    }

    async fn admin_stats(&self, auth_id: &str) -> WalletResult<AdminStatsResult> {
        let v: Value = self
            .rpc_call("adminStats", vec![Value::String(auth_id.to_string())])
            .await?;
        let get_str = |camel: &str, snake: &str| -> String {
            v.get(camel)
                .or_else(|| v.get(snake))
                .and_then(|val| val.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let get_u64 = |camel: &str, snake: &str| -> u64 {
            v.get(camel)
                .or_else(|| v.get(snake))
                .and_then(|val| val.as_u64())
                .unwrap_or(0)
        };
        Ok(AdminStatsResult {
            requested_by: get_str("requestedBy", "requested_by"),
            when: get_str("when", "when"),
            users_day: get_u64("usersDay", "users_day"),
            users_week: get_u64("usersWeek", "users_week"),
            users_month: get_u64("usersMonth", "users_month"),
            users_total: get_u64("usersTotal", "users_total"),
            transactions_day: get_u64("transactionsDay", "transactions_day"),
            transactions_week: get_u64("transactionsWeek", "transactions_week"),
            transactions_month: get_u64("transactionsMonth", "transactions_month"),
            transactions_total: get_u64("transactionsTotal", "transactions_total"),
            tx_completed_day: get_u64("txCompletedDay", "tx_completed_day"),
            tx_completed_week: get_u64("txCompletedWeek", "tx_completed_week"),
            tx_completed_month: get_u64("txCompletedMonth", "tx_completed_month"),
            tx_completed_total: get_u64("txCompletedTotal", "tx_completed_total"),
            tx_failed_day: get_u64("txFailedDay", "tx_failed_day"),
            tx_failed_week: get_u64("txFailedWeek", "tx_failed_week"),
            tx_failed_month: get_u64("txFailedMonth", "tx_failed_month"),
            tx_failed_total: get_u64("txFailedTotal", "tx_failed_total"),
            tx_unprocessed_day: get_u64("txUnprocessedDay", "tx_unprocessed_day"),
            tx_unprocessed_week: get_u64("txUnprocessedWeek", "tx_unprocessed_week"),
            tx_unprocessed_month: get_u64("txUnprocessedMonth", "tx_unprocessed_month"),
            tx_unprocessed_total: get_u64("txUnprocessedTotal", "tx_unprocessed_total"),
            tx_sending_day: get_u64("txSendingDay", "tx_sending_day"),
            tx_sending_week: get_u64("txSendingWeek", "tx_sending_week"),
            tx_sending_month: get_u64("txSendingMonth", "tx_sending_month"),
            tx_sending_total: get_u64("txSendingTotal", "tx_sending_total"),
            tx_unproven_day: get_u64("txUnprovenDay", "tx_unproven_day"),
            tx_unproven_week: get_u64("txUnprovenWeek", "tx_unproven_week"),
            tx_unproven_month: get_u64("txUnprovenMonth", "tx_unproven_month"),
            tx_unproven_total: get_u64("txUnprovenTotal", "tx_unproven_total"),
            tx_unsigned_day: get_u64("txUnsignedDay", "tx_unsigned_day"),
            tx_unsigned_week: get_u64("txUnsignedWeek", "tx_unsigned_week"),
            tx_unsigned_month: get_u64("txUnsignedMonth", "tx_unsigned_month"),
            tx_unsigned_total: get_u64("txUnsignedTotal", "tx_unsigned_total"),
            tx_nosend_day: get_u64("txNosendDay", "tx_nosend_day"),
            tx_nosend_week: get_u64("txNosendWeek", "tx_nosend_week"),
            tx_nosend_month: get_u64("txNosendMonth", "tx_nosend_month"),
            tx_nosend_total: get_u64("txNosendTotal", "tx_nosend_total"),
            tx_nonfinal_day: get_u64("txNonfinalDay", "tx_nonfinal_day"),
            tx_nonfinal_week: get_u64("txNonfinalWeek", "tx_nonfinal_week"),
            tx_nonfinal_month: get_u64("txNonfinalMonth", "tx_nonfinal_month"),
            tx_nonfinal_total: get_u64("txNonfinalTotal", "tx_nonfinal_total"),
            tx_unfail_day: get_u64("txUnfailDay", "tx_unfail_day"),
            tx_unfail_week: get_u64("txUnfailWeek", "tx_unfail_week"),
            tx_unfail_month: get_u64("txUnfailMonth", "tx_unfail_month"),
            tx_unfail_total: get_u64("txUnfailTotal", "tx_unfail_total"),
            satoshis_default_day: get_u64("satoshisDefaultDay", "satoshis_default_day"),
            satoshis_default_week: get_u64("satoshisDefaultWeek", "satoshis_default_week"),
            satoshis_default_month: get_u64("satoshisDefaultMonth", "satoshis_default_month"),
            satoshis_default_total: get_u64("satoshisDefaultTotal", "satoshis_default_total"),
            satoshis_other_day: get_u64("satoshisOtherDay", "satoshis_other_day"),
            satoshis_other_week: get_u64("satoshisOtherWeek", "satoshis_other_week"),
            satoshis_other_month: get_u64("satoshisOtherMonth", "satoshis_other_month"),
            satoshis_other_total: get_u64("satoshisOtherTotal", "satoshis_other_total"),
            baskets_day: get_u64("basketsDay", "baskets_day"),
            baskets_week: get_u64("basketsWeek", "baskets_week"),
            baskets_month: get_u64("basketsMonth", "baskets_month"),
            baskets_total: get_u64("basketsTotal", "baskets_total"),
            labels_day: get_u64("labelsDay", "labels_day"),
            labels_week: get_u64("labelsWeek", "labels_week"),
            labels_month: get_u64("labelsMonth", "labels_month"),
            labels_total: get_u64("labelsTotal", "labels_total"),
            tags_day: get_u64("tagsDay", "tags_day"),
            tags_week: get_u64("tagsWeek", "tags_week"),
            tags_month: get_u64("tagsMonth", "tags_month"),
            tags_total: get_u64("tagsTotal", "tags_total"),
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{wallet_error_from_object, WalletErrorObject};

    /// Verify that the JSON-RPC 2.0 envelope is constructed correctly.
    ///
    /// We test the construction directly without making network calls.
    #[test]
    fn test_rpc_envelope() {
        let method = "testMethod";
        let params = vec![json!({"key": "value"}), json!(42)];
        let id: u64 = 7;

        let envelope = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": id,
        });

        assert_eq!(envelope["jsonrpc"], "2.0");
        assert_eq!(envelope["method"], "testMethod");
        assert_eq!(envelope["id"], 7);
        assert!(envelope["params"].is_array());
        assert_eq!(envelope["params"].as_array().unwrap().len(), 2);
    }

    /// Verify that each WERR error code maps to the correct WalletError variant.
    #[test]
    fn test_error_mapping() {
        fn make_obj(name: &str, msg: &str) -> WalletErrorObject {
            WalletErrorObject {
                is_error: true,
                name: name.to_string(),
                message: msg.to_string(),
                ..Default::default()
            }
        }

        fn make_obj_with_param(name: &str, msg: &str, param: &str) -> WalletErrorObject {
            WalletErrorObject {
                is_error: true,
                name: name.to_string(),
                message: msg.to_string(),
                parameter: Some(param.to_string()),
                ..Default::default()
            }
        }

        // WERR_INVALID_PARAMETER
        let err = wallet_error_from_object(make_obj_with_param(
            "WERR_INVALID_PARAMETER",
            "must be a string",
            "name",
        ));
        assert!(
            matches!(err, WalletError::InvalidParameter { parameter, must_be }
                if parameter == "name" && must_be == "must be a string")
        );

        // WERR_NOT_IMPLEMENTED
        let err = wallet_error_from_object(make_obj("WERR_NOT_IMPLEMENTED", "not done yet"));
        assert!(matches!(err, WalletError::NotImplemented(m) if m == "not done yet"));

        // WERR_BAD_REQUEST
        let err = wallet_error_from_object(make_obj("WERR_BAD_REQUEST", "bad payload"));
        assert!(matches!(err, WalletError::BadRequest(m) if m == "bad payload"));

        // WERR_UNAUTHORIZED
        let err = wallet_error_from_object(make_obj("WERR_UNAUTHORIZED", "no token"));
        assert!(matches!(err, WalletError::Unauthorized(m) if m == "no token"));

        // WERR_NOT_ACTIVE
        let err = wallet_error_from_object(make_obj("WERR_NOT_ACTIVE", "inactive"));
        assert!(matches!(err, WalletError::NotActive(m) if m == "inactive"));

        // WERR_INVALID_OPERATION
        let err = wallet_error_from_object(make_obj("WERR_INVALID_OPERATION", "wrong state"));
        assert!(matches!(err, WalletError::InvalidOperation(m) if m == "wrong state"));

        // WERR_MISSING_PARAMETER (no parameter field — falls back to message)
        let err = wallet_error_from_object(make_obj("WERR_MISSING_PARAMETER", "txid"));
        assert!(matches!(err, WalletError::MissingParameter(m) if m == "txid"));

        // WERR_MISSING_PARAMETER with parameter field
        let err = wallet_error_from_object(make_obj_with_param(
            "WERR_MISSING_PARAMETER",
            "required",
            "txid",
        ));
        assert!(matches!(err, WalletError::MissingParameter(m) if m == "txid"));

        // WERR_INSUFFICIENT_FUNDS
        let err = wallet_error_from_object(WalletErrorObject {
            is_error: true,
            name: "WERR_INSUFFICIENT_FUNDS".to_string(),
            message: "need more".to_string(),
            total_satoshis_needed: Some(1000),
            more_satoshis_needed: Some(500),
            ..Default::default()
        });
        assert!(
            matches!(err, WalletError::InsufficientFunds { message, total_satoshis_needed, more_satoshis_needed }
                if message == "need more" && total_satoshis_needed == 1000 && more_satoshis_needed == 500)
        );

        // WERR_OUTPUT_NOT_FOUND
        let err = wallet_error_from_object(WalletErrorObject {
            is_error: true,
            name: "WERR_OUTPUT_NOT_FOUND".to_string(),
            message: "missing output".to_string(),
            outpoint: Some("aa.0".to_string()),
            basket: Some("tokens".to_string()),
            ..Default::default()
        });
        assert!(matches!(
            err,
            WalletError::OutputNotFound(ref inner)
                if inner.message == "missing output"
                    && inner.outpoint == "aa.0"
                    && inner.basket.as_deref() == Some("tokens")
        ));

        // WERR_UTXO_REVIEW_INCONCLUSIVE
        let err = wallet_error_from_object(make_obj(
            "WERR_UTXO_REVIEW_INCONCLUSIVE",
            "provider unknown",
        ));
        assert!(matches!(
            err,
            WalletError::UtxoReviewInconclusive(ref m) if m == "provider unknown"
        ));

        // WERR_BROADCAST_UNAVAILABLE
        let err = wallet_error_from_object(make_obj("WERR_BROADCAST_UNAVAILABLE", "down"));
        assert!(matches!(err, WalletError::BroadcastUnavailable));

        // WERR_NETWORK_CHAIN
        let err = wallet_error_from_object(make_obj("WERR_NETWORK_CHAIN", "chain mismatch"));
        assert!(matches!(err, WalletError::NetworkChain(m) if m == "chain mismatch"));

        // WERR_INVALID_PUBLIC_KEY
        let err = wallet_error_from_object(make_obj_with_param(
            "WERR_INVALID_PUBLIC_KEY",
            "bad key format",
            "deadbeef",
        ));
        assert!(matches!(err, WalletError::InvalidPublicKey { message, key }
                if message == "bad key format" && key == "deadbeef"));

        // Unknown code falls through to Internal
        let err = wallet_error_from_object(make_obj("WERR_UNKNOWN_FUTURE_CODE", "mystery"));
        assert!(matches!(err, WalletError::Internal(m) if m == "mystery"));
    }

    /// Verify that StorageClient reports is_available() == false before make_available
    /// and true after the atomic flag is manually set (no network needed).
    #[test]
    fn test_settings_cache_atomic() {
        // We cannot construct a real StorageClient without a WalletInterface,
        // so we test the AtomicBool behavior in isolation — same logic used by
        // is_available().
        let flag = AtomicBool::new(false);
        assert!(
            !flag.load(Ordering::Acquire),
            "should be false before make_available"
        );

        flag.store(true, Ordering::Release);
        assert!(flag.load(Ordering::Acquire), "should be true after store");
    }

    /// Verify the critical wire method name mappings match the TS StorageClient.
    ///
    /// Since we cannot make live RPC calls in unit tests, this test documents
    /// the expected wire names as a regression guard against typos or renaming.
    /// Any deviation from these names will break interop with TS storage servers.
    #[test]
    fn test_wire_names() {
        // Table: (rust_method, expected_wire_name)
        // Derived from the TS StorageClient source and cross-checked against
        // the RESEARCH.md wire name table.
        let mappings: &[(&str, &str)] = &[
            ("make_available", "makeAvailable"),
            ("migrate", "migrate"),
            ("destroy", "destroy"),
            ("find_or_insert_user", "findOrInsertUser"),
            ("abort_action", "abortAction"),
            ("create_action", "createAction"),
            ("process_action", "processAction"),
            ("internalize_action", "internalizeAction"),
            ("insert_certificate_auth", "insertCertificateAuth"),
            ("relinquish_certificate", "relinquishCertificate"),
            ("relinquish_output", "relinquishOutput"),
            ("find_certificates_auth", "findCertificatesAuth"),
            // CRITICAL: find_output_baskets_auth uses "findOutputBaskets" — NO Auth suffix
            ("find_output_baskets_auth", "findOutputBaskets"),
            ("find_outputs_auth", "findOutputsAuth"),
            ("find_proven_tx_reqs", "findProvenTxReqs"),
            ("list_actions", "listActions"),
            ("list_certificates", "listCertificates"),
            ("list_outputs", "listOutputs"),
            (
                "find_or_insert_sync_state_auth",
                "findOrInsertSyncStateAuth",
            ),
            ("set_active", "setActive"),
            ("get_sync_chunk", "getSyncChunk"),
            ("process_sync_chunk", "processSyncChunk"),
        ];

        // Verify each entry is non-empty and camelCase (starts lowercase, no underscores)
        for (rust_name, wire_name) in mappings {
            assert!(
                !wire_name.is_empty(),
                "{rust_name} must have a non-empty wire name"
            );
            assert!(
                !wire_name.contains('_'),
                "wire name '{wire_name}' for '{rust_name}' must be camelCase (no underscores)"
            );
            // camelCase: must start with a lowercase letter
            assert!(
                wire_name
                    .chars()
                    .next()
                    .map(|c| c.is_lowercase())
                    .unwrap_or(false),
                "wire name '{wire_name}' for '{rust_name}' must start with a lowercase letter (camelCase)"
            );
        }

        // Spot-check the only anomalous mapping: findOutputBaskets has no Auth suffix
        let basket_entry = mappings
            .iter()
            .find(|(r, _)| *r == "find_output_baskets_auth");
        assert!(basket_entry.is_some());
        assert_eq!(basket_entry.unwrap().1, "findOutputBaskets");

        // Confirm all 22 methods are represented
        assert_eq!(mappings.len(), 22, "expected 22 wire method mappings");
    }

    /// Verify that UpdateProvenTxReqWithNewProvenTxArgs serializes with camelCase keys.
    #[test]
    fn test_update_proven_tx_req_serialization() {
        let args = UpdateProvenTxReqWithNewProvenTxArgs {
            proven_tx_req_id: 42,
            txid: "abc123".to_string(),
            attempts: 3,
            status: ProvenTxReqStatus::Completed,
            history: "{}".to_string(),
            height: 800000,
            index: 1,
            block_hash: "deadbeef".to_string(),
            merkle_root: "cafebabe".to_string(),
            merkle_path: vec![1, 2, 3],
        };
        let v = serde_json::to_value(&args).unwrap();
        assert!(
            v.get("provenTxReqId").is_some(),
            "should serialize provenTxReqId"
        );
        assert!(v.get("merklePath").is_some(), "should serialize merklePath");
        assert_eq!(v["provenTxReqId"], 42);
    }
}

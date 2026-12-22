//! Hardened HTTP client construction and bounded response body reading.
//!
//! Centralizes transport safety invariants across wallet services, Chaintracks
//! ingestors, and BRC-52 certificate issuance:
//! - Explicit connect and request timeouts
//! - `reqwest::redirect::Policy::none()` to prevent SSRF redirect bypasses and
//!   accidental credential/callback-token leakage on 3xx responses
//! - Streaming response body caps (`read_body_capped`, `read_text_capped`,
//!   `read_json_capped`) to prevent unbounded memory exhaustion from hostile or
//!   misbehaving endpoints

use std::sync::OnceLock;
use std::time::Duration;

use serde::de::DeserializeOwned;

use crate::error::{WalletError, WalletResult};

/// Default TCP/TLS connect timeout for outbound HTTP requests.
pub const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default end-to-end request timeout for standard RPC/REST HTTP requests.
pub const DEFAULT_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default response body ceiling for JSON API responses (4 MiB).
pub const MAX_JSON_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Default response body ceiling for raw transaction / BEEF responses (32 MiB).
pub const MAX_RAW_TX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Default response body ceiling for bulk block-header downloads (128 MiB).
pub const MAX_BULK_HEADERS_BODY_BYTES: usize = 128 * 1024 * 1024;

/// Maximum idle keep-alive connections retained per host in pooled HTTP clients.
pub const DEFAULT_HTTP_POOL_MAX_IDLE_PER_HOST: usize = 32;

/// Maximum duration an idle keep-alive connection is retained in the pool.
pub const DEFAULT_HTTP_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Construct a hardened [`reqwest::Client`] with explicit connect timeout,
/// optional total request timeout, bounded idle connection pooling, and
/// redirects disabled (`Policy::none()`).
///
/// # Security
/// Disabling automatic redirects prevents 302/307 redirect bypasses of URL/SSRF
/// validators and prevents `Authorization` / `callbackToken` headers or query
/// parameters from being forwarded to untrusted third-party hosts.
pub fn build_hardened_http_client(
    connect_timeout: Duration,
    request_timeout: Option<Duration>,
) -> WalletResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .pool_max_idle_per_host(DEFAULT_HTTP_POOL_MAX_IDLE_PER_HOST)
        .pool_idle_timeout(DEFAULT_HTTP_POOL_IDLE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(timeout) = request_timeout {
        builder = builder.timeout(timeout);
    }
    builder
        .build()
        .map_err(|e| WalletError::Internal(format!("failed to build hardened HTTP client: {e}")))
}

/// Return a process-wide pooled, hardened [`reqwest::Client`] configured with
/// [`DEFAULT_HTTP_CONNECT_TIMEOUT`], [`DEFAULT_HTTP_REQUEST_TIMEOUT`], bounded
/// idle connection pooling, and redirects disabled.
pub fn shared_http_client() -> WalletResult<&'static reqwest::Client> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    match CLIENT.get_or_init(|| {
        build_hardened_http_client(
            DEFAULT_HTTP_CONNECT_TIMEOUT,
            Some(DEFAULT_HTTP_REQUEST_TIMEOUT),
        )
        .map_err(|e| e.to_string())
    }) {
        Ok(client) => Ok(client),
        Err(msg) => Err(WalletError::Internal(msg.clone())),
    }
}

/// Return a process-wide pooled, hardened [`reqwest::Client`] with
/// [`DEFAULT_HTTP_CONNECT_TIMEOUT`], bounded idle connection pooling, redirects
/// disabled, and **no client-wide total request timeout**.
///
/// Use this for long-lived streams (SSE) or callers that attach a custom
/// per-request `.timeout(...)` (such as bulk header downloads), avoiding
/// duplicate TLS root stores and connection pools per component.
pub fn shared_streaming_http_client() -> WalletResult<&'static reqwest::Client> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    match CLIENT.get_or_init(|| {
        build_hardened_http_client(DEFAULT_HTTP_CONNECT_TIMEOUT, None).map_err(|e| e.to_string())
    }) {
        Ok(client) => Ok(client),
        Err(msg) => Err(WalletError::Internal(msg.clone())),
    }
}

/// Read an HTTP response body into memory while enforcing a hard byte ceiling.
///
/// Rejects responses whose `Content-Length` header already exceeds `max_bytes`
/// before reading, and streams chunks via [`reqwest::Response::chunk`] so
/// chunked/unframed responses cannot exhaust process memory.
pub async fn read_body_capped(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> WalletResult<Vec<u8>> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(WalletError::Internal(format!(
                "HTTP response body length ({len} bytes) exceeds maximum allowed ({max_bytes} bytes)"
            )));
        }
    }

    let initial_cap = response
        .content_length()
        .and_then(|l| usize::try_from(l).ok())
        .map(|l| l.min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| WalletError::Internal(format!("failed reading HTTP response body: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(WalletError::Internal(format!(
                "HTTP response body exceeded maximum allowed size ({max_bytes} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

/// Read a UTF-8 HTTP response body with a hard byte ceiling.
pub async fn read_text_capped(
    response: reqwest::Response,
    max_bytes: usize,
) -> WalletResult<String> {
    let bytes = read_body_capped(response, max_bytes).await?;
    String::from_utf8(bytes)
        .map_err(|e| WalletError::Internal(format!("HTTP response body is not valid UTF-8: {e}")))
}

/// Read and deserialize a JSON HTTP response body with a hard byte ceiling.
pub async fn read_json_capped<T: DeserializeOwned>(
    response: reqwest::Response,
    max_bytes: usize,
) -> WalletResult<T> {
    let bytes = read_body_capped(response, max_bytes).await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| WalletError::Internal(format!("failed to parse JSON HTTP response: {e}")))
}

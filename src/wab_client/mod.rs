//! Wallet Authentication Backend (WAB) client for identity verification.
//!
//! Provides high-level methods to:
//! - Retrieve server info (supported auth methods, faucet info)
//! - Generate a random presentation key
//! - Start/Complete authentication with a chosen AuthMethodInteractor
//! - Link/unlink methods
//! - Request faucet
//! - Delete user
//! - Manage Shamir secret shares for key recovery

pub mod interactors;
pub mod types;

use std::time::Duration;

use crate::error::WalletError;
use bsv::primitives::private_key::PrivateKey;
use serde::de::DeserializeOwned;
use types::{
    CompleteAuthResponse, DeleteUserResponse, FaucetResponse, LinkedMethodsResponse,
    ShamirShareResponse, StartAuthResponse, UnlinkResponse, WABInfo, WabResponse,
};

/// Connection timeout for WAB HTTP requests.
pub(crate) const WAB_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Overall per-request timeout for WAB HTTP requests.
pub(crate) const WAB_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum allowed HTTP response body size (1 MiB).
pub(crate) const WAB_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum allowed WAB server base URL length.
const WAB_MAX_URL_BYTES: usize = 2048;

/// Check whether a normalized host string refers strictly to a local loopback interface.
fn is_loopback_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower == "127.0.0.1" || lower == "[::1]" {
        return true;
    }
    if let Some(prefix) = lower.strip_suffix(".localhost") {
        // Require a non-empty valid DNS label prefix (no leading/trailing dots).
        return !prefix.is_empty()
            && !prefix.starts_with('.')
            && !prefix.ends_with('.')
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    }
    false
}

fn invalid_url(must_be: impl Into<String>) -> WalletError {
    WalletError::InvalidParameter {
        parameter: "server_url".to_string(),
        must_be: must_be.into(),
    }
}

/// Validate and canonicalize a WAB server base URL.
///
/// Security requirements:
/// - Requires `https://` for all remote hosts.
/// - Permits `http://` ONLY for local loopback (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`).
/// - Rejects embedded credentials (`@`), query strings (`?`), fragments (`#`),
///   backslashes, whitespace, control characters, invalid ports, and `..` path segments.
pub fn validate_wab_server_url(raw: &str) -> Result<String, WalletError> {
    if raw.is_empty() || raw.len() > WAB_MAX_URL_BYTES {
        return Err(invalid_url("non-empty and <= 2048 bytes"));
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\' | b'@'))
    {
        return Err(invalid_url(
            "a valid URL without whitespace, credentials, query, or fragment",
        ));
    }

    let (scheme, rest) = if let Some(r) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("HTTPS://"))
    {
        ("https", r)
    } else if let Some(r) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("HTTP://"))
    {
        ("http", r)
    } else {
        // Case-insensitive check for mixed-case http/https schemes.
        let lower_prefix: String = raw.chars().take(8).collect::<String>().to_ascii_lowercase();
        if lower_prefix == "https://" {
            ("https", &raw[8..])
        } else if lower_prefix.starts_with("http://") {
            ("http", &raw[7..])
        } else {
            return Err(invalid_url(
                "an https:// URL (or http:// for localhost only)",
            ));
        }
    };

    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty() {
        return Err(invalid_url("a URL with a non-empty host"));
    }

    // Parse host and optional port from authority.
    let (host, port_opt) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| invalid_url("a valid bracketed IPv6 host"))?;
        let host_part = &authority[..=close];
        let after = &authority[close + 1..];
        if after.is_empty() {
            (host_part, None)
        } else if let Some(port_str) = after.strip_prefix(':') {
            (host_part, Some(port_str))
        } else {
            return Err(invalid_url("valid characters after IPv6 literal"));
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(invalid_url("bracketed IPv6 address"));
        }
        (h, Some(p))
    } else {
        (authority, None)
    };

    if host.is_empty() {
        return Err(invalid_url("a URL with a non-empty host"));
    }

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || (port_str.len() > 1 && port_str.starts_with('0'))
        {
            return Err(invalid_url(format!("a valid TCP port, got {port_str:?}")));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| invalid_url(format!("a TCP port in 1..=65535, got {port_str:?}")))?;
        if port == 0 {
            return Err(invalid_url("a non-zero TCP port"));
        }
    }

    // Validate host characters (DNS hostname, IPv4, or bracketed IPv6).
    if host.starts_with('[') {
        let inner = &host[1..host.len() - 1];
        if inner.is_empty()
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(invalid_url("a valid IPv6 host"));
        }
    } else {
        if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
            return Err(invalid_url("a well-formed hostname"));
        }
        if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(invalid_url(
                "a host containing only valid DNS/IP characters",
            ));
        }
    }

    if scheme == "http" && !is_loopback_host(host) {
        return Err(invalid_url("an https:// URL for non-localhost hosts"));
    }

    // Reject path traversal segments in optional base path.
    let trimmed_path = raw_path.trim_end_matches('/');
    if !trimmed_path.is_empty() {
        for seg in trimmed_path.split('/') {
            if seg == ".." {
                return Err(invalid_url("a path without '..' traversal segments"));
            }
        }
    }

    let normalized_authority = match port_opt {
        Some(p) => format!("{}:{p}", host.to_ascii_lowercase()),
        None => host.to_ascii_lowercase(),
    };
    Ok(format!("{scheme}://{normalized_authority}{trimmed_path}"))
}

/// Construct a hardened `reqwest::Client` with explicit connect/request timeouts
/// and redirects disabled (preventing HTTPS->HTTP downgrade or SSRF redirects).
pub(crate) fn build_wab_http_client() -> Result<reqwest::Client, WalletError> {
    reqwest::Client::builder()
        .connect_timeout(WAB_CONNECT_TIMEOUT)
        .timeout(WAB_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| WalletError::Internal(format!("Failed to construct WAB HTTP client: {e}")))
}

/// Read an HTTP response with status check, 1 MiB body limit, JSON parsing,
/// and semantic schema validation.
pub(crate) async fn read_validated_json<T>(
    mut response: reqwest::Response,
    url: &str,
) -> Result<T, WalletError>
where
    T: DeserializeOwned + WabResponse,
{
    if !response.status().is_success() {
        return Err(WalletError::Internal(format!(
            "HTTP {} from {}",
            response.status(),
            url
        )));
    }

    if let Some(len) = response.content_length() {
        if len > WAB_MAX_RESPONSE_BYTES as u64 {
            return Err(WalletError::Internal(format!(
                "Response from {url} exceeds maximum allowed size of {WAB_MAX_RESPONSE_BYTES} bytes"
            )));
        }
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| WalletError::Internal(format!("Failed to read response from {url}: {e}")))?
    {
        if body.len().saturating_add(chunk.len()) > WAB_MAX_RESPONSE_BYTES {
            return Err(WalletError::Internal(format!(
                "Response from {url} exceeds maximum allowed size of {WAB_MAX_RESPONSE_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    let parsed: T = serde_json::from_slice(&body)
        .map_err(|e| WalletError::Internal(format!("Failed to parse response from {url}: {e}")))?;
    parsed.validate()?;
    Ok(parsed)
}

/// HTTP client for communicating with a Wallet Authentication Backend (WAB) server.
///
/// WABClient has no wallet dependency -- it is a pure HTTP client that constructs
/// requests to a WAB server for authentication, identity, and Shamir share operations.
pub struct WABClient {
    /// Base URL of the WAB server (no trailing slash).
    server_url: String,
    /// Pre-validated canonical base URL, or the validation error if `new()` was
    /// passed an insecure or malformed URL.
    validated_url: Result<String, String>,
    /// Reusable HTTP client instance with explicit timeouts.
    client: reqwest::Client,
}

impl WABClient {
    /// Create a new WABClient targeting the given server URL, validating the URL
    /// eagerly (enforcing HTTPS for remote hosts and rejecting malformed URLs).
    pub fn try_new(server_url: &str) -> Result<Self, WalletError> {
        let canonical = validate_wab_server_url(server_url)?;
        let client = build_wab_http_client()?;
        Ok(Self {
            server_url: canonical.clone(),
            validated_url: Ok(canonical),
            client,
        })
    }

    /// Create a new WABClient targeting the given server URL.
    ///
    /// The URL is trimmed of any trailing slash for consistent path construction.
    /// If the URL violates transport security rules (e.g., plaintext `http://`
    /// to a non-localhost host), construction succeeds for API compatibility
    /// but all network calls fail closed with an error. Prefer [`Self::try_new`]
    /// to detect invalid URLs eagerly.
    pub fn new(server_url: &str) -> Self {
        let trimmed = server_url.trim_end_matches('/').to_string();
        let validated_url = validate_wab_server_url(server_url).map_err(|e| e.to_string());
        let client = build_wab_http_client().unwrap_or_else(|_| reqwest::Client::new());
        Self {
            server_url: validated_url.clone().unwrap_or(trimmed),
            validated_url,
            client,
        }
    }

    /// Return the configured server URL.
    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    /// Ensure the configured server URL passed transport validation.
    fn validated_base_url(&self) -> Result<&str, WalletError> {
        match &self.validated_url {
            Ok(url) => Ok(url.as_str()),
            Err(msg) => Err(invalid_url(msg.clone())),
        }
    }

    // ========================================================================
    // Private helper
    // ========================================================================

    /// POST a JSON body to `{server_url}{path}` and deserialize & validate the response.
    async fn post_json<T>(&self, path: &str, body: &serde_json::Value) -> Result<T, WalletError>
    where
        T: DeserializeOwned + WabResponse,
    {
        let base = self.validated_base_url()?;
        let url = format!("{base}{path}");
        let response = self
            .client
            .post(&url)
            .json(body)
            .send()
            .await
            .map_err(|e| WalletError::Internal(format!("HTTP request to {url} failed: {e}")))?;

        read_validated_json(response, &url).await
    }

    // ========================================================================
    // Core methods (8 total)
    // ========================================================================

    /// Retrieve WAB server info (GET /info).
    pub async fn get_info(&self) -> Result<WABInfo, WalletError> {
        let base = self.validated_base_url()?;
        let url = format!("{base}/info");
        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| WalletError::Internal(format!("HTTP GET {url} failed: {e}")))?;

        read_validated_json(response, &url).await
    }

    /// Generate a random 256-bit presentation key as a hex string (client side).
    ///
    /// Uses the BSV SDK's PrivateKey::from_random() for cryptographically secure
    /// random key generation.
    pub fn generate_random_presentation_key() -> Result<String, WalletError> {
        let key = PrivateKey::from_random()
            .map_err(|e| WalletError::Internal(format!("Failed to generate random key: {e}")))?;
        Ok(key.to_hex())
    }

    /// Start an authentication flow (POST /auth/start).
    pub async fn start_auth_method(
        &self,
        presentation_key: &str,
        method_type: &str,
        payload: serde_json::Value,
    ) -> Result<StartAuthResponse, WalletError> {
        let body = serde_json::json!({
            "presentationKey": presentation_key,
            "methodType": method_type,
            "payload": payload,
        });
        self.post_json("/auth/start", &body).await
    }

    /// Complete an authentication flow (POST /auth/complete).
    pub async fn complete_auth_method(
        &self,
        presentation_key: &str,
        method_type: &str,
        payload: serde_json::Value,
    ) -> Result<CompleteAuthResponse, WalletError> {
        let body = serde_json::json!({
            "presentationKey": presentation_key,
            "methodType": method_type,
            "payload": payload,
        });
        self.post_json("/auth/complete", &body).await
    }

    /// List user-linked authentication methods (POST /user/linkedMethods).
    pub async fn list_linked_methods(
        &self,
        presentation_key: &str,
    ) -> Result<LinkedMethodsResponse, WalletError> {
        let body = serde_json::json!({
            "presentationKey": presentation_key,
        });
        self.post_json("/user/linkedMethods", &body).await
    }

    /// Unlink an authentication method by ID (POST /user/unlinkMethod).
    pub async fn unlink_method(
        &self,
        presentation_key: &str,
        auth_method_id: i64,
    ) -> Result<UnlinkResponse, WalletError> {
        let body = serde_json::json!({
            "presentationKey": presentation_key,
            "authMethodId": auth_method_id,
        });
        self.post_json("/user/unlinkMethod", &body).await
    }

    /// Request faucet funds (POST /faucet/request).
    pub async fn request_faucet(
        &self,
        presentation_key: &str,
    ) -> Result<FaucetResponse, WalletError> {
        let body = serde_json::json!({
            "presentationKey": presentation_key,
        });
        self.post_json("/faucet/request", &body).await
    }

    /// Delete user account (POST /user/delete).
    pub async fn delete_user(
        &self,
        presentation_key: &str,
    ) -> Result<DeleteUserResponse, WalletError> {
        let body = serde_json::json!({
            "presentationKey": presentation_key,
        });
        self.post_json("/user/delete", &body).await
    }

    // ========================================================================
    // Shamir share methods (5 total, matching TS WABClient)
    // ========================================================================

    /// Start OTP verification for share operations (POST /auth/start).
    ///
    /// This initiates the auth flow (e.g., sends SMS code via Twilio)
    /// using `user_id_hash` as the presentation key.
    pub async fn start_share_auth(
        &self,
        method_type: &str,
        user_id_hash: &str,
        payload: serde_json::Value,
    ) -> Result<StartAuthResponse, WalletError> {
        let body = serde_json::json!({
            "methodType": method_type,
            "presentationKey": user_id_hash,
            "payload": payload,
        });
        self.post_json("/auth/start", &body).await
    }

    /// Store a Shamir share (Share B) on the server (POST /share/store).
    ///
    /// Requires prior OTP verification via `start_share_auth`.
    pub async fn store_share(
        &self,
        method_type: &str,
        payload: serde_json::Value,
        share_b: &str,
        user_id_hash: &str,
    ) -> Result<ShamirShareResponse, WalletError> {
        let body = serde_json::json!({
            "methodType": method_type,
            "payload": payload,
            "shareB": share_b,
            "userIdHash": user_id_hash,
        });
        self.post_json("/share/store", &body).await
    }

    /// Retrieve a Shamir share (Share B) from the server (POST /share/retrieve).
    ///
    /// Requires OTP verification.
    pub async fn retrieve_share(
        &self,
        method_type: &str,
        payload: serde_json::Value,
        user_id_hash: &str,
    ) -> Result<ShamirShareResponse, WalletError> {
        let body = serde_json::json!({
            "methodType": method_type,
            "payload": payload,
            "userIdHash": user_id_hash,
        });
        self.post_json("/share/retrieve", &body).await
    }

    /// Update a Shamir share for key rotation (POST /share/update).
    ///
    /// Requires OTP verification.
    pub async fn update_share(
        &self,
        method_type: &str,
        payload: serde_json::Value,
        user_id_hash: &str,
        new_share_b: &str,
    ) -> Result<ShamirShareResponse, WalletError> {
        let body = serde_json::json!({
            "methodType": method_type,
            "payload": payload,
            "userIdHash": user_id_hash,
            "newShareB": new_share_b,
        });
        self.post_json("/share/update", &body).await
    }

    /// Delete a Shamir user's account and stored share (POST /share/delete).
    ///
    /// Requires OTP verification.
    pub async fn delete_shamir_user(
        &self,
        method_type: &str,
        payload: serde_json::Value,
        user_id_hash: &str,
    ) -> Result<DeleteUserResponse, WalletError> {
        let body = serde_json::json!({
            "methodType": method_type,
            "payload": payload,
            "userIdHash": user_id_hash,
        });
        self.post_json("/share/delete", &body).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wab_client_new() {
        let client = WABClient::new("http://localhost:3000/");
        assert_eq!(client.server_url(), "http://localhost:3000");

        let client2 = WABClient::try_new("https://example.com").unwrap();
        assert_eq!(client2.server_url(), "https://example.com");

        let client3 = WABClient::try_new("https://example.com///").unwrap();
        assert_eq!(client3.server_url(), "https://example.com");
    }

    #[test]
    fn test_validate_wab_server_url_enforces_https_except_loopback() {
        // Allowed: HTTPS remote + HTTP loopback.
        assert_eq!(
            validate_wab_server_url("https://wab.example.com/").unwrap(),
            "https://wab.example.com"
        );
        assert_eq!(
            validate_wab_server_url("https://WAB.Example.COM:8443/api/").unwrap(),
            "https://wab.example.com:8443/api"
        );
        assert_eq!(
            validate_wab_server_url("http://localhost:3000/").unwrap(),
            "http://localhost:3000"
        );
        assert_eq!(
            validate_wab_server_url("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            validate_wab_server_url("http://[::1]:3000").unwrap(),
            "http://[::1]:3000"
        );
        assert_eq!(
            validate_wab_server_url("http://dev.localhost:3000").unwrap(),
            "http://dev.localhost:3000"
        );

        // Rejected: plaintext HTTP to non-loopback, spoofed localhost, credentials, query/fragment, traversal.
        for bad in [
            "",
            "http://example.com",
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com",
            "http://0.0.0.0:3000",
            "ftp://wab.example.com",
            "https://user:pass@wab.example.com",
            "https://wab.example.com?foo=bar",
            "https://wab.example.com#frag",
            "https://wab.example.com/../secret",
            "https://wab.example.com:0",
            "https://wab.example.com:99999",
            "https://wab.example.com/ foo",
        ] {
            assert!(
                validate_wab_server_url(bad).is_err(),
                "expected URL to be rejected: {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_wab_client_rejects_insecure_remote_http_fail_closed() {
        let client = WABClient::new("http://example.com");
        let err = client
            .get_info()
            .await
            .expect_err("insecure remote HTTP must fail closed");
        assert!(
            err.to_string().contains("https://"),
            "expected https error, got: {err}"
        );
    }

    #[test]
    fn test_generate_random_presentation_key() {
        let key = WABClient::generate_random_presentation_key().unwrap();
        // A hex-encoded 256-bit private key should be 64 characters
        assert_eq!(
            key.len(),
            64,
            "Presentation key should be 64 hex chars, got {}",
            key.len()
        );
        // Verify it is valid hex
        assert!(
            key.chars().all(|c| c.is_ascii_hexdigit()),
            "Presentation key should be valid hex, got: {key}"
        );
    }

    #[test]
    fn test_generate_random_presentation_key_uniqueness() {
        let key1 = WABClient::generate_random_presentation_key().unwrap();
        let key2 = WABClient::generate_random_presentation_key().unwrap();
        assert_ne!(key1, key2, "Two random keys should not be identical");
    }
}

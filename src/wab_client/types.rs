//! Request and response types for the Wallet Authentication Backend (WAB) API.
//!
//! All types use `#[serde(rename_all = "camelCase")]` for JSON wire compatibility
//! with the WAB server protocol.

use serde::{Deserialize, Serialize};

/// WAB server info returned from GET /info.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WABInfo {
    /// Name of the WAB server instance.
    pub server_name: Option<String>,
    /// Authentication methods supported by this server.
    pub supported_methods: Option<Vec<String>>,
    /// Feature flags enabled on the server.
    pub features: Option<serde_json::Value>,
    /// Server version string.
    pub version: Option<String>,
}

/// Response from starting an authentication flow via /auth/start.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartAuthResponse {
    /// Whether the auth start request succeeded.
    pub success: bool,
    /// Optional message from the server.
    pub message: Option<String>,
    /// Optional additional data (e.g., session tokens, challenge info).
    pub data: Option<serde_json::Value>,
}

/// Response from completing an authentication flow via /auth/complete.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompleteAuthResponse {
    /// Whether the auth completion succeeded.
    pub success: bool,
    /// Optional message from the server.
    pub message: Option<String>,
    /// The authenticated presentation key, returned on success.
    pub presentation_key: Option<String>,
}

/// Response from the faucet endpoint /faucet/request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FaucetResponse {
    /// Transaction ID (hex-encoded).
    pub txid: Option<String>,
    /// Raw transaction (hex-encoded).
    pub tx: Option<String>,
    /// Key data (hex-encoded).
    pub k: Option<String>,
    /// Whether the faucet request succeeded.
    pub success: Option<bool>,
    /// Optional message from the server.
    pub message: Option<String>,
}

/// Response from Shamir share operations (/share/store, /share/retrieve, /share/update).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShamirShareResponse {
    /// Whether the share operation succeeded.
    pub success: bool,
    /// Optional message from the server.
    pub message: Option<String>,
    /// The share data (returned from retrieve operations).
    pub share_b: Option<String>,
    /// User ID (returned from store operations).
    pub user_id: Option<i64>,
    /// Share version (returned from update operations).
    pub share_version: Option<i64>,
}

/// Response from listing linked auth methods via /user/linkedMethods.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkedMethodsResponse {
    /// List of authentication methods linked to the user.
    pub methods: Option<Vec<LinkedMethod>>,
}

/// A single linked authentication method.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkedMethod {
    /// The type of authentication method (e.g., "TwilioPhone").
    pub method_type: Option<String>,
    /// The method identifier (e.g., phone number).
    pub identifier: Option<String>,
    /// The server-assigned auth method ID.
    pub auth_method_id: Option<i64>,
}

/// Response from unlinking an auth method via /user/unlinkMethod.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlinkResponse {
    /// Whether the unlink operation succeeded.
    pub success: bool,
    /// Optional message from the server.
    pub message: Option<String>,
}

/// Response from deleting a user via /user/delete or /share/delete.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteUserResponse {
    /// Whether the delete operation succeeded.
    pub success: bool,
    /// Optional message from the server.
    pub message: Option<String>,
}

/// Maximum allowed length for diagnostic message strings returned by WAB.
const MAX_MESSAGE_BYTES: usize = 4096;
/// Maximum allowed length for a Shamir share string.
const MAX_SHARE_BYTES: usize = 65_536;
/// Maximum allowed number of supported/linked methods in a response.
const MAX_METHODS_COUNT: usize = 256;

fn is_valid_hex(s: &str) -> bool {
    !s.is_empty() && s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_hex_exact(s: &str, expected_chars: usize) -> bool {
    s.len() == expected_chars && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_optional_message(msg: Option<&str>) -> Result<(), crate::error::WalletError> {
    if let Some(m) = msg {
        if m.len() > MAX_MESSAGE_BYTES {
            return Err(crate::error::WalletError::Internal(
                "WAB response message exceeds maximum allowed length".to_string(),
            ));
        }
    }
    Ok(())
}

/// Schema validation trait implemented by all WAB server response payloads.
pub trait WabResponse {
    /// Validate semantic and structural invariants on the deserialized response.
    fn validate(&self) -> Result<(), crate::error::WalletError>;
}

impl WabResponse for WABInfo {
    fn validate(&self) -> Result<(), crate::error::WalletError> {
        if let Some(ref name) = self.server_name {
            if name.len() > 256 {
                return Err(crate::error::WalletError::Internal(
                    "WABInfo serverName exceeds maximum length".to_string(),
                ));
            }
        }
        if let Some(ref version) = self.version {
            if version.len() > 128 {
                return Err(crate::error::WalletError::Internal(
                    "WABInfo version exceeds maximum length".to_string(),
                ));
            }
        }
        if let Some(ref methods) = self.supported_methods {
            if methods.len() > MAX_METHODS_COUNT {
                return Err(crate::error::WalletError::Internal(
                    "WABInfo supportedMethods exceeds maximum count".to_string(),
                ));
            }
            for m in methods {
                if m.is_empty() || m.len() > 128 {
                    return Err(crate::error::WalletError::Internal(format!(
                        "WABInfo contains invalid auth method name: {m:?}"
                    )));
                }
            }
        }
        Ok(())
    }
}

impl WabResponse for StartAuthResponse {
    fn validate(&self) -> Result<(), crate::error::WalletError> {
        validate_optional_message(self.message.as_deref())
    }
}

impl WabResponse for CompleteAuthResponse {
    fn validate(&self) -> Result<(), crate::error::WalletError> {
        validate_optional_message(self.message.as_deref())?;
        if self.success {
            let pk = self.presentation_key.as_deref().ok_or_else(|| {
                crate::error::WalletError::Internal(
                    "CompleteAuthResponse marked success=true but missing presentationKey"
                        .to_string(),
                )
            })?;
            if !is_valid_hex_exact(pk, 64) {
                return Err(crate::error::WalletError::Internal(
                    "CompleteAuthResponse presentationKey must be 64 hex characters".to_string(),
                ));
            }
        } else if let Some(ref pk) = self.presentation_key {
            if !pk.is_empty() && !is_valid_hex_exact(pk, 64) {
                return Err(crate::error::WalletError::Internal(
                    "CompleteAuthResponse presentationKey has invalid hex format".to_string(),
                ));
            }
        }
        Ok(())
    }
}

impl WabResponse for FaucetResponse {
    fn validate(&self) -> Result<(), crate::error::WalletError> {
        validate_optional_message(self.message.as_deref())?;
        if self.success == Some(false) {
            return Ok(());
        }
        let txid = self.txid.as_deref().ok_or_else(|| {
            crate::error::WalletError::Internal("FaucetResponse missing txid".to_string())
        })?;
        if !is_valid_hex_exact(txid, 64) {
            return Err(crate::error::WalletError::Internal(
                "FaucetResponse txid must be 64 hex characters".to_string(),
            ));
        }
        let k = self.k.as_deref().ok_or_else(|| {
            crate::error::WalletError::Internal("FaucetResponse missing k".to_string())
        })?;
        if !is_valid_hex(k) || k.len() > 128 {
            return Err(crate::error::WalletError::Internal(
                "FaucetResponse k must be valid hex (<= 64 bytes)".to_string(),
            ));
        }
        let tx = self.tx.as_deref().ok_or_else(|| {
            crate::error::WalletError::Internal("FaucetResponse missing tx".to_string())
        })?;
        if !is_valid_hex(tx) {
            return Err(crate::error::WalletError::Internal(
                "FaucetResponse tx must be non-empty valid hex".to_string(),
            ));
        }
        Ok(())
    }
}

impl WabResponse for ShamirShareResponse {
    fn validate(&self) -> Result<(), crate::error::WalletError> {
        validate_optional_message(self.message.as_deref())?;
        if let Some(ref share) = self.share_b {
            if share.is_empty() || share.len() > MAX_SHARE_BYTES {
                return Err(crate::error::WalletError::Internal(
                    "ShamirShareResponse shareB has invalid length".to_string(),
                ));
            }
        }
        Ok(())
    }
}

impl WabResponse for LinkedMethodsResponse {
    fn validate(&self) -> Result<(), crate::error::WalletError> {
        if let Some(ref methods) = self.methods {
            if methods.len() > MAX_METHODS_COUNT {
                return Err(crate::error::WalletError::Internal(
                    "LinkedMethodsResponse methods exceeds maximum count".to_string(),
                ));
            }
            for m in methods {
                if let Some(ref mt) = m.method_type {
                    if mt.is_empty() || mt.len() > 128 {
                        return Err(crate::error::WalletError::Internal(
                            "LinkedMethod methodType has invalid length".to_string(),
                        ));
                    }
                }
                if let Some(ref id) = m.identifier {
                    if id.len() > 512 {
                        return Err(crate::error::WalletError::Internal(
                            "LinkedMethod identifier exceeds maximum length".to_string(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

impl WabResponse for UnlinkResponse {
    fn validate(&self) -> Result<(), crate::error::WalletError> {
        validate_optional_message(self.message.as_deref())
    }
}

impl WabResponse for DeleteUserResponse {
    fn validate(&self) -> Result<(), crate::error::WalletError> {
        validate_optional_message(self.message.as_deref())
    }
}

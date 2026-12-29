//! Authentication method interactors for WAB client flows.
//!
//! Defines the [`AuthMethodInteractor`] trait and concrete implementations
//! for different authentication methods (Twilio, Persona, DevConsole).

pub mod dev_console;
pub mod persona;
pub mod twilio;

use std::sync::OnceLock;

use crate::error::WalletError;
use crate::wab_client::types::{CompleteAuthResponse, StartAuthResponse, WabResponse};
use crate::wab_client::{build_wab_http_client, read_validated_json, validate_wab_server_url};
use async_trait::async_trait;

pub use dev_console::DevConsoleInteractor;
pub use persona::PersonaIDInteractor;
pub use twilio::TwilioPhoneInteractor;

fn shared_interactor_client() -> Result<&'static reqwest::Client, WalletError> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    match CLIENT.get_or_init(|| build_wab_http_client().map_err(|e| e.to_string())) {
        Ok(c) => Ok(c),
        Err(msg) => Err(WalletError::Internal(msg.clone())),
    }
}

/// Trait for client-side authentication method interactors.
///
/// Each interactor knows how to call the WAB server for a specific
/// authentication method's start and complete flows. The only difference
/// between interactors is the `method_type` string; the HTTP logic is shared.
#[async_trait]
pub trait AuthMethodInteractor: Send + Sync {
    /// Returns the WAB method type string (e.g. "TwilioPhone", "PersonaID", "DevConsole").
    fn method_type(&self) -> &str;

    /// Starts an auth flow by POSTing to the WAB server's /auth/start endpoint.
    async fn start_auth(
        &self,
        server_url: &str,
        presentation_key: &str,
        payload: serde_json::Value,
    ) -> Result<StartAuthResponse, WalletError>;

    /// Completes an auth flow by POSTing to the WAB server's /auth/complete endpoint.
    async fn complete_auth(
        &self,
        server_url: &str,
        presentation_key: &str,
        payload: serde_json::Value,
    ) -> Result<CompleteAuthResponse, WalletError>;
}

/// Shared HTTP helper for auth interactors.
///
/// Validates `server_url` (HTTPS for remote hosts, HTTP only for loopback),
/// POSTs to `{server_url}{path}` using a shared timeout-configured HTTP client,
/// bounds the response body size, checks HTTP status, and validates the
/// deserialized response schema.
pub(crate) async fn post_auth_request<T>(
    server_url: &str,
    path: &str,
    method_type: &str,
    presentation_key: &str,
    payload: &serde_json::Value,
) -> Result<T, WalletError>
where
    T: serde::de::DeserializeOwned + WabResponse,
{
    let base = validate_wab_server_url(server_url)?;
    let url = format!("{base}{path}");
    let body = serde_json::json!({
        "methodType": method_type,
        "presentationKey": presentation_key,
        "payload": payload,
    });

    let client = shared_interactor_client()?;
    let response = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| WalletError::Internal(format!("HTTP request to {url} failed: {e}")))?;

    read_validated_json(response, &url).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_twilio_method_type() {
        let interactor = TwilioPhoneInteractor;
        assert_eq!(interactor.method_type(), "TwilioPhone");
    }

    #[test]
    fn test_persona_method_type() {
        let interactor = PersonaIDInteractor;
        assert_eq!(interactor.method_type(), "PersonaID");
    }

    #[test]
    fn test_dev_console_method_type() {
        let interactor = DevConsoleInteractor;
        assert_eq!(interactor.method_type(), "DevConsole");
    }
}

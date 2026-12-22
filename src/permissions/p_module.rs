//! P-Module delegation trait for BRC-98/99 patterns.
//!
//! Defines the `PermissionsModule` trait that allows external modules to
//! intercept and transform wallet requests/responses for protocols, baskets,
//! or labels using the `p <scheme_id> [rest...]` naming convention.

use async_trait::async_trait;

use super::types::{PermissionRequest, PermissionResponse};
use crate::WalletError;

/// A permissions module handles request/response transformation for a specific
/// P-protocol, P-basket, or P-label scheme under BRC-98/99.
///
/// Modules are registered by scheme ID in the `WalletPermissionsManager` and
/// are invoked when a protocol, basket, or label name starts with the `"p "`
/// prefix.
#[async_trait]
pub trait PermissionsModule: Send + Sync {
    /// Called when a permission request uses the `"p "` prefix scheme.
    ///
    /// The module can check permissions, modify arguments, or reject the
    /// request by returning `PermissionResponse::Deny` or an error.
    async fn on_request(
        &self,
        request: &PermissionRequest,
        originator: &str,
    ) -> Result<PermissionResponse, WalletError>;

    /// Called after the inner wallet returns a result, allowing transformation.
    ///
    /// The module can modify, filter, or enrich the response before it is
    /// returned to the caller.
    async fn on_response(
        &self,
        request: &PermissionRequest,
        result: serde_json::Value,
        originator: &str,
    ) -> Result<serde_json::Value, WalletError>;
}

/// Check if a protocol, basket, or label name is in the reserved `"p "` P-module
/// namespace.
pub fn is_p_module_name(name: &str) -> bool {
    name.starts_with("p ")
}

/// Detect if a protocol, basket, or label name uses the P-module scheme and
/// extract the scheme identifier (the first whitespace-delimited token after
/// the `"p "` prefix).
///
/// Returns `None` if `name` does not start with `"p "` or contains no scheme
/// token after `"p "`.
///
/// # Examples
///
/// ```
/// use bsv_wallet_toolbox::permissions::p_module::detect_p_module_scheme;
///
/// assert_eq!(detect_p_module_scheme("p custom-scheme"), Some("custom-scheme"));
/// assert_eq!(detect_p_module_scheme("p btms rest"), Some("btms"));
/// assert_eq!(detect_p_module_scheme("p   btms   mint"), Some("btms"));
/// assert_eq!(detect_p_module_scheme("normal-protocol"), None);
/// assert_eq!(detect_p_module_scheme("p"), None);
/// assert_eq!(detect_p_module_scheme("p "), None);
/// ```
pub fn detect_p_module_scheme(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("p ")?;
    rest.split_whitespace().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_p_module_scheme() {
        assert_eq!(
            detect_p_module_scheme("p custom-scheme"),
            Some("custom-scheme")
        );
        assert_eq!(detect_p_module_scheme("p btms"), Some("btms"));
        assert_eq!(detect_p_module_scheme("p btms mint"), Some("btms"));
        assert_eq!(detect_p_module_scheme("p   btms   mint"), Some("btms"));
        assert_eq!(detect_p_module_scheme("normal"), None);
        assert_eq!(detect_p_module_scheme("p"), None);
        assert_eq!(detect_p_module_scheme("p "), None);
        assert_eq!(detect_p_module_scheme("p   "), None);
        assert_eq!(detect_p_module_scheme("protocol"), None);
        assert_eq!(detect_p_module_scheme(""), None);
    }

    #[test]
    fn test_is_p_module_name() {
        assert!(is_p_module_name("p btms"));
        assert!(is_p_module_name("p btms mint"));
        assert!(is_p_module_name("p "));
        assert!(!is_p_module_name("p"));
        assert!(!is_p_module_name("protocol"));
        assert!(!is_p_module_name(""));
    }
}

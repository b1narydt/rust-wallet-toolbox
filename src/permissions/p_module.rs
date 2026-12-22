//! P-Module delegation trait for BRC-98/99 patterns.
//!
//! Defines the `PermissionsModule` trait that allows external modules to
//! intercept and transform wallet requests/responses for protocols, baskets,
//! or labels using the `p <scheme_id> [rest...]` naming convention.

use std::collections::HashMap;
use std::sync::Arc;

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
    /// BRC-263 capability flags the module advertises through `getVersion`, as
    /// indexes from the BRC-263 §5 registry (currently 0..=3).
    ///
    /// Returns `None` when the module does not explicitly declare flags (in
    /// which case `legacy_capabilities`, if present, decides which registered
    /// flags are advertised).
    fn brc263_flags(&self) -> Option<&[u8]> {
        None
    }

    /// Legacy BRC-205 capability attributes for BRC-263 compatibility.
    ///
    /// A module without `brc263_flags` advertises the registered BRC-263 flag
    /// for each matching BRC-205 attribute it carries here. A module with
    /// `brc263_flags` advertises a flag only while `legacy_capabilities` (if
    /// `Some`) also carries its corresponding attribute.
    fn legacy_capabilities(&self) -> Option<&HashMap<String, String>> {
        None
    }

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

    /// Optional unified TS 2.15.1-compatible `handleRequest` hook allowing a
    /// module to inspect/transform a request envelope (`method`, `args`,
    /// `originator`) or short-circuit with a custom JSON response.
    ///
    /// Returning `Ok(None)` (the default) falls through to the standard
    /// `on_request` / inner-wallet / `on_response` lifecycle.
    async fn handle_request(
        &self,
        _method: &str,
        _request: &PermissionRequest,
        _args: &serde_json::Value,
        _originator: &str,
    ) -> Result<Option<serde_json::Value>, WalletError> {
        Ok(None)
    }
}

const BRC263_MAX_SEMVER_BYTES: usize = 8;
const BRC263_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BRC100_MIN_VERSION_BYTES: usize = 7;
const BRC100_MAX_VERSION_BYTES: usize = 30;

/// BRC-263 §5 registry: assigned flag indexes and the BRC-205 attributes they
/// replace.
const BRC263_REGISTRY: &[(u8, &str, &str)] = &[
    (0, "brc207-color", "4"),
    (1, "brc207-color-attested", "1"),
    (2, "brc175-offline", "2"),
    (3, "brc177-nosend", "2"),
];

fn parse_brc263_version(version: &str) -> Option<(&str, &str)> {
    if version.len() < BRC100_MIN_VERSION_BYTES || version.len() > BRC100_MAX_VERSION_BYTES {
        return None;
    }
    let (base, existing) = match version.split_once('~') {
        Some((b, flags)) => {
            if flags.is_empty()
                || !flags
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            {
                return None;
            }
            (b, flags)
        }
        None => (version, ""),
    };
    let (vendor, semver) = base.split_once('-')?;
    if vendor.is_empty()
        || vendor.len() > 12
        || !vendor
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return None;
    }
    if semver.len() > BRC263_MAX_SEMVER_BYTES {
        return None;
    }
    let mut parts = semver.split('.');
    for _ in 0..3 {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
    }
    if parts.next().is_some() {
        return None;
    }
    Some((base, existing))
}

fn registry_attribute(index: u8) -> Option<(&'static str, &'static str)> {
    BRC263_REGISTRY
        .iter()
        .find(|(idx, _, _)| *idx == index)
        .map(|(_, k, v)| (*k, *v))
}

fn carries_attribute(capabilities: &HashMap<String, String>, index: u8) -> bool {
    registry_attribute(index)
        .is_some_and(|(k, v)| capabilities.get(k).map(String::as_str) == Some(v))
}

fn module_brc263_flags(module: &dyn PermissionsModule) -> Vec<u8> {
    let capabilities = module.legacy_capabilities();
    let declared: Vec<u8> = match module.brc263_flags() {
        Some(flags) => flags.to_vec(),
        None if capabilities.is_some() => BRC263_REGISTRY.iter().map(|(i, _, _)| *i).collect(),
        None => Vec::new(),
    };
    declared
        .into_iter()
        .filter(|&index| {
            registry_attribute(index).is_some()
                && capabilities.is_none_or(|caps| carries_attribute(caps, index))
        })
        .collect()
}

/// Sets the BRC-263 capability flags of `modules` in a wallet version string:
/// `vendor-major.minor.patch~flags`.
///
/// Each registered flag (BRC-263 §5, indexes 0..=3) is one bit; six bits make
/// one base64url character, least significant bit first. Registered flags the
/// underlying string already sets are kept; unregistered flags it sets are
/// cleared (§4.3). The result is always normalised: no trailing `A` characters,
/// and no `~` when no flag is set (§4.4, §4.5). A string outside BRC-100's
/// 7-30 bytes, or one that is not in the BRC-263 format (a legacy string), is
/// returned unchanged.
pub fn with_brc263_flags(
    version: &str,
    modules: &HashMap<String, Arc<dyn PermissionsModule>>,
) -> String {
    let Some((base, existing)) = parse_brc263_version(version) else {
        return version.to_string();
    };
    let mut mask: u8 = 0;
    let existing_bytes = existing.as_bytes();
    for &(index, _, _) in BRC263_REGISTRY {
        let char_idx = usize::from(index / 6);
        if let Some(&ch) = existing_bytes.get(char_idx) {
            if let Some(digit) = BRC263_ALPHABET.iter().position(|&c| c == ch) {
                if digit > 0 && ((digit >> (index % 6)) & 1) != 0 {
                    mask |= 1 << index;
                }
            }
        }
    }
    for module in modules.values() {
        for index in module_brc263_flags(module.as_ref()) {
            mask |= 1 << index;
        }
    }
    if mask == 0 {
        base.to_string()
    } else {
        format!("{base}~{}", BRC263_ALPHABET[usize::from(mask)] as char)
    }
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

//! Wallet-toolbox-specific validation helpers.
//!
//! Most argument validation uses `bsv::wallet::validation::validate_*` functions
//! directly from the bsv-sdk. This file only adds validation helpers that are
//! specific to the wallet-toolbox layer and not present in the SDK.

use crate::error::WalletError;

/// Validates and canonicalizes an optional BRC-100 `originator` string.
///
/// Matches TS `wallet-toolbox` `validateOriginator` (`validationHelpers.ts`):
/// - Trims surrounding whitespace and lowercases ASCII characters.
/// - Must be `1..=250` bytes.
/// - Rejects schemes (`https://`), paths (`/`), query (`?`), fragments (`#`),
///   userinfo (`@`), and internal whitespace.
/// - Allows an optional `:port` suffix where port is 1..=5 ASCII digits (`<= 65535`).
/// - Hostname must be `1..=250` bytes composed of `.`-separated DNS labels, each
///   `1..=63` bytes matching `^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`.
pub fn canonical_originator(originator: Option<&str>) -> Result<Option<String>, WalletError> {
    let Some(raw) = originator else {
        return Ok(None);
    };

    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err(WalletError::InvalidParameter {
            parameter: "originator".to_string(),
            must_be: "a non-empty domain name under 250 bytes".to_string(),
        });
    }
    if s.len() > 250 {
        return Err(WalletError::InvalidParameter {
            parameter: "originator".to_string(),
            must_be: "no more than 250 characters".to_string(),
        });
    }

    // Reject schemes, paths, queries, fragments, userinfo, or whitespace.
    if s.contains("://")
        || s.contains('/')
        || s.contains('?')
        || s.contains('#')
        || s.contains('@')
        || s.chars().any(char::is_whitespace)
    {
        return Err(WalletError::InvalidParameter {
            parameter: "originator".to_string(),
            must_be: "a valid domain name without scheme, path, query, or whitespace".to_string(),
        });
    }

    // Split optional `:port` (at most one colon).
    let (host, port_opt) = match s.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err(WalletError::InvalidParameter {
                    parameter: "originator".to_string(),
                    must_be: "a valid hostname with at most one optional :port".to_string(),
                });
            }
            (h, Some(p))
        }
        None => (s.as_str(), None),
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.len() > 5
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.parse::<u16>().is_err()
        {
            return Err(WalletError::InvalidParameter {
                parameter: "originator".to_string(),
                must_be: "a valid port number between 0 and 65535".to_string(),
            });
        }
    }

    if host.is_empty() || host.len() > 250 {
        return Err(WalletError::InvalidParameter {
            parameter: "originator".to_string(),
            must_be: "a valid hostname between 1 and 250 bytes".to_string(),
        });
    }

    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(WalletError::InvalidParameter {
                parameter: "originator".to_string(),
                must_be: "a valid hostname with labels between 1 and 63 characters".to_string(),
            });
        }
        let bytes = label.as_bytes();
        let valid_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        let valid_mid = |b: u8| valid_edge(b) || b == b'-';
        if !valid_edge(bytes[0])
            || !valid_edge(bytes[bytes.len() - 1])
            || !bytes.iter().all(|&b| valid_mid(b))
        {
            return Err(WalletError::InvalidParameter {
                parameter: "originator".to_string(),
                must_be: "a valid DNS hostname (alphanumeric labels with internal hyphens)"
                    .to_string(),
            });
        }
    }

    Ok(Some(s))
}

/// Validates the `originator` parameter for wallet interface methods.
///
/// Returns `Ok(())` if `originator` is `None` (optional parameter), or if the
/// value satisfies BRC-100 FQDN (+ optional `:port`) rules.
pub fn validate_originator(originator: Option<&str>) -> Result<(), WalletError> {
    canonical_originator(originator).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_originator_none_is_ok() {
        assert!(validate_originator(None).is_ok());
    }

    #[test]
    fn test_validate_originator_valid() {
        assert!(validate_originator(Some("my-app")).is_ok());
        assert!(validate_originator(Some("example.com")).is_ok());
        assert!(validate_originator(Some("sub.example.com:8080")).is_ok());
        assert!(validate_originator(Some("Example.COM:443")).is_ok());
    }

    #[test]
    fn test_validate_originator_empty_rejected() {
        assert!(validate_originator(Some("")).is_err());
        assert!(validate_originator(Some("   ")).is_err());
    }

    #[test]
    fn test_validate_originator_too_long_rejected() {
        // Valid labels exceeding 250 total chars
        let long = format!(
            "{}.{}.{}.{}.{}",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60),
            "e".repeat(10)
        );
        assert!(long.len() > 250);
        assert!(validate_originator(Some(&long)).is_err());
    }

    #[test]
    fn test_validate_originator_250_chars_ok() {
        // 60 + 1 + 60 + 1 + 60 + 1 + 60 + 1 + 6 = 250 bytes, all valid DNS labels <= 63
        let exact = format!(
            "{}.{}.{}.{}.abcdef",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60)
        );
        assert_eq!(exact.len(), 250);
        assert!(validate_originator(Some(&exact)).is_ok());
    }

    #[test]
    fn test_validate_originator_rejects_malformed() {
        assert!(validate_originator(Some("https://example.com")).is_err());
        assert!(validate_originator(Some("example.com/path")).is_err());
        assert!(validate_originator(Some("example.com?q=1")).is_err());
        assert!(validate_originator(Some("example.com#frag")).is_err());
        assert!(validate_originator(Some("user@example.com")).is_err());
        assert!(validate_originator(Some("example.com:99999")).is_err());
        assert!(validate_originator(Some("-bad.example.com")).is_err());
        assert!(validate_originator(Some("bad-.example.com")).is_err());
        assert!(validate_originator(Some("a..b.com")).is_err());
        assert!(validate_originator(Some(&"a".repeat(64))).is_err());
    }
}

//! Strict BRC-73 originator validation and normalization utilities.
//!
//! Mirrors TypeScript `WalletPermissionsManager.prepareOriginator` and
//! `normalizeOriginator`:
//! - Rejects schemes (`http://`, `https://`, etc.), userinfo (`user@`),
//!   paths (`/`), queries (`?`), fragments (`#`), whitespace, backslashes,
//!   control characters, and raw IPv4/IPv6 addresses.
//! - Accepts `localhost` or valid DNS hostnames (LDH labels, `<= 250` bytes
//!   total) with an optional `:port` (`1..=65535`).
//! - Normalizes valid originators to the canonical lowercase, portless
//!   hostname so port rotation cannot bypass spend limits or admin checks.

use bsv::wallet::error::WalletError;

/// Maximum originator string length per BRC-73 (`OriginatorDomainNameStringUnder250Bytes`).
pub const MAX_ORIGINATOR_BYTES: usize = 250;

/// Validated and canonicalized originator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedOriginator {
    /// Canonical lowercase hostname with any optional port stripped.
    pub canonical: String,
    /// Optional validated port (`1..=65535`).
    pub port: Option<u16>,
}

/// Strictly validate and canonicalize an originator string per BRC-73.
///
/// Rejects empty strings, whitespace, URL schemes, userinfo (`@`), paths (`/`),
/// queries (`?`), fragments (`#`), backslashes, brackets, non-ASCII/control
/// characters, IPv4/IPv6 addresses, and malformed DNS labels or ports.
pub fn prepare_originator(originator: &str) -> Result<PreparedOriginator, WalletError> {
    if originator.is_empty() {
        return Err(WalletError::InvalidParameter(
            "originator must not be empty".to_string(),
        ));
    }
    if originator.len() > MAX_ORIGINATOR_BYTES {
        return Err(WalletError::InvalidParameter(format!(
            "originator exceeds maximum length of {MAX_ORIGINATOR_BYTES} bytes"
        )));
    }

    // Reject any whitespace, control chars, schemes, userinfo, paths, queries,
    // fragments, backslashes, brackets, or non-ASCII bytes.
    if originator.bytes().any(|b| {
        b <= 0x20
            || b >= 0x7f
            || matches!(
                b,
                b'/' | b'\\' | b'@' | b'?' | b'#' | b'[' | b']' | b'%' | b',' | b';'
            )
    }) {
        return Err(WalletError::InvalidParameter(format!(
            "invalid originator format: {originator:?}"
        )));
    }

    // Split optional `:port` (at most one colon is permitted; rejects IPv6 and schemes).
    let (host_part, port) = match originator.split_once(':') {
        Some((host, port_str)) => {
            if port_str.contains(':') || port_str.is_empty() || port_str.len() > 5 {
                return Err(WalletError::InvalidParameter(format!(
                    "invalid port in originator: {originator:?}"
                )));
            }
            if !port_str.bytes().all(|b| b.is_ascii_digit()) || port_str.starts_with('0') {
                return Err(WalletError::InvalidParameter(format!(
                    "invalid port in originator: {originator:?}"
                )));
            }
            let parsed: u16 = port_str.parse().map_err(|_| {
                WalletError::InvalidParameter(format!("invalid port in originator: {originator:?}"))
            })?;
            if parsed == 0 {
                return Err(WalletError::InvalidParameter(format!(
                    "port must be in 1..=65535: {originator:?}"
                )));
            }
            (host, Some(parsed))
        }
        None => (originator, None),
    };

    let host = host_part.to_ascii_lowercase();
    validate_hostname(&host)?;

    Ok(PreparedOriginator {
        canonical: host,
        port,
    })
}

/// Validate that a lowercased hostname is `localhost` or a valid multi-label DNS
/// FQDN (not an IPv4 literal).
fn validate_hostname(host: &str) -> Result<(), WalletError> {
    if host.is_empty() || host.len() > 253 {
        return Err(WalletError::InvalidParameter(
            "originator hostname is empty or too long".to_string(),
        ));
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(WalletError::InvalidParameter(format!(
            "invalid dots in originator hostname: {host:?}"
        )));
    }

    if host == "localhost" {
        return Ok(());
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(WalletError::InvalidParameter(format!(
            "originator must be a valid domain name or localhost: {host:?}"
        )));
    }

    // Reject IPv4 literals and all-numeric TLDs per RFC 1123 / WHATWG / BRC-73.
    let tld = labels.last().copied().unwrap_or("");
    if tld.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WalletError::InvalidParameter(format!(
            "originator must not be an IP address or have a numeric TLD: {host:?}"
        )));
    }

    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(WalletError::InvalidParameter(format!(
                "invalid DNS label length in originator: {host:?}"
            )));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(WalletError::InvalidParameter(format!(
                "DNS label must start and end with alphanumeric character: {host:?}"
            )));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(WalletError::InvalidParameter(format!(
                "invalid character in DNS label: {host:?}"
            )));
        }
    }

    Ok(())
}

/// Normalize an originator string to its canonical lowercase, portless hostname.
///
/// Returns an empty string if the originator fails strict BRC-73 validation
/// (fail-closed: never falls back to raw unvalidated input).
pub fn normalize_originator(originator: &str) -> String {
    match prepare_originator(originator) {
        Ok(prepared) => prepared.canonical,
        Err(_) => String::new(),
    }
}

/// Generate validated tag-lookup values for an originator.
///
/// Returns an empty vector if the originator is invalid. For a valid originator,
/// returns the canonical portless hostname first (and `hostname:port` if a port
/// was present, for backwards compatibility with legacy port-tagged tokens).
#[must_use]
pub fn build_originator_lookup_values(originator: &str) -> Vec<String> {
    let Ok(prepared) = prepare_originator(originator) else {
        return Vec::new();
    };
    let mut values = vec![prepared.canonical.clone()];
    if let Some(port) = prepared.port {
        let with_port = format!("{}:{port}", prepared.canonical);
        if !values.contains(&with_port) {
            values.push(with_port);
        }
    }
    values
}

/// Compare two originator strings after strict BRC-73 validation and normalization.
///
/// Always returns `false` if either input is empty or invalid (fail-closed).
#[must_use]
pub fn is_admin_originator(originator: &str, admin_originator: &str) -> bool {
    let (Ok(norm_orig), Ok(norm_admin)) = (
        prepare_originator(originator),
        prepare_originator(admin_originator),
    ) else {
        return false;
    };
    norm_orig.canonical == norm_admin.canonical
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_originator_strips_ports() {
        assert_eq!(normalize_originator("example.com:443"), "example.com");
        assert_eq!(normalize_originator("example.com:80"), "example.com");
        assert_eq!(normalize_originator("example.com:8080"), "example.com");
        assert_eq!(normalize_originator("localhost:3000"), "localhost");
    }

    #[test]
    fn test_normalize_originator_lowercases() {
        assert_eq!(normalize_originator("EXAMPLE.COM"), "example.com");
        assert_eq!(normalize_originator("MyDomain.Org:9090"), "mydomain.org");
        assert_eq!(normalize_originator("LOCALHOST"), "localhost");
    }

    #[test]
    fn test_normalize_originator_rejects_malformed_and_spoofed_inputs() {
        let invalid = [
            "",
            "  ",
            " example.com ",
            "https://example.com",
            "http://example.com:80",
            "https://admin.example.com:443",
            "evil.com@admin.example.com/foo",
            "evil.com@admin.example.com",
            "admin.example.com/path",
            "admin.example.com?query=1",
            "admin.example.com#frag",
            "127.0.0.1",
            "127.0.0.1:8080",
            "[::1]",
            "::1",
            "singlelabel",
            ".example.com",
            "example.com.",
            "a..b.com",
            "-bad.example.com",
            "bad-.example.com",
            "example.com:0",
            "example.com:080",
            "example.com:65536",
            "example.com:",
            "example.com:abc",
        ];
        for input in invalid {
            assert!(
                prepare_originator(input).is_err(),
                "expected prepare_originator({input:?}) to fail"
            );
            assert_eq!(
                normalize_originator(input),
                "",
                "expected normalize_originator({input:?}) to fail closed"
            );
        }
    }

    #[test]
    fn test_is_admin_originator() {
        assert!(is_admin_originator("example.com", "example.com"));
        assert!(is_admin_originator("EXAMPLE.COM", "example.com"));
        assert!(is_admin_originator("example.com:443", "example.com"));
        assert!(!is_admin_originator("other.com", "example.com"));
        assert!(!is_admin_originator("", "example.com"));
        // Spoofing attempts MUST be rejected
        assert!(!is_admin_originator(
            "evil.com@example.com/foo",
            "example.com"
        ));
        assert!(!is_admin_originator("https://example.com", "example.com"));
        assert!(!is_admin_originator("example.com/admin", "example.com"));
        assert!(!is_admin_originator("example.com?x=1", "example.com"));
        assert!(!is_admin_originator(" example.com ", "example.com"));
    }

    #[test]
    fn test_build_originator_lookup_values() {
        let values = build_originator_lookup_values("EXAMPLE.COM:8080");
        assert_eq!(values, vec!["example.com", "example.com:8080"]);

        let plain = build_originator_lookup_values("EXAMPLE.COM");
        assert_eq!(plain, vec!["example.com"]);

        assert!(build_originator_lookup_values("").is_empty());
        assert!(build_originator_lookup_values("evil.com@example.com").is_empty());
    }
}

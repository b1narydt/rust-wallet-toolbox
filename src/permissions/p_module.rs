//! P-Module delegation trait and BRC-205 capability advertisement.
//!
//! Defines the [`PermissionsModule`] trait and supporting request/response types
//! matching the TypeScript `@bsv/wallet-toolbox-client` (2.15.1) BRC-98/99/111
//! permission module contract, plus [`with_brc205_capabilities`] for BRC-205
//! `getVersion` capability attributes.
//!
//! Note: Rust has no built-in `brc177-nosend` module, so `getVersion` omits
//! `brc177-nosend=2` compared to the TypeScript `WalletPermissionsManager`
//! unless a caller registers such a module.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bsv::transaction::Transaction;
use bsv::wallet::error::WalletError as SdkWalletError;
use bsv::wallet::interfaces::{
    CreateActionArgs, CreateActionResult, CreateHmacArgs, CreateHmacResult, CreateSignatureArgs,
    CreateSignatureResult, DecryptArgs, DecryptResult, EncryptArgs, EncryptResult,
    GetPublicKeyArgs, GetPublicKeyResult, InternalizeActionArgs, InternalizeActionResult,
    ListActionsArgs, ListActionsResult, ListOutputsArgs, ListOutputsResult, RelinquishOutputArgs,
    RelinquishOutputResult, SignActionArgs, SignActionResult, VerifyHmacArgs, VerifyHmacResult,
    VerifySignatureArgs, VerifySignatureResult,
};

/// The action a `signAction` hook call signs (BRC-98/99/111).
#[derive(Clone, Debug)]
pub struct PermissionsModuleAction {
    /// Action reference returned by `createAction`.
    pub reference: Vec<u8>,
    /// The signable transaction as `createAction` returned it.
    pub transaction: Transaction,
    /// True when the signed transaction is not broadcast.
    pub no_send: bool,
    /// The `createAction` arguments as the permission modules returned them,
    /// before P-basket metadata encryption.
    pub create_args: Option<CreateActionArgs>,
}

/// Strongly-typed BRC-100 method arguments routed to a [`PermissionsModule`].
#[derive(Clone, Debug)]
pub enum PermissionsModuleArgs {
    /// Arguments for `createAction`.
    CreateAction(CreateActionArgs),
    /// Arguments for `signAction`.
    SignAction(SignActionArgs),
    /// Arguments for `listActions`.
    ListActions(ListActionsArgs),
    /// Arguments for `internalizeAction`.
    InternalizeAction(InternalizeActionArgs),
    /// Arguments for `listOutputs`.
    ListOutputs(ListOutputsArgs),
    /// Arguments for `relinquishOutput`.
    RelinquishOutput(RelinquishOutputArgs),
    /// Arguments for `getPublicKey`.
    GetPublicKey(GetPublicKeyArgs),
    /// Arguments for `encrypt`.
    Encrypt(EncryptArgs),
    /// Arguments for `decrypt`.
    Decrypt(DecryptArgs),
    /// Arguments for `createHmac`.
    CreateHmac(CreateHmacArgs),
    /// Arguments for `verifyHmac`.
    VerifyHmac(VerifyHmacArgs),
    /// Arguments for `createSignature`.
    CreateSignature(CreateSignatureArgs),
    /// Arguments for `verifySignature`.
    VerifySignature(VerifySignatureArgs),
}

impl PermissionsModuleArgs {
    /// Returns the BRC-100 camelCase method name corresponding to this variant.
    pub fn method(&self) -> &'static str {
        match self {
            Self::CreateAction(_) => "createAction",
            Self::SignAction(_) => "signAction",
            Self::ListActions(_) => "listActions",
            Self::InternalizeAction(_) => "internalizeAction",
            Self::ListOutputs(_) => "listOutputs",
            Self::RelinquishOutput(_) => "relinquishOutput",
            Self::GetPublicKey(_) => "getPublicKey",
            Self::Encrypt(_) => "encrypt",
            Self::Decrypt(_) => "decrypt",
            Self::CreateHmac(_) => "createHmac",
            Self::VerifyHmac(_) => "verifyHmac",
            Self::CreateSignature(_) => "createSignature",
            Self::VerifySignature(_) => "verifySignature",
        }
    }
}

/// Strongly-typed BRC-100 method results returned by a [`PermissionsModule`]
/// or the underlying wallet.
#[derive(Clone, Debug)]
pub enum PermissionsModuleResult {
    /// Result of `createAction`.
    CreateAction(CreateActionResult),
    /// Result of `signAction`.
    SignAction(SignActionResult),
    /// Result of `listActions`.
    ListActions(ListActionsResult),
    /// Result of `internalizeAction`.
    InternalizeAction(InternalizeActionResult),
    /// Result of `listOutputs`.
    ListOutputs(ListOutputsResult),
    /// Result of `relinquishOutput`.
    RelinquishOutput(RelinquishOutputResult),
    /// Result of `getPublicKey`.
    GetPublicKey(GetPublicKeyResult),
    /// Result of `encrypt`.
    Encrypt(EncryptResult),
    /// Result of `decrypt`.
    Decrypt(DecryptResult),
    /// Result of `createHmac`.
    CreateHmac(CreateHmacResult),
    /// Result of `verifyHmac`.
    VerifyHmac(VerifyHmacResult),
    /// Result of `createSignature`.
    CreateSignature(CreateSignatureResult),
    /// Result of `verifySignature`.
    VerifySignature(VerifySignatureResult),
}

/// A wallet request routed to a BRC-98/99/111 permission module.
#[derive(Clone, Debug)]
pub struct PermissionsModuleRequest {
    /// BRC-100 camelCase method name (e.g. `"encrypt"`, `"listOutputs"`).
    pub method: String,
    /// Method arguments.
    pub args: PermissionsModuleArgs,
    /// Originator of the wallet request.
    pub originator: String,
    /// Set only for `signAction` hook calls.
    pub action: Option<PermissionsModuleAction>,
}

/// Context passed to [`PermissionsModule::on_response`].
#[derive(Clone, Debug)]
pub struct PermissionsModuleResponseContext {
    /// BRC-100 camelCase method name.
    pub method: String,
    /// Originator of the wallet request.
    pub originator: String,
    /// Set only for `signAction` hook calls.
    pub action: Option<PermissionsModuleAction>,
}

pub(crate) type NextFuture =
    Pin<Box<dyn Future<Output = Result<PermissionsModuleResult, SdkWalletError>> + Send + 'static>>;
pub(crate) type NextFn = Box<dyn FnOnce(PermissionsModuleArgs) -> NextFuture + Send + 'static>;

/// Invokes the underlying BRC-100 method once with module-transformed arguments.
///
/// A semantic module may omit calling [`call`](Self::call) and return its own
/// conforming result directly. Calling [`call`](Self::call) more than once
/// returns an error.
pub struct PermissionsModuleNext {
    scheme_id: String,
    slot: Arc<Mutex<Option<NextFn>>>,
}

impl PermissionsModuleNext {
    pub(crate) fn from_slot(scheme_id: String, slot: Arc<Mutex<Option<NextFn>>>) -> Self {
        Self { scheme_id, slot }
    }

    /// Invoke the underlying BRC-100 method once with `args`.
    pub async fn call(
        &self,
        args: PermissionsModuleArgs,
    ) -> Result<PermissionsModuleResult, SdkWalletError> {
        let f = self.slot.lock().unwrap().take().ok_or_else(|| {
            SdkWalletError::InvalidParameter(format!(
                "P-module p {} called its underlying wallet operation more than once",
                self.scheme_id
            ))
        })?;
        f(args).await
    }
}

/// A permissions module handles request/response execution or transformation
/// for a specific P-protocol, P-basket, or P-label scheme under BRC-98/99/111.
///
/// Modules are registered by scheme ID in [`super::WalletPermissionsManager`].
#[async_trait]
pub trait PermissionsModule: Send + Sync {
    /// BRC-205 capability attributes advertised through `get_version`.
    ///
    /// Keys must match `^[a-z][a-z0-9-]*$` (1–64 bytes); values must be 1–256
    /// bytes of RFC 3986 unreserved characters or uppercase percent-encodings
    /// (`%XX`). Invalid entries are omitted by [`with_brc205_capabilities`].
    fn capabilities(&self) -> HashMap<String, String> {
        HashMap::new()
    }

    /// Optionally owns the complete execution of a delegated single-scheme
    /// P-module request (`listOutputs`, `relinquishOutput`, `getPublicKey`,
    /// `encrypt`, `decrypt`, `createHmac`, `verifyHmac`, `createSignature`,
    /// `verifySignature`).
    ///
    /// Return `Ok(None)` (the default) to fall back to the
    /// [`on_request`](Self::on_request) -> inner wallet ->
    /// [`on_response`](Self::on_response) pipeline.
    ///
    /// Return `Ok(Some(result))` or `Err(err)` to own the call completely;
    /// `on_request` and `on_response` are then not invoked for that call.
    async fn handle_request(
        &self,
        _req: &PermissionsModuleRequest,
        _next: PermissionsModuleNext,
    ) -> Result<Option<PermissionsModuleResult>, SdkWalletError> {
        Ok(None)
    }

    /// Transforms request arguments before they are passed to the inner wallet.
    async fn on_request(
        &self,
        req: PermissionsModuleRequest,
    ) -> Result<PermissionsModuleArgs, SdkWalletError>;

    /// Transforms the response from the inner wallet before returning to the caller.
    async fn on_response(
        &self,
        res: PermissionsModuleResult,
        context: PermissionsModuleResponseContext,
    ) -> Result<PermissionsModuleResult, SdkWalletError>;
}

/// Extract the raw scheme token from a string known to start with `"p "`.
///
/// Matches TypeScript `name.split(" ")[1]`: returns `""` for `"p "` or `"p  x"`.
pub(crate) fn extract_p_scheme(name: &str) -> &str {
    debug_assert!(name.starts_with("p "));
    name[2..].split(' ').next().unwrap_or("")
}

/// Detect if a protocol or basket name uses the P-module scheme.
///
/// If the name starts with `"p "` followed by a non-empty scheme token (the
/// first space-delimited word after `"p "`), returns `Some(scheme_id)`.
/// Otherwise returns `None`.
///
/// # Examples
///
/// ```
/// use bsv_wallet_toolbox::permissions::p_module::detect_p_module_scheme;
///
/// assert_eq!(detect_p_module_scheme("p custom-scheme"), Some("custom-scheme"));
/// assert_eq!(detect_p_module_scheme("p btms rest"), Some("btms"));
/// assert_eq!(detect_p_module_scheme("normal-protocol"), None);
/// assert_eq!(detect_p_module_scheme("p"), None);
/// assert_eq!(detect_p_module_scheme("p "), None);
/// assert_eq!(detect_p_module_scheme("p  rest"), None);
/// ```
pub fn detect_p_module_scheme(name: &str) -> Option<&str> {
    if !name.starts_with("p ") {
        return None;
    }
    let scheme = extract_p_scheme(name);
    if scheme.is_empty() {
        None
    } else {
        Some(scheme)
    }
}

const BRC205_MAX_KEY_BYTES: usize = 64;
const BRC205_MAX_VALUE_BYTES: usize = 256;
const BRC205_MAX_ATTRIBUTES: usize = 24;
const BRC205_MAX_BYTES: usize = 2048;

fn is_valid_brc205_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > BRC205_MAX_KEY_BYTES {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_brc205_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > BRC205_MAX_VALUE_BYTES {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-') {
            i += 1;
        } else if b == b'%' {
            if i + 2 >= bytes.len() {
                return false;
            }
            let h1 = bytes[i + 1];
            let h2 = bytes[i + 2];
            let is_upper_hex = |c: u8| c.is_ascii_digit() || (b'A'..=b'F').contains(&c);
            if !is_upper_hex(h1) || !is_upper_hex(h2) {
                return false;
            }
            i += 3;
        } else {
            return false;
        }
    }
    true
}

/// Locale-independent UTF-16 code-unit ordering matching TypeScript `compareCodeUnits`.
fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Appends the BRC-205 capability attributes of `modules` to a wallet version string.
///
/// Format: `base; key=value; key2=value2;`, with one space after every
/// nonterminal semicolon, no spaces around `=`, and a trailing semicolon when
/// attributes are present. Modules are visited by scheme ID and their keys in
/// UTF-16 code-unit order so the result is deterministic. Attributes already
/// present in `version` are kept and their keys are not repeated; invalid keys
/// or values, or entries that would exceed BRC-205 limits (64-byte key,
/// 256-byte value, 24 attributes, 2048 UTF-16 code units total), are omitted. When nothing
/// is added, `version` is returned unchanged.
pub fn with_brc205_capabilities(
    version: &str,
    modules: &HashMap<String, Arc<dyn PermissionsModule>>,
) -> String {
    let (base, mut attributes): (&str, Vec<String>) = match version.find(';') {
        None => (version, Vec::new()),
        Some(sep) => {
            let base = &version[..sep];
            let attrs = version[sep + 1..]
                .split(';')
                .map(str::trim)
                .filter(|attr| !attr.is_empty())
                .map(str::to_string)
                .collect();
            (base, attrs)
        }
    };

    let mut keys: HashSet<String> = attributes
        .iter()
        .map(|attr| attr.split('=').next().unwrap_or("").to_string())
        .collect();

    let mut schemes: Vec<&String> = modules.keys().collect();
    schemes.sort_by(|a, b| cmp_utf16(a, b));

    let mut added = 0usize;
    for scheme in schemes {
        let caps = modules[scheme].capabilities();
        let mut cap_keys: Vec<&String> = caps.keys().collect();
        cap_keys.sort_by(|a, b| cmp_utf16(a, b));

        for key in cap_keys {
            let value = &caps[key];
            if !is_valid_brc205_key(key)
                || !is_valid_brc205_value(value)
                || keys.contains(key)
                || attributes.len() >= BRC205_MAX_ATTRIBUTES
            {
                continue;
            }
            let attribute = format!("{key}={value}");
            let base_len = base.encode_utf16().count();
            let attr_len = attribute.encode_utf16().count();
            let candidate_len = if attributes.is_empty() {
                base_len + 2 + attr_len + 1
            } else {
                base_len
                    + 2
                    + attributes
                        .iter()
                        .map(|a| a.encode_utf16().count())
                        .sum::<usize>()
                    + 2 * attributes.len()
                    + attr_len
                    + 1
            };
            if candidate_len > BRC205_MAX_BYTES {
                continue;
            }
            keys.insert(key.clone());
            attributes.push(attribute);
            added += 1;
        }
    }

    if added == 0 {
        return version.to_string();
    }
    format!("{base}; {};", attributes.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CapModule(HashMap<String, String>);

    #[async_trait]
    impl PermissionsModule for CapModule {
        fn capabilities(&self) -> HashMap<String, String> {
            self.0.clone()
        }

        async fn on_request(
            &self,
            req: PermissionsModuleRequest,
        ) -> Result<PermissionsModuleArgs, SdkWalletError> {
            Ok(req.args)
        }

        async fn on_response(
            &self,
            res: PermissionsModuleResult,
            _context: PermissionsModuleResponseContext,
        ) -> Result<PermissionsModuleResult, SdkWalletError> {
            Ok(res)
        }
    }

    #[test]
    fn test_detect_p_module_scheme() {
        assert_eq!(
            detect_p_module_scheme("p custom-scheme"),
            Some("custom-scheme")
        );
        assert_eq!(detect_p_module_scheme("p btms"), Some("btms"));
        assert_eq!(detect_p_module_scheme("p btms rest"), Some("btms"));
        assert_eq!(detect_p_module_scheme("p sdx key write 0123"), Some("sdx"));
        assert_eq!(detect_p_module_scheme("normal"), None);
        assert_eq!(detect_p_module_scheme("p"), None);
        assert_eq!(detect_p_module_scheme("p "), None);
        assert_eq!(detect_p_module_scheme("p  rest"), None);
        assert_eq!(detect_p_module_scheme("protocol"), None);
        assert_eq!(detect_p_module_scheme(""), None);
    }

    #[test]
    fn test_with_brc205_capabilities_deterministic_and_filtered() {
        let mut modules: HashMap<String, Arc<dyn PermissionsModule>> = HashMap::new();
        modules.insert(
            "zeta".to_string(),
            Arc::new(CapModule(HashMap::from([
                ("brc99-z".to_string(), "1".to_string()),
                ("BAD_KEY".to_string(), "1".to_string()),
                ("brc99-badval".to_string(), "bad value".to_string()),
                ("brc99-lowerpct".to_string(), "a%2fb".to_string()),
                ("brc99-upperpct".to_string(), "a%2Fb".to_string()),
            ]))),
        );
        modules.insert(
            "alpha".to_string(),
            Arc::new(CapModule(HashMap::from([
                ("brc205-a".to_string(), "2".to_string()),
                ("brc99-z".to_string(), "wins-because-alpha".to_string()),
            ]))),
        );

        let version = with_brc205_capabilities("wallet-1.0.0", &modules);
        assert_eq!(
            version,
            "wallet-1.0.0; brc205-a=2; brc99-z=wins-because-alpha; brc99-upperpct=a%2Fb;"
        );

        // Existing attributes are preserved and not duplicated.
        let version2 = with_brc205_capabilities("wallet-1.0.0; brc205-a=existing;", &modules);
        assert_eq!(
            version2,
            "wallet-1.0.0; brc205-a=existing; brc99-z=wins-because-alpha; brc99-upperpct=a%2Fb;"
        );

        // With nothing added, original version string is returned verbatim.
        let empty: HashMap<String, Arc<dyn PermissionsModule>> = HashMap::new();
        assert_eq!(
            with_brc205_capabilities("wallet-1.0.0;foo=bar", &empty),
            "wallet-1.0.0;foo=bar"
        );
    }
}

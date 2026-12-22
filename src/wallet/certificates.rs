//! Certificate acquisition (direct + issuance) and proof helpers.
//!
//! Implements `acquire_direct_certificate`, `acquire_issuance_certificate`,
//! and `prove_certificate` as free functions that the Wallet struct delegates to.
//! Ported from:
//!   - wallet-toolbox/src/signer/methods/acquireDirectCertificate.ts
//!   - wallet-toolbox/src/signer/methods/proveCertificate.ts
//!   - wallet-toolbox/src/Wallet.ts (lines 445-605, issuance protocol)

use std::collections::HashMap;
use std::time::Duration;

use chrono::Utc;
use indexmap::IndexMap;

use bsv::auth::certificates::certificate::AuthCertificate;
use bsv::auth::certificates::MasterCertificate;
use bsv::auth::clients::AuthFetch;
use bsv::auth::types::{NONCE_SECURITY_LEVEL, SERVER_HMAC_PROTOCOL};
use bsv::primitives::public_key::PublicKey;
use bsv::primitives::random::random_bytes;
use bsv::primitives::symmetric_key::SymmetricKey;
use bsv::wallet::interfaces::{
    AcquireCertificateArgs, Certificate as SdkCertificate, CertificateType, CreateHmacArgs,
    DecryptArgs, GetPublicKeyArgs, KeyringRevealer, ProveCertificateArgs, ProveCertificateResult,
    SerialNumber, VerifyHmacArgs, WalletInterface,
};
use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};

use crate::error::{WalletError, WalletResult};
use crate::storage::find_args::{
    CertificateFieldPartial, CertificatePartial, FindCertificateFieldsArgs, FindCertificatesArgs,
    Paged,
};
use crate::storage::manager::WalletStorageManager;
use crate::tables::{Certificate, CertificateField};
use crate::wallet::types::AuthId;

const ISSUANCE_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// AcquireCertificateResult (wallet-toolbox specific)
// ---------------------------------------------------------------------------

/// Result of acquiring a certificate, containing the stored certificate data.
/// Mirrors the TS AcquireCertificateResult interface.
#[derive(Debug, Clone)]
pub struct AcquireCertificateResult {
    /// Certificate type identifier.
    pub cert_type: String,
    /// Subject identity key.
    pub subject: String,
    /// Unique serial number.
    pub serial_number: String,
    /// Certifier identity key.
    pub certifier: String,
    /// On-chain revocation outpoint (txid.vout).
    pub revocation_outpoint: String,
    /// Digital signature of the certificate.
    pub signature: String,
    /// Decrypted certificate field name-value pairs.
    pub fields: IndexMap<String, String>,
}

// ---------------------------------------------------------------------------
// Counterparty-scoped BRC-52 nonce helpers
// ---------------------------------------------------------------------------

/// Create a BRC-52 nonce scoped to a specific counterparty (e.g. a certifier).
///
/// Unlike `bsv::auth::utils::nonce::create_nonce`, which hardcodes
/// `CounterpartyType::Self_`, BRC-52 issuance requires an HMAC keyed with the
/// certifier as counterparty (`createNonce(wallet, certifier)` in TS).
pub async fn create_nonce_for_counterparty<W: WalletInterface + ?Sized>(
    wallet: &W,
    counterparty: &PublicKey,
) -> WalletResult<String> {
    let random = random_bytes(16);
    let key_id = String::from_utf8_lossy(&random).to_string();

    let hmac_result = wallet
        .create_hmac(
            CreateHmacArgs {
                protocol_id: Protocol {
                    security_level: NONCE_SECURITY_LEVEL,
                    protocol: SERVER_HMAC_PROTOCOL.into(),
                },
                key_id,
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(counterparty.clone()),
                },
                data: random.clone(),
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .map_err(sdk_err)?;

    if hmac_result.hmac.len() != 32 {
        return Err(WalletError::Internal(
            "Wallet returned an invalid 32-byte nonce HMAC.".to_string(),
        ));
    }

    let mut combined = random;
    combined.extend_from_slice(&hmac_result.hmac);
    Ok(base64_encode(&combined))
}

/// Verify a BRC-52 nonce created by `counterparty` (e.g. `serverNonce`).
///
/// Mirrors TS `verifyNonce(nonce, wallet, certifier)`.
pub async fn verify_nonce_for_counterparty<W: WalletInterface + ?Sized>(
    wallet: &W,
    nonce: &str,
    counterparty: &PublicKey,
) -> WalletResult<bool> {
    let decoded = base64_decode(nonce)?;
    if decoded.len() < 17 {
        return Err(WalletError::InvalidParameter {
            parameter: "serverNonce".to_string(),
            must_be: "a valid base64 nonce with 16-byte prefix and HMAC".to_string(),
        });
    }

    let random = &decoded[..16];
    let hmac_bytes = &decoded[16..];
    if hmac_bytes.len() != 32 {
        return Err(WalletError::InvalidParameter {
            parameter: "serverNonce".to_string(),
            must_be: "a valid base64 nonce with a 32-byte HMAC".to_string(),
        });
    }
    let key_id = String::from_utf8_lossy(random).to_string();

    let result = wallet
        .verify_hmac(
            VerifyHmacArgs {
                protocol_id: Protocol {
                    security_level: NONCE_SECURITY_LEVEL,
                    protocol: SERVER_HMAC_PROTOCOL.into(),
                },
                key_id,
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(counterparty.clone()),
                },
                data: random.to_vec(),
                hmac: hmac_bytes.to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .map_err(sdk_err)?;

    Ok(result.valid)
}

/// Validate a certifier URL for BRC-52 issuance.
///
/// Enforces `https://` for remote certifiers, while permitting `http://`
/// strictly for loopback hosts (`127.0.0.1`, `localhost`, `[::1]`) used in
/// local development and test suites.
pub fn validate_certifier_url(url: &str) -> WalletResult<()> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(WalletError::InvalidParameter {
            parameter: "certifierUrl".to_string(),
            must_be: "a valid HTTPS URL".to_string(),
        });
    }

    if let Some(rest) = trimmed.strip_prefix("https://") {
        let host = rest.split('/').next().unwrap_or("");
        if host.is_empty() {
            return Err(WalletError::InvalidParameter {
                parameter: "certifierUrl".to_string(),
                must_be: "a valid HTTPS URL with a hostname".to_string(),
            });
        }
        return Ok(());
    }

    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let is_loopback = authority == "localhost"
            || authority.starts_with("localhost:")
            || authority == "127.0.0.1"
            || authority.starts_with("127.0.0.1:")
            || authority == "[::1]"
            || authority.starts_with("[::1]:");
        if is_loopback {
            return Ok(());
        }
    }

    Err(WalletError::InvalidParameter {
        parameter: "certifierUrl".to_string(),
        must_be: "a valid HTTPS URL".to_string(),
    })
}

// ---------------------------------------------------------------------------
// acquire_direct_certificate
// ---------------------------------------------------------------------------

/// Validate a pre-signed certificate, verify signature, decrypt fields, and store.
///
/// This is the "direct" acquisition protocol: the caller provides a fully-signed
/// certificate with keyring. We cryptographically verify the signature AND
/// decrypt every field in `args.fields` BEFORE persisting anything to storage.
///
/// Ported from wallet-toolbox/src/signer/methods/acquireDirectCertificate.ts
/// and the direct-protocol section of Wallet.ts acquireCertificate.
pub async fn acquire_direct_certificate<W: WalletInterface + ?Sized>(
    storage: &WalletStorageManager,
    wallet: &W,
    auth: &AuthId,
    args: &AcquireCertificateArgs,
) -> WalletResult<AcquireCertificateResult> {
    let now = Utc::now().naive_utc();
    let privileged = args.privileged;

    // Require mandatory direct-acquisition certificate fields before touching storage.
    let serial_number =
        args.serial_number
            .as_ref()
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: "serialNumber".to_string(),
                must_be: "provided for direct certificate acquisition".to_string(),
            })?;
    let revocation_outpoint_str = args
        .revocation_outpoint
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WalletError::InvalidParameter {
            parameter: "revocationOutpoint".to_string(),
            must_be: "a non-empty outpoint for direct certificate acquisition".to_string(),
        })?
        .to_string();
    let signature_bytes = args
        .signature
        .as_ref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WalletError::InvalidParameter {
            parameter: "signature".to_string(),
            must_be: "a non-empty signature for direct certificate acquisition".to_string(),
        })?;

    // Determine the verifier / revealer key based on keyring_revealer.
    let (verifier, revealer_pk) = match &args.keyring_revealer {
        Some(KeyringRevealer::Certifier) => {
            (Some(args.certifier.to_der_hex()), args.certifier.clone())
        }
        Some(KeyringRevealer::PubKey(pk)) => (Some(pk.to_der_hex()), pk.clone()),
        None => (None, args.certifier.clone()),
    };

    // Convert SDK types to storage-layer strings.
    let cert_type_str = cert_type_to_string(&args.cert_type);
    let serial_number_str = serial_number_to_string(serial_number);
    let certifier_str = args.certifier.to_der_hex();
    let subject_str =
        get_identity_key_with_privilege(wallet, privileged, args.privileged_reason.clone()).await?;
    let subject_pk = PublicKey::from_string(&subject_str)
        .map_err(|e| WalletError::Internal(format!("Invalid subject identity key: {e}")))?;
    let signature_str = hex_encode(signature_bytes);

    // Cryptographically verify the certificate signature BEFORE writing to storage.
    let sdk_cert = SdkCertificate {
        cert_type: args.cert_type.clone(),
        serial_number: serial_number.clone(),
        subject: subject_pk,
        certifier: args.certifier.clone(),
        revocation_outpoint: Some(revocation_outpoint_str.clone()),
        fields: Some(args.fields.clone()),
        signature: Some(signature_bytes.clone()),
    };

    let sig_valid = AuthCertificate::verify(&sdk_cert, wallet)
        .await
        .map_err(|e| WalletError::InvalidParameter {
            parameter: "signature".to_string(),
            must_be: format!("a valid certificate signature ({e})"),
        })?;
    if !sig_valid {
        return Err(WalletError::InvalidParameter {
            parameter: "signature".to_string(),
            must_be: "a valid certificate signature from certifier".to_string(),
        });
    }

    // Verify that EVERY field in args.fields has a valid key in keyring_for_subject
    // and decrypts cleanly using the wallet (honoring privileged / privileged_reason)
    // BEFORE writing to storage.
    let keyring = args.keyring_for_subject.clone().unwrap_or_default();
    if !args.fields.is_empty() {
        verify_and_decrypt_certificate_fields(
            wallet,
            &args.fields,
            &keyring,
            &revealer_pk,
            privileged,
            args.privileged_reason.clone(),
        )
        .await?;
    }

    // Look up the user to get user_id.
    let active = storage
        .active()
        .ok_or_else(|| WalletError::InvalidOperation("No active storage provider".to_string()))?;
    let user = active
        .find_user_by_identity_key(&auth.identity_key)
        .await?
        .ok_or_else(|| WalletError::Unauthorized("User not found".to_string()))?;

    // Build storage Certificate record.
    let new_cert = Certificate {
        created_at: now,
        updated_at: now,
        certificate_id: 0, // assigned by storage
        user_id: user.user_id,
        cert_type: cert_type_str.clone(),
        serial_number: serial_number_str.clone(),
        certifier: certifier_str.clone(),
        subject: subject_str.clone(),
        verifier,
        revocation_outpoint: revocation_outpoint_str.clone(),
        signature: signature_str.clone(),
        is_deleted: false,
    };

    // Insert the certificate, get the assigned ID.
    let cert_id = active.insert_certificate_storage(&new_cert).await?;

    // Insert each field + master key.
    for (field_name, field_value) in &args.fields {
        let master_key = keyring.get(field_name).cloned().unwrap_or_default();
        let field_record = CertificateField {
            created_at: now,
            updated_at: now,
            user_id: user.user_id,
            certificate_id: cert_id,
            field_name: field_name.clone(),
            field_value: field_value.clone(),
            master_key,
        };
        active
            .insert_certificate_field_storage(&field_record)
            .await?;
    }

    Ok(AcquireCertificateResult {
        cert_type: cert_type_str,
        subject: subject_str,
        serial_number: serial_number_str,
        certifier: certifier_str,
        revocation_outpoint: revocation_outpoint_str,
        signature: signature_str,
        fields: args.fields.clone(),
    })
}

/// Verify that every field in `fields` has an entry in `keyring`, can have its
/// symmetric key decrypted by `wallet` with `revealer_pk` as counterparty
/// (forwarding `privileged` and `privileged_reason`), and decrypts to valid UTF-8.
async fn verify_and_decrypt_certificate_fields<W: WalletInterface + ?Sized>(
    wallet: &W,
    fields: &IndexMap<String, String>,
    keyring: &IndexMap<String, String>,
    revealer_pk: &PublicKey,
    privileged: bool,
    privileged_reason: Option<String>,
) -> WalletResult<IndexMap<String, String>> {
    let mut decrypted = IndexMap::with_capacity(fields.len());

    for (field_name, encrypted_value_b64) in fields {
        let encrypted_key_b64 = keyring
            .get(field_name)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: "keyringForSubject".to_string(),
                must_be: format!("a non-empty key for field '{field_name}'"),
            })?;

        let encrypted_key_bytes =
            base64_decode(encrypted_key_b64).map_err(|e| WalletError::InvalidParameter {
                parameter: "keyringForSubject".to_string(),
                must_be: format!("valid base64 key for field '{field_name}': {e}"),
            })?;

        let (protocol_id, key_id) =
            AuthCertificate::get_certificate_field_encryption_details(field_name, None);

        let key_decrypt = wallet
            .decrypt(
                DecryptArgs {
                    ciphertext: encrypted_key_bytes,
                    protocol_id,
                    key_id,
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(revealer_pk.clone()),
                    },
                    privileged,
                    privileged_reason: privileged_reason.clone(),
                    seek_permission: None,
                },
                None,
            )
            .await
            .map_err(|e| WalletError::InvalidParameter {
                parameter: "keyringForSubject".to_string(),
                must_be: format!("decryptable key for field '{field_name}': {e}"),
            })?;

        let sym_key = SymmetricKey::from_bytes(&key_decrypt.plaintext).map_err(|e| {
            WalletError::InvalidParameter {
                parameter: "keyringForSubject".to_string(),
                must_be: format!("valid symmetric key for field '{field_name}': {e}"),
            }
        })?;

        let encrypted_field_bytes =
            base64_decode(encrypted_value_b64).map_err(|e| WalletError::InvalidParameter {
                parameter: "fields".to_string(),
                must_be: format!("valid base64 ciphertext for field '{field_name}': {e}"),
            })?;

        let plaintext_bytes =
            sym_key
                .decrypt(&encrypted_field_bytes)
                .map_err(|e| WalletError::InvalidParameter {
                    parameter: "fields".to_string(),
                    must_be: format!("decryptable ciphertext for field '{field_name}': {e}"),
                })?;

        let plaintext =
            String::from_utf8(plaintext_bytes).map_err(|e| WalletError::InvalidParameter {
                parameter: "fields".to_string(),
                must_be: format!("UTF-8 plaintext for field '{field_name}': {e}"),
            })?;

        decrypted.insert(field_name.clone(), plaintext);
    }

    Ok(decrypted)
}

// ---------------------------------------------------------------------------
// prove_certificate
// ---------------------------------------------------------------------------

/// Create a keyring for a verifier, revealing only selected fields.
///
/// Looks up the stored certificate, builds a MasterCertificate, and calls
/// `create_keyring_for_verifier` to produce a derived keyring.
///
/// Ported from wallet-toolbox/src/signer/methods/proveCertificate.ts.
pub async fn prove_certificate<W: WalletInterface + ?Sized>(
    storage: &WalletStorageManager,
    wallet: &W,
    auth: &AuthId,
    args: &ProveCertificateArgs,
) -> WalletResult<ProveCertificateResult> {
    let active = storage
        .active()
        .ok_or_else(|| WalletError::InvalidOperation("No active storage provider".to_string()))?;
    let user = active
        .find_user_by_identity_key(&auth.identity_key)
        .await?
        .ok_or_else(|| WalletError::Unauthorized("User not found".to_string()))?;

    // Build search criteria from the certificate in args.
    let cert_type =
        args.certificate
            .cert_type
            .as_ref()
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: "certificate.cert_type".to_string(),
                must_be: "provided".to_string(),
            })?;
    let serial_number =
        args.certificate
            .serial_number
            .as_ref()
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: "certificate.serial_number".to_string(),
                must_be: "provided".to_string(),
            })?;
    let certifier =
        args.certificate
            .certifier
            .as_ref()
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: "certificate.certifier".to_string(),
                must_be: "provided".to_string(),
            })?;
    let cert_type_str = cert_type_to_string(cert_type);
    let serial_number_str = serial_number_to_string(serial_number);
    let certifier_str = certifier.to_der_hex();

    let find_args = FindCertificatesArgs {
        partial: CertificatePartial {
            user_id: Some(user.user_id),
            cert_type: Some(cert_type_str),
            serial_number: Some(serial_number_str),
            certifier: Some(certifier_str),
            is_deleted: Some(false),
            ..Default::default()
        },
        paged: Some(Paged {
            limit: 2,
            offset: 0,
        }),
        ..Default::default()
    };

    let certs = active.find_certificates_storage(&find_args).await?;

    if certs.len() != 1 {
        return Err(WalletError::InvalidParameter {
            parameter: "args".to_string(),
            must_be: "a unique certificate match".to_string(),
        });
    }
    let storage_cert = &certs[0];

    // Fetch the certificate fields to get the keyring (master keys).
    let fields = active
        .find_certificate_fields(&FindCertificateFieldsArgs {
            partial: CertificateFieldPartial {
                certificate_id: Some(storage_cert.certificate_id),
                user_id: Some(user.user_id),
                ..Default::default()
            },
            ..Default::default()
        })
        .await?;

    let field_map: IndexMap<String, String> = fields
        .iter()
        .map(|f| (f.field_name.clone(), f.field_value.clone()))
        .collect();
    let keyring: IndexMap<String, String> = fields
        .iter()
        .map(|f| (f.field_name.clone(), f.master_key.clone()))
        .collect();

    // Rebuild the SDK certificate from storage data.
    let certifier_pk = PublicKey::from_string(&storage_cert.certifier)
        .map_err(|e| WalletError::Internal(format!("Invalid certifier key: {e}")))?;

    // ProveCertificate accepts a partial certificate selector. The stored
    // certificate is authoritative for fields not supplied by the caller,
    // including the signature and keyring revealer (verifier).
    let subject = PublicKey::from_string(&storage_cert.subject)
        .map_err(|e| WalletError::Internal(format!("Invalid stored certificate subject: {e}")))?;

    let signature = match &args.certificate.signature {
        Some(sig) => Some(sig.clone()),
        None if !storage_cert.signature.is_empty() => {
            Some(hex_decode_bytes_strict(&storage_cert.signature)?)
        }
        None => None,
    };

    let counterparty_pk = match storage_cert.verifier.as_deref() {
        Some(verifier_hex) if !verifier_hex.is_empty() => PublicKey::from_string(verifier_hex)
            .map_err(|e| {
                WalletError::Internal(format!("Invalid stored certificate verifier key: {e}"))
            })?,
        _ => certifier_pk.clone(),
    };

    let sdk_cert = SdkCertificate {
        cert_type: cert_type.clone(),
        serial_number: serial_number.clone(),
        subject,
        certifier: certifier_pk.clone(),
        revocation_outpoint: Some(storage_cert.revocation_outpoint.clone()),
        fields: Some(field_map),
        signature,
    };

    // Build MasterCertificate and create verifier keyring using the stored
    // keyring revealer (verifier) as counterparty when present.
    let master_cert = MasterCertificate::new(sdk_cert, keyring)
        .map_err(|e| WalletError::Internal(format!("Failed to create MasterCertificate: {e}")))?;

    let keyring_for_verifier = master_cert
        .create_keyring_for_verifier(
            &args.verifier,
            &args.fields_to_reveal,
            &counterparty_pk,
            wallet,
        )
        .await
        .map_err(|e| {
            WalletError::Internal(format!("Failed to create keyring for verifier: {e}"))
        })?;

    Ok(ProveCertificateResult {
        keyring_for_verifier,
        certificate: None,
        verifier: None,
    })
}

// ---------------------------------------------------------------------------
// acquire_issuance_certificate
// ---------------------------------------------------------------------------

/// Perform the BRC-52 issuance protocol over BRC-31 mutually-authenticated HTTP
/// using `AuthFetch`.
///
/// Requires a `WalletInterface + Clone + 'static` wallet (such as `WalletArc`
/// or `Wallet`'s lightweight auth proxy) so `AuthFetch` can perform the full
/// BRC-103/BRC-31 handshake and authenticate the certifier's identity key.
pub async fn acquire_issuance_certificate_with_auth_fetch<W: WalletInterface + Clone + 'static>(
    storage: &WalletStorageManager,
    wallet: &W,
    auth: &AuthId,
    args: &AcquireCertificateArgs,
) -> WalletResult<AcquireCertificateResult> {
    let certifier_url =
        args.certifier_url
            .as_deref()
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: "certifierUrl".to_string(),
                must_be: "required for issuance protocol".to_string(),
            })?;
    validate_certifier_url(certifier_url)?;

    let certifier_pk = &args.certifier;
    let client_nonce = create_nonce_for_counterparty(wallet, certifier_pk).await?;

    let (certificate_fields, master_keyring) =
        MasterCertificate::create_certificate_fields(&args.fields, wallet, certifier_pk)
            .await
            .map_err(|e| {
                WalletError::Internal(format!("Failed to create certificate fields: {e}"))
            })?;

    let cert_type_b64 = base64_encode(&args.cert_type.0);
    let request_body = serde_json::json!({
        "clientNonce": client_nonce,
        "type": cert_type_b64,
        "fields": certificate_fields,
        "masterKeyring": master_keyring,
    });
    let body_bytes = serde_json::to_vec(&request_body)?;

    let url = format!("{}/signCertificate", certifier_url.trim_end_matches('/'));
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let auth_fetch = AuthFetch::new(wallet.clone());
    let response = tokio::time::timeout(
        ISSUANCE_HTTP_TIMEOUT,
        auth_fetch.fetch(&url, "POST", Some(body_bytes), Some(headers)),
    )
    .await
    .map_err(|_| WalletError::Internal("Certifier issuance request timed out".to_string()))?
    .map_err(|e| {
        WalletError::Internal(format!("Authenticated request to certifier failed: {e}"))
    })?;

    if !(200..300).contains(&response.status) {
        return Err(WalletError::Internal(format!(
            "Certifier returned HTTP status {}",
            response.status
        )));
    }

    if response.body.len() > crate::utility::http::MAX_JSON_BODY_BYTES {
        return Err(WalletError::Internal(format!(
            "Certifier response body exceeded maximum allowed size ({} bytes)",
            crate::utility::http::MAX_JSON_BODY_BYTES
        )));
    }

    let expected_certifier_hex = certifier_pk.to_der_hex();
    // Require the cryptographically verified BRC-31 peer identity key from AuthFetch;
    // never fall back to an unauthenticated plain HTTP response header.
    match response.server_identity_key {
        Some(ref key) if key == &expected_certifier_hex => {}
        Some(ref key) => {
            return Err(WalletError::Unauthorized(format!(
                "Invalid certifier identity! Expected: {expected_certifier_hex}, Received: {key}"
            )));
        }
        None => {
            return Err(WalletError::Unauthorized(
                "Missing BRC-31 authenticated certifier identity key in response".to_string(),
            ));
        }
    }

    let response_body: serde_json::Value = serde_json::from_slice(&response.body).map_err(|e| {
        WalletError::Internal(format!("Failed to parse certifier response JSON: {e}"))
    })?;

    finish_issuance_certificate(
        storage,
        wallet,
        auth,
        args,
        &client_nonce,
        &cert_type_b64,
        &certificate_fields,
        master_keyring,
        response_body,
    )
    .await
}

/// Perform the issuance protocol: nonce exchange + CSR to a certifier.
///
/// Validates HTTPS URL, uses counterparty-scoped BRC-52 nonces, enforces HTTP
/// timeout, disables redirects (`Policy::none()`) to prevent SSRF bypasses,
/// bounds response body size, and fails closed if `x-bsv-auth-identity-key` is
/// absent or does not match `args.certifier`.
///
/// # Security
/// This legacy plain-HTTP path does **not** perform BRC-31 mutual cryptographic
/// authentication on the transport response header (only TLS + nonce/signature
/// verification on the returned certificate). Prefer
/// [`acquire_issuance_certificate_with_auth_fetch`] (used automatically by
/// `Wallet::acquire_certificate`) for full BRC-31 mutual authentication.
pub async fn acquire_issuance_certificate<W: WalletInterface + ?Sized>(
    storage: &WalletStorageManager,
    wallet: &W,
    auth: &AuthId,
    args: &AcquireCertificateArgs,
) -> WalletResult<AcquireCertificateResult> {
    let certifier_url =
        args.certifier_url
            .as_deref()
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: "certifierUrl".to_string(),
                must_be: "required for issuance protocol".to_string(),
            })?;
    validate_certifier_url(certifier_url)?;

    // Step 1: Create a counterparty-scoped client nonce (BRC-52).
    let certifier_pk = &args.certifier;
    let client_nonce = create_nonce_for_counterparty(wallet, certifier_pk).await?;

    // Step 2: Encrypt certificate fields for the certifier.
    let (certificate_fields, master_keyring) =
        MasterCertificate::create_certificate_fields(&args.fields, wallet, certifier_pk)
            .await
            .map_err(|e| {
                WalletError::Internal(format!("Failed to create certificate fields: {e}"))
            })?;

    // Step 3: Make POST to certifierUrl/signCertificate using pooled hardened client
    // (connect_timeout + Policy::none() so 3xx redirects cannot bypass validate_certifier_url).
    let cert_type_b64 = base64_encode(&args.cert_type.0);
    let request_body = serde_json::json!({
        "clientNonce": client_nonce,
        "type": cert_type_b64,
        "fields": certificate_fields,
        "masterKeyring": master_keyring,
    });

    let url = format!("{}/signCertificate", certifier_url.trim_end_matches('/'));

    let http_client = crate::utility::http::shared_http_client()?;

    let response = http_client
        .post(&url)
        .timeout(ISSUANCE_HTTP_TIMEOUT)
        .header("Content-Type", "application/json")
        .json(&request_body)
        .send()
        .await
        .map_err(|e| WalletError::Internal(format!("HTTP request to certifier failed: {e}")))?;

    if !response.status().is_success() {
        return Err(WalletError::Internal(format!(
            "Certifier returned HTTP status {}",
            response.status().as_u16()
        )));
    }

    // Step 4: Validate the certifier identity from response headers (fail closed).
    let identity_header = response
        .headers()
        .get("x-bsv-auth-identity-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let expected_certifier_hex = certifier_pk.to_der_hex();
    match identity_header {
        Some(ref header_key) if header_key == &expected_certifier_hex => {}
        Some(ref header_key) => {
            return Err(WalletError::Unauthorized(format!(
                "Invalid certifier! Expected: {expected_certifier_hex}, Received: {header_key}"
            )));
        }
        None => {
            return Err(WalletError::Unauthorized(
                "Missing x-bsv-auth-identity-key header in certifier response".to_string(),
            ));
        }
    }

    // Step 5: Parse capped response and finish verification & persistence.
    let response_body: serde_json::Value =
        crate::utility::http::read_json_capped(response, crate::utility::http::MAX_JSON_BODY_BYTES)
            .await
            .map_err(|e| {
                WalletError::Internal(format!("Failed to parse certifier response: {e}"))
            })?;

    finish_issuance_certificate(
        storage,
        wallet,
        auth,
        args,
        &client_nonce,
        &cert_type_b64,
        &certificate_fields,
        master_keyring,
        response_body,
    )
    .await
}

/// Shared post-response validation, nonce/HMAC/signature verification, and
/// persistence for BRC-52 certificate issuance.
#[allow(clippy::too_many_arguments)]
async fn finish_issuance_certificate<W: WalletInterface + ?Sized>(
    storage: &WalletStorageManager,
    wallet: &W,
    auth: &AuthId,
    args: &AcquireCertificateArgs,
    client_nonce: &str,
    cert_type_b64: &str,
    certificate_fields: &IndexMap<String, String>,
    master_keyring: IndexMap<String, String>,
    response_body: serde_json::Value,
) -> WalletResult<AcquireCertificateResult> {
    let certifier_pk = &args.certifier;
    let expected_certifier_hex = certifier_pk.to_der_hex();

    let certificate_json = response_body.get("certificate").ok_or_else(|| {
        WalletError::Internal("No certificate received from certifier!".to_string())
    })?;

    let server_nonce = response_body
        .get("serverNonce")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            WalletError::Internal("No serverNonce received from certifier!".to_string())
        })?
        .to_string();

    // Step 6: Validate server nonce with certifier as counterparty.
    let nonce_valid = verify_nonce_for_counterparty(wallet, &server_nonce, certifier_pk).await?;
    if !nonce_valid {
        return Err(WalletError::Internal(
            "Server nonce verification failed".to_string(),
        ));
    }

    // Step 7: Parse the signed certificate from the response.
    let resp_type = certificate_json
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let resp_serial = certificate_json
        .get("serialNumber")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let resp_subject = certificate_json
        .get("subject")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let resp_certifier = certificate_json
        .get("certifier")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let resp_revocation = certificate_json
        .get("revocationOutpoint")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let resp_signature = certificate_json
        .get("signature")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let resp_fields: IndexMap<String, String> = certificate_json
        .get("fields")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    // Step 8: Verify serial number HMAC.
    // The serial number is an HMAC of (clientNonce + serverNonce) data.
    let serial_bytes = base64_decode(resp_serial)?;
    if serial_bytes.len() != 32 {
        return Err(WalletError::Internal(format!(
            "Invalid serialNumber length: expected 32 bytes, got {}",
            serial_bytes.len()
        )));
    }
    let nonce_data = {
        let mut d = base64_decode(client_nonce)?;
        d.extend(base64_decode(&server_nonce)?);
        d
    };

    let hmac_result = wallet
        .verify_hmac(
            VerifyHmacArgs {
                hmac: serial_bytes.clone(),
                data: nonce_data,
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "certificate issuance".to_string(),
                },
                key_id: format!("{server_nonce}{client_nonce}"),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(certifier_pk.clone()),
                },
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .map_err(sdk_err)?;

    if !hmac_result.valid {
        return Err(WalletError::Internal(
            "Invalid serialNumber HMAC".to_string(),
        ));
    }

    // Step 9: Validate certificate fields.
    if resp_type != cert_type_b64 {
        return Err(WalletError::Internal(format!(
            "Invalid certificate type! Expected: {cert_type_b64}, Received: {resp_type}"
        )));
    }

    let identity_key =
        get_identity_key_with_privilege(wallet, args.privileged, args.privileged_reason.clone())
            .await?;
    if resp_subject != identity_key {
        return Err(WalletError::Internal(format!(
            "Invalid certificate subject! Expected: {identity_key}, Received: {resp_subject}"
        )));
    }

    if resp_certifier != expected_certifier_hex {
        return Err(WalletError::Internal(format!(
            "Invalid certifier! Expected: {expected_certifier_hex}, Received: {resp_certifier}"
        )));
    }

    if resp_revocation.is_empty() {
        return Err(WalletError::Internal(
            "Invalid revocationOutpoint!".to_string(),
        ));
    }

    if resp_fields.len() != certificate_fields.len() {
        return Err(WalletError::Internal(
            "Fields mismatch! Objects have different numbers of keys.".to_string(),
        ));
    }
    for (field_name, expected_value) in certificate_fields {
        match resp_fields.get(field_name) {
            None => {
                return Err(WalletError::Internal(format!(
                    "Missing field: {field_name} in certificate.fields"
                )));
            }
            Some(actual_value) => {
                if actual_value != expected_value {
                    return Err(WalletError::Internal(format!(
                        "Invalid field! Expected: {expected_value}, Received: {actual_value}"
                    )));
                }
            }
        }
    }

    // Step 10: Build SDK certificate and verify signature.
    let subject_pk = PublicKey::from_string(resp_subject)
        .map_err(|e| WalletError::Internal(format!("Invalid subject in response: {e}")))?;
    let certifier_resp_pk = PublicKey::from_string(resp_certifier)
        .map_err(|e| WalletError::Internal(format!("Invalid certifier in response: {e}")))?;

    let mut serial_arr = [0u8; 32];
    serial_arr.copy_from_slice(&serial_bytes);
    let serial_number_arr = SerialNumber(serial_arr);

    if resp_signature.is_empty() {
        return Err(WalletError::Internal(
            "Missing signature in certifier certificate response".to_string(),
        ));
    }
    let signature_bytes = hex_decode_bytes_strict(resp_signature)?;

    let signed_cert = SdkCertificate {
        cert_type: args.cert_type.clone(),
        serial_number: serial_number_arr.clone(),
        subject: subject_pk,
        certifier: certifier_resp_pk,
        revocation_outpoint: Some(resp_revocation.to_string()),
        fields: Some(resp_fields.clone()),
        signature: Some(signature_bytes),
    };

    // Verify the certificate signature.
    let sig_valid = AuthCertificate::verify(&signed_cert, wallet)
        .await
        .map_err(|e| WalletError::Internal(format!("Certificate verification failed: {e}")))?;

    if !sig_valid {
        return Err(WalletError::Internal(
            "Certificate signature verification failed".to_string(),
        ));
    }

    // Step 11: Test decryption works with the master keyring.
    if !resp_fields.is_empty() {
        verify_and_decrypt_certificate_fields(
            wallet,
            &resp_fields,
            &master_keyring,
            certifier_pk,
            args.privileged,
            args.privileged_reason.clone(),
        )
        .await?;
    }

    // Step 12: Store via acquire_direct_certificate.
    let store_args = AcquireCertificateArgs {
        cert_type: args.cert_type.clone(),
        certifier: args.certifier.clone(),
        acquisition_protocol: args.acquisition_protocol.clone(),
        fields: resp_fields,
        serial_number: Some(serial_number_arr),
        revocation_outpoint: Some(resp_revocation.to_string()),
        signature: signed_cert.signature.clone(),
        certifier_url: args.certifier_url.clone(),
        keyring_revealer: Some(KeyringRevealer::Certifier),
        keyring_for_subject: Some(master_keyring),
        privileged: args.privileged,
        privileged_reason: args.privileged_reason.clone(),
    };

    acquire_direct_certificate(storage, wallet, auth, &store_args).await
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

/// Get the wallet's identity public key as a hex string, forwarding optional
/// `privileged` and `privileged_reason` flags.
async fn get_identity_key_with_privilege<W: WalletInterface + ?Sized>(
    wallet: &W,
    privileged: bool,
    privileged_reason: Option<String>,
) -> WalletResult<String> {
    let result = wallet
        .get_public_key(
            GetPublicKeyArgs {
                identity_key: true,
                protocol_id: None,
                key_id: None,
                counterparty: None,
                privileged,
                privileged_reason,
                for_self: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .map_err(|e| WalletError::Internal(format!("get_public_key failed: {e}")))?;
    Ok(result.public_key.to_der_hex())
}

/// Convert a bsv-sdk WalletError to our crate WalletError.
fn sdk_err(e: bsv::wallet::error::WalletError) -> WalletError {
    WalletError::Internal(e.to_string())
}

/// Convert a CertificateType to a base64 string for storage.
fn cert_type_to_string(ct: &CertificateType) -> String {
    base64_encode(&ct.0)
}

/// Convert a SerialNumber to a base64 string for storage.
fn serial_number_to_string(sn: &SerialNumber) -> String {
    base64_encode(&sn.0)
}

/// Encode bytes to hex string.
fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for byte in data {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

/// Strictly decode a hex string into bytes, rejecting odd lengths or invalid characters.
pub(crate) fn hex_decode_bytes_strict(hex: &str) -> WalletResult<Vec<u8>> {
    if (hex.len() & 1) != 0 {
        return Err(WalletError::InvalidParameter {
            parameter: "hex".to_string(),
            must_be: "an even-length hex string".to_string(),
        });
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let hex_bytes = hex.as_bytes();
    let mut i = 0;
    while i < hex_bytes.len() {
        let hi = hex_nibble_strict(hex_bytes[i])?;
        let lo = hex_nibble_strict(hex_bytes[i + 1])?;
        bytes.push((hi << 4) | lo);
        i += 2;
    }
    Ok(bytes)
}

fn hex_nibble_strict(c: u8) -> WalletResult<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(WalletError::InvalidParameter {
            parameter: "hex".to_string(),
            must_be: format!("valid hex digits (got '{}')", c as char),
        }),
    }
}

/// Parse a base64-encoded 32-byte `SerialNumber` string.
pub(crate) fn parse_serial_number_base64(s: &str) -> WalletResult<SerialNumber> {
    let bytes = base64_decode(s)?;
    if bytes.len() != 32 {
        return Err(WalletError::Internal(format!(
            "Invalid serialNumber length: expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(SerialNumber(arr))
}

/// Simple base64 encoder.
fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        result.push(CHARS[((triple >> 18) & 0x3F) as usize] as char);
        result.push(CHARS[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            result.push(CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(CHARS[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }
    result
}

/// Simple base64 decoder.
fn base64_decode(s: &str) -> Result<Vec<u8>, WalletError> {
    let mut result = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            break;
        }
        let a = b64_val(bytes[i])?;
        let b = if i + 1 < bytes.len() && bytes[i + 1] != b'=' {
            b64_val(bytes[i + 1])?
        } else {
            0
        };
        let c = if i + 2 < bytes.len() && bytes[i + 2] != b'=' {
            b64_val(bytes[i + 2])?
        } else {
            0
        };
        let d = if i + 3 < bytes.len() && bytes[i + 3] != b'=' {
            b64_val(bytes[i + 3])?
        } else {
            0
        };
        let triple = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        result.push(((triple >> 16) & 0xFF) as u8);
        if i + 2 < bytes.len() && bytes[i + 2] != b'=' {
            result.push(((triple >> 8) & 0xFF) as u8);
        }
        if i + 3 < bytes.len() && bytes[i + 3] != b'=' {
            result.push((triple & 0xFF) as u8);
        }
        i += 4;
    }
    Ok(result)
}

fn b64_val(c: u8) -> Result<u8, WalletError> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(WalletError::Internal(format!(
            "invalid base64 character: {}",
            c as char
        ))),
    }
}

// ---------------------------------------------------------------------------
// Tests -- compile-time verification of function signatures
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use bsv::primitives::private_key::PrivateKey;
    use bsv::wallet::interfaces::AcquisitionProtocol;
    use bsv::wallet::proto_wallet::ProtoWallet;

    // Compile-time verification that function signatures match expected types.
    // These do not run behavioral assertions but confirm the functions are
    // callable with WalletStorageManager + generic WalletInterface arguments.
    //
    // Each function is invoked (but not executed) inside a type-checking wrapper
    // that proves the compiler accepts the given argument types.

    /// Wrapper to verify acquire_direct_certificate signature.
    async fn _check_direct<W: WalletInterface>(
        s: &WalletStorageManager,
        w: &W,
        a: &AuthId,
        args: &AcquireCertificateArgs,
    ) -> WalletResult<AcquireCertificateResult> {
        acquire_direct_certificate(s, w, a, args).await
    }

    /// Wrapper to verify prove_certificate signature.
    async fn _check_prove<W: WalletInterface>(
        s: &WalletStorageManager,
        w: &W,
        a: &AuthId,
        args: &ProveCertificateArgs,
    ) -> WalletResult<ProveCertificateResult> {
        prove_certificate(s, w, a, args).await
    }

    /// Wrapper to verify acquire_issuance_certificate signature.
    async fn _check_issuance<W: WalletInterface>(
        s: &WalletStorageManager,
        w: &W,
        a: &AuthId,
        args: &AcquireCertificateArgs,
    ) -> WalletResult<AcquireCertificateResult> {
        acquire_issuance_certificate(s, w, a, args).await
    }

    #[tokio::test]
    async fn test_certificate_functions_are_callable() {
        // This test exists solely to verify that the above wrapper functions
        // compile, confirming that the certificate functions accept the
        // expected argument types (WalletStorageManager, W: WalletInterface,
        // AuthId, AcquireCertificateArgs/ProveCertificateArgs).
        //
        // The wrapper functions are never called at runtime -- their existence
        // in the compiled test binary is the assertion.
    }

    #[tokio::test]
    async fn multi_field_certificate_preserves_order_through_serialization_and_signing() {
        let certifier_key = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .expect("valid certifier key");
        let certifier = certifier_key.to_public_key();
        let subject = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000002",
        )
        .expect("valid subject key")
        .to_public_key();
        let certifier_wallet = ProtoWallet::new(certifier_key);

        let ordered_fields = [
            ("field-zeta", "six"),
            ("field-alpha", "one"),
            ("field-middle", "four"),
            ("field-bravo", "two"),
            ("field-yankee", "five"),
            ("field-charlie", "three"),
            ("field-xray", "eight"),
            ("field-delta", "seven"),
            ("field-whiskey", "ten"),
            ("field-echo", "nine"),
            ("field-victor", "twelve"),
            ("field-foxtrot", "eleven"),
            ("field-uniform", "fourteen"),
            ("field-golf", "thirteen"),
            ("field-tango", "sixteen"),
            ("field-hotel", "fifteen"),
        ];
        let expected_order: Vec<&str> = ordered_fields.iter().map(|(name, _)| *name).collect();
        let fields = ordered_fields
            .into_iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();

        let acquire_args = AcquireCertificateArgs {
            cert_type: CertificateType([3; 32]),
            certifier,
            acquisition_protocol: AcquisitionProtocol::Direct,
            fields,
            serial_number: Some(SerialNumber([4; 32])),
            revocation_outpoint: Some(format!("{}.0", "00".repeat(32))),
            signature: None,
            certifier_url: None,
            keyring_revealer: None,
            keyring_for_subject: None,
            privileged: false,
            privileged_reason: None,
        };
        assert_eq!(
            acquire_args
                .fields
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            expected_order,
            "certificate acquisition construction changed field insertion order"
        );

        let mut certificate = SdkCertificate {
            cert_type: acquire_args.cert_type.clone(),
            serial_number: acquire_args
                .serial_number
                .clone()
                .expect("certificate serial number"),
            subject,
            certifier: acquire_args.certifier.clone(),
            revocation_outpoint: acquire_args.revocation_outpoint.clone(),
            fields: Some(acquire_args.fields.clone()),
            signature: None,
        };

        assert_eq!(
            certificate
                .fields
                .as_ref()
                .expect("certificate fields")
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            expected_order,
            "certificate construction changed field insertion order"
        );

        let unsigned_json = serde_json::to_string(&certificate).expect("serialize certificate");
        let unsigned_positions: Vec<usize> = expected_order
            .iter()
            .map(|name| {
                unsigned_json
                    .find(&format!(r#""{name}":"#))
                    .expect("serialized field name")
            })
            .collect();
        assert!(
            unsigned_positions.windows(2).all(|pair| pair[0] < pair[1]),
            "unsigned certificate changed field insertion order: {unsigned_json}"
        );

        AuthCertificate::sign(&mut certificate, &certifier_wallet)
            .await
            .expect("sign certificate");
        let signed_json =
            serde_json::to_string(&certificate).expect("serialize signed certificate");
        let signed_positions: Vec<usize> = expected_order
            .iter()
            .map(|name| {
                signed_json
                    .find(&format!(r#""{name}":"#))
                    .expect("serialized field name")
            })
            .collect();
        assert!(
            signed_positions.windows(2).all(|pair| pair[0] < pair[1]),
            "signed certificate changed field insertion order: {signed_json}"
        );
        assert!(
            AuthCertificate::verify(&certificate, &certifier_wallet)
                .await
                .expect("verify certificate signature"),
            "signed certificate must verify"
        );
    }
}

//! Negotiated wallet sync transfer v1 binary framing (BRC-40).
//!
//! Ported from `wallet-toolbox/src/storage/remoting/SyncTransfer.ts` and
//! `BinaryJson.ts`. Raw binary fields follow a 4-byte big-endian length-prefixed
//! UTF-8 JSON metadata header without base64 expansion; SHA-256 covers every
//! byte of the frame.

use std::future::Future;

use base64::Engine as _;
use indexmap::IndexMap;
use serde::Serialize;
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{WalletError, WalletResult};

/// Maximum total byte length of a single wallet sync transfer frame (64 MiB).
pub const SYNC_TRANSFER_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Maximum per-part byte length for chunked sync transfers (256 KiB).
pub const SYNC_TRANSFER_PART_BYTES: usize = 256 * 1024;

const MAX_NESTING_DEPTH: usize = 64;
const MAX_BINARY_FIELDS: usize = 4096;
const BINARY_TAG: &str = "$bsvBinary";
const BINARY_ENCODING: &str = "base64";
const ESCAPED_ENCODING: &str = "escaped";

/// Versioned transport capabilities for negotiated sync transfers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncTransferCapabilities {
    pub version: u32,
    pub max_bytes: usize,
    pub part_bytes: usize,
    pub inline_bytes: Option<usize>,
}

/// Transfer manifest describing a framed payload and its integrity digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncTransferManifest {
    pub transfer_id: String,
    pub digest: String,
    pub total_bytes: usize,
    pub part_bytes: usize,
    pub expires_at: i64,
}

/// Single chunk/part of a multi-part sync transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncTransferPart {
    pub offset: usize,
    pub bytes: Vec<u8>,
}

/// JSON-compatible value tree with first-class raw byte slices (`Bytes`),
/// preserving object key insertion order for deterministic framing.
#[derive(Debug, Clone, PartialEq)]
pub enum SyncTransferValue {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Bytes(Vec<u8>),
    Array(Vec<SyncTransferValue>),
    Object(IndexMap<String, SyncTransferValue>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum PathSegment {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone, Serialize)]
struct BinaryField {
    path: Vec<PathSegment>,
    length: usize,
}

#[derive(Serialize)]
struct HeaderEnvelope {
    version: u32,
    value: Value,
    fields: Vec<BinaryField>,
}

fn invalid_frame() -> WalletError {
    WalletError::InvalidParameter {
        parameter: "frame".to_string(),
        must_be: "Invalid wallet sync transfer frame".to_string(),
    }
}

fn is_tagged_binary(map: &Map<String, Value>) -> Option<&str> {
    if map.len() == 2 && map.get(BINARY_TAG).and_then(Value::as_str) == Some(BINARY_ENCODING) {
        map.get("data").and_then(Value::as_str)
    } else {
        None
    }
}

fn is_escaped_json(map: &Map<String, Value>) -> Option<&Vec<Value>> {
    if map.len() != 2 || map.get(BINARY_TAG).and_then(Value::as_str) != Some(ESCAPED_ENCODING) {
        return None;
    }
    let entries = map.get("entries")?.as_array()?;
    let valid = entries.iter().all(|entry| {
        entry
            .as_array()
            .is_some_and(|pair| pair.len() == 2 && pair[0].is_string())
    });
    valid.then_some(entries)
}

fn is_buffer_json(map: &Map<String, Value>) -> bool {
    map.len() == 2
        && map.get("type").and_then(Value::as_str) == Some("Buffer")
        && map.get("data").is_some_and(Value::is_array)
}

#[allow(clippy::manual_is_multiple_of)]
fn decode_base64_strict(input: &str) -> WalletResult<Vec<u8>> {
    if input.len() % 4 != 0 {
        return Err(WalletError::InvalidParameter {
            parameter: "data".to_string(),
            must_be: "Invalid base64 binary JSON value".to_string(),
        });
    }
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|_| WalletError::InvalidParameter {
            parameter: "data".to_string(),
            must_be: "Invalid base64 binary JSON value".to_string(),
        })
}

impl SyncTransferValue {
    /// Parse a binary-JSON-encoded `serde_json::Value` (decoding `$bsvBinary`
    /// base64 tags into `SyncTransferValue::Bytes` and unescaping literal
    /// `$bsvBinary` objects), matching TS `parseJsonRpc(json, true)`.
    pub fn from_binary_json(value: &Value) -> WalletResult<Self> {
        Self::from_binary_json_depth(value, 0)
    }

    fn from_binary_json_depth(value: &Value, depth: usize) -> WalletResult<Self> {
        if depth > MAX_NESTING_DEPTH {
            return Err(WalletError::InvalidParameter {
                parameter: "value".to_string(),
                must_be: "Wallet sync transfer nesting exceeds 64 levels".to_string(),
            });
        }
        match value {
            Value::Null => Ok(Self::Null),
            Value::Bool(b) => Ok(Self::Bool(*b)),
            Value::Number(n) => Ok(Self::Number(n.clone())),
            Value::String(s) => Ok(Self::String(s.clone())),
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::from_binary_json_depth(item, depth + 1)?);
                }
                Ok(Self::Array(out))
            }
            Value::Object(map) => {
                if let Some(b64) = is_tagged_binary(map) {
                    return Ok(Self::Bytes(decode_base64_strict(b64)?));
                }
                if let Some(entries) = is_escaped_json(map) {
                    let mut restored = IndexMap::with_capacity(entries.len());
                    for entry in entries {
                        let pair = entry.as_array().ok_or_else(invalid_frame)?;
                        let key = pair[0].as_str().ok_or_else(invalid_frame)?.to_string();
                        restored.insert(key, Self::from_binary_json_depth(&pair[1], depth + 1)?);
                    }
                    return Ok(Self::Object(restored));
                }
                let mut out = IndexMap::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), Self::from_binary_json_depth(v, depth + 1)?);
                }
                Ok(Self::Object(out))
            }
        }
    }

    /// Encode this value back to binary JSON (`$bsvBinary` tags for `Bytes`).
    pub fn to_binary_json(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(*b),
            Self::Number(n) => Value::Number(n.clone()),
            Self::String(s) => Value::String(s.clone()),
            Self::Bytes(bytes) => {
                let mut obj = Map::new();
                obj.insert(
                    BINARY_TAG.to_string(),
                    Value::String(BINARY_ENCODING.to_string()),
                );
                obj.insert(
                    "data".to_string(),
                    Value::String(base64::engine::general_purpose::STANDARD.encode(bytes)),
                );
                Value::Object(obj)
            }
            Self::Array(items) => Value::Array(items.iter().map(Self::to_binary_json).collect()),
            Self::Object(map) => {
                let mut obj = Map::with_capacity(map.len());
                for (k, v) in map {
                    obj.insert(k.clone(), v.to_binary_json());
                }
                if is_tagged_binary(&obj).is_some()
                    || is_escaped_json(&obj).is_some()
                    || is_buffer_json(&obj)
                {
                    let entries: Vec<Value> = obj
                        .into_iter()
                        .map(|(k, v)| Value::Array(vec![Value::String(k), v]))
                        .collect();
                    let mut escaped = Map::new();
                    escaped.insert(
                        BINARY_TAG.to_string(),
                        Value::String(ESCAPED_ENCODING.to_string()),
                    );
                    escaped.insert("entries".to_string(), Value::Array(entries));
                    Value::Object(escaped)
                } else {
                    Value::Object(obj)
                }
            }
        }
    }
}

/// Compute the lowercase hex SHA-256 digest covering every byte of a sync
/// transfer frame.
pub fn sync_transfer_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn visit_for_encode<'a>(
    value: &'a SyncTransferValue,
    path: &mut Vec<PathSegment>,
    fields: &mut Vec<BinaryField>,
    parts: &mut Vec<&'a [u8]>,
) -> WalletResult<Value> {
    if path.len() > MAX_NESTING_DEPTH {
        return Err(WalletError::InvalidParameter {
            parameter: "value".to_string(),
            must_be: "Wallet sync transfer nesting exceeds 64 levels".to_string(),
        });
    }
    match value {
        SyncTransferValue::Null => Ok(Value::Null),
        SyncTransferValue::Bool(b) => Ok(Value::Bool(*b)),
        SyncTransferValue::Number(n) => Ok(Value::Number(n.clone())),
        SyncTransferValue::String(s) => Ok(Value::String(s.clone())),
        SyncTransferValue::Bytes(bytes) => {
            fields.push(BinaryField {
                path: path.clone(),
                length: bytes.len(),
            });
            parts.push(bytes.as_slice());
            Ok(Value::Null)
        }
        SyncTransferValue::Array(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                path.push(PathSegment::Index(index));
                let encoded = visit_for_encode(item, path, fields, parts)?;
                path.pop();
                arr.push(encoded);
            }
            Ok(Value::Array(arr))
        }
        SyncTransferValue::Object(map) => {
            let mut obj = Map::with_capacity(map.len());
            for (key, entry) in map {
                path.push(PathSegment::Key(key.clone()));
                let encoded = visit_for_encode(entry, path, fields, parts)?;
                path.pop();
                obj.insert(key.clone(), encoded);
            }
            if is_tagged_binary(&obj).is_some()
                || is_escaped_json(&obj).is_some()
                || is_buffer_json(&obj)
            {
                let entries: Vec<Value> = obj
                    .into_iter()
                    .map(|(k, v)| Value::Array(vec![Value::String(k), v]))
                    .collect();
                let mut escaped = Map::new();
                escaped.insert(
                    BINARY_TAG.to_string(),
                    Value::String(ESCAPED_ENCODING.to_string()),
                );
                escaped.insert("entries".to_string(), Value::Array(entries));
                Ok(Value::Object(escaped))
            } else {
                Ok(Value::Object(obj))
            }
        }
    }
}

/// Encode a value as a negotiated wallet sync transfer v1 binary frame:
/// 4-byte big-endian header length + UTF-8 JSON header + concatenated raw bytes.
pub fn encode_sync_transfer(value: &SyncTransferValue) -> WalletResult<Vec<u8>> {
    let mut path = Vec::new();
    let mut fields = Vec::new();
    let mut parts: Vec<&[u8]> = Vec::new();
    let metadata = visit_for_encode(value, &mut path, &mut fields, &mut parts)?;
    if fields.len() > MAX_BINARY_FIELDS {
        return Err(WalletError::InvalidParameter {
            parameter: "fields".to_string(),
            must_be: "Too many binary fields in wallet sync transfer".to_string(),
        });
    }
    let header_bytes = serde_json::to_vec(&HeaderEnvelope {
        version: 1,
        value: metadata,
        fields,
    })
    .map_err(|e| WalletError::Internal(format!("sync transfer header serialize: {e}")))?;

    let parts_len: usize = parts.iter().map(|p| p.len()).sum();
    let total_len = 4usize
        .checked_add(header_bytes.len())
        .and_then(|n| n.checked_add(parts_len))
        .ok_or_else(|| WalletError::InvalidParameter {
            parameter: "frame".to_string(),
            must_be: "Wallet sync record exceeds the transfer size limit".to_string(),
        })?;
    if total_len > SYNC_TRANSFER_MAX_BYTES {
        return Err(WalletError::InvalidParameter {
            parameter: "frame".to_string(),
            must_be: "Wallet sync record exceeds the transfer size limit".to_string(),
        });
    }
    let header_len_u32 = u32::try_from(header_bytes.len()).map_err(|_| invalid_frame())?;
    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(&header_len_u32.to_be_bytes());
    frame.extend_from_slice(&header_bytes);
    drop(header_bytes);
    for part in parts {
        frame.extend_from_slice(part);
    }
    Ok(frame)
}

fn restore_binary_field(
    root: &mut SyncTransferValue,
    path: &[Value],
    bytes: Vec<u8>,
) -> WalletResult<()> {
    if path.is_empty() {
        if *root != SyncTransferValue::Null {
            return Err(invalid_frame());
        }
        *root = SyncTransferValue::Bytes(bytes);
        return Ok(());
    }
    let mut current = root;
    for (idx, seg) in path.iter().enumerate() {
        let is_last = idx + 1 == path.len();
        match seg {
            Value::String(key) => {
                let SyncTransferValue::Object(map) = current else {
                    return Err(invalid_frame());
                };
                let slot = map.get_mut(key).ok_or_else(invalid_frame)?;
                if is_last {
                    if *slot != SyncTransferValue::Null {
                        return Err(invalid_frame());
                    }
                    *slot = SyncTransferValue::Bytes(bytes);
                    return Ok(());
                }
                current = slot;
            }
            Value::Number(num) => {
                let Some(arr_idx) = num.as_u64().and_then(|n| usize::try_from(n).ok()) else {
                    return Err(invalid_frame());
                };
                let SyncTransferValue::Array(arr) = current else {
                    return Err(invalid_frame());
                };
                let slot = arr.get_mut(arr_idx).ok_or_else(invalid_frame)?;
                if is_last {
                    if *slot != SyncTransferValue::Null {
                        return Err(invalid_frame());
                    }
                    *slot = SyncTransferValue::Bytes(bytes);
                    return Ok(());
                }
                current = slot;
            }
            _ => return Err(invalid_frame()),
        }
    }
    Err(invalid_frame())
}

/// Decode and validate a negotiated wallet sync transfer v1 binary frame.
pub fn decode_sync_transfer(bytes: &[u8]) -> WalletResult<SyncTransferValue> {
    if bytes.len() < 4 || bytes.len() > SYNC_TRANSFER_MAX_BYTES {
        return Err(invalid_frame());
    }
    let header_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if header_len > bytes.len() - 4 {
        return Err(invalid_frame());
    }
    let header_str = std::str::from_utf8(&bytes[4..4 + header_len]).map_err(|_| invalid_frame())?;
    let header_json: Value = serde_json::from_str(header_str).map_err(|_| invalid_frame())?;
    let Value::Object(mut header_obj) = header_json else {
        return Err(invalid_frame());
    };
    if header_obj.get("version").and_then(Value::as_u64) != Some(1) {
        return Err(invalid_frame());
    }
    let fields_raw = match header_obj.remove("fields") {
        Some(Value::Array(arr)) => arr,
        _ => return Err(invalid_frame()),
    };
    if fields_raw.len() > MAX_BINARY_FIELDS {
        return Err(invalid_frame());
    }
    let mut parsed_fields: Vec<(Vec<Value>, usize)> = Vec::with_capacity(fields_raw.len());
    for field in fields_raw {
        let Value::Object(mut field_obj) = field else {
            return Err(invalid_frame());
        };
        let path = match field_obj.remove("path") {
            Some(Value::Array(arr)) => arr,
            _ => return Err(invalid_frame()),
        };
        if path.len() > MAX_NESTING_DEPTH {
            return Err(invalid_frame());
        }
        let len = field_obj
            .get("length")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(invalid_frame)?;
        parsed_fields.push((path, len));
    }
    let raw_value = header_obj.remove("value").unwrap_or(Value::Null);
    drop(header_obj);
    let mut decoded =
        SyncTransferValue::from_binary_json(&raw_value).map_err(|_| invalid_frame())?;
    drop(raw_value);

    let mut offset = 4 + header_len;
    for (path, len) in parsed_fields {
        if len > bytes.len() - offset {
            return Err(invalid_frame());
        }
        let slice = bytes[offset..offset + len].to_vec();
        restore_binary_field(&mut decoded, &path, slice)?;
        offset += len;
    }
    if offset != bytes.len() {
        return Err(invalid_frame());
    }
    Ok(decoded)
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate negotiated sync transfer capabilities.
pub fn validate_sync_transfer_capabilities(value: &SyncTransferCapabilities) -> WalletResult<()> {
    let inline_ok = value
        .inline_bytes
        .is_none_or(|b| (1024..=SYNC_TRANSFER_MAX_BYTES).contains(&b));
    if value.version != 1
        || value.max_bytes < 1
        || value.max_bytes > SYNC_TRANSFER_MAX_BYTES
        || value.part_bytes < 1024
        || value.part_bytes > SYNC_TRANSFER_PART_BYTES
        || !inline_ok
    {
        return Err(WalletError::InvalidParameter {
            parameter: "capabilities".to_string(),
            must_be: "Unsupported wallet sync transfer capabilities".to_string(),
        });
    }
    Ok(())
}

/// Validate a sync transfer manifest against negotiated capabilities and the
/// current epoch timestamp (in milliseconds).
pub fn validate_sync_transfer_manifest(
    value: &SyncTransferManifest,
    capabilities: &SyncTransferCapabilities,
    now_ms: i64,
) -> WalletResult<()> {
    if !is_lower_hex_64(&value.transfer_id)
        || !is_lower_hex_64(&value.digest)
        || value.total_bytes < 1
        || value.total_bytes > capabilities.max_bytes
        || value.part_bytes != capabilities.part_bytes
        || value.expires_at <= now_ms
    {
        return Err(WalletError::InvalidParameter {
            parameter: "manifest".to_string(),
            must_be: "Invalid wallet sync transfer manifest".to_string(),
        });
    }
    Ok(())
}

/// Reassemble, integrity-check, and decode a chunked sync transfer.
pub async fn receive_sync_transfer<F, Fut>(
    manifest: &SyncTransferManifest,
    mut read: F,
) -> WalletResult<SyncTransferValue>
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = WalletResult<SyncTransferPart>>,
{
    if manifest.total_bytes == 0
        || manifest.total_bytes > SYNC_TRANSFER_MAX_BYTES
        || manifest.part_bytes == 0
        || manifest.part_bytes > SYNC_TRANSFER_PART_BYTES
        || !is_lower_hex_64(&manifest.digest)
    {
        return Err(WalletError::InvalidParameter {
            parameter: "manifest".to_string(),
            must_be: "Invalid wallet sync transfer manifest".to_string(),
        });
    }

    // Grow incrementally as verified parts arrive rather than pre-allocating
    // the full `manifest.total_bytes` upfront from an untrusted manifest.
    let initial_cap = manifest.total_bytes.min(manifest.part_bytes);
    let mut bytes = Vec::with_capacity(initial_cap);
    let mut offset = 0usize;
    while offset < manifest.total_bytes {
        let part = read(offset).await?;
        let expected_len = manifest.part_bytes.min(manifest.total_bytes - offset);
        if part.offset != offset || part.bytes.len() != expected_len {
            return Err(WalletError::InvalidParameter {
                parameter: "part".to_string(),
                must_be: "Invalid wallet sync transfer part".to_string(),
            });
        }
        bytes.extend_from_slice(&part.bytes);
        offset += expected_len;
    }
    let actual_digest = sync_transfer_digest(&bytes);
    if !bool::from(actual_digest.as_bytes().ct_eq(manifest.digest.as_bytes())) {
        return Err(WalletError::Internal(
            "Wallet sync transfer integrity check failed".to_string(),
        ));
    }
    decode_sync_transfer(&bytes)
}

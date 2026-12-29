//! ARC broadcaster implementing PostBeefProvider.
//!
//! Ported from wallet-toolbox/src/services/providers/ARC.ts.
//! Handles BEEF V2 to V1 downgrade, callback URL/token support,
//! and API key authentication.

use async_trait::async_trait;
use futures::future::join_all;
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;
use serde_json;
use tracing;

use crate::services::providers::whats_on_chain::hex_to_bytes;
use crate::services::traits::{
    GetMerklePathProvider, GetStatusForTxidsProvider, PostBeefProvider, WalletServices,
};
use crate::services::types::{
    ArcConfig, GetMerklePathResult, GetStatusForTxidsResult, PostBeefResult, PostTxResultForTxid,
    StatusForTxidResult,
};

/// Classification of an ARC / Arcade rejection or non-acceptance response.
///
/// Mirrors TS `arcadeStatus.ts` (`classifyArcadeRejection`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcadeRejectionKind {
    /// Confirmed or strongly indicated double-spend / mempool conflict.
    DoubleSpend,
    /// Transient service, auth, rate-limit, timeout, or orphan-mempool error
    /// where the transaction may still be valid and must NOT be failed.
    Transient,
    /// Definitive transaction rejection (e.g., INVALID, MALFORMED, REJECTED).
    Terminal,
}

/// Returns true iff `tx_status` represents explicit network acceptance by ARC / Arcade.
///
/// Mirrors TS `arcadeStatus.ts` (`isNetworkAcceptance`) + `#1547`.
pub fn is_accepted_tx_status(tx_status: &str) -> bool {
    matches!(
        tx_status,
        "RECEIVED"
            | "SENT_TO_NETWORK"
            | "ANNOUNCED_TO_NETWORK"
            | "ACCEPTED_BY_NETWORK"
            | "SEEN_ON_NETWORK"
            | "SEEN_MULTIPLE_NODES"
            | "STORED"
            | "MINED"
            | "IMMUTABLE"
            | "STUMP_PROCESSING"
    )
}

/// Returns true iff `tx_status` indicates the transaction has been mined into a block.
pub fn is_mined_tx_status(tx_status: &str) -> bool {
    matches!(tx_status, "MINED" | "IMMUTABLE")
}

/// Returns true iff `tx_status` explicitly indicates a double-spend attempt.
pub fn is_double_spend_tx_status(tx_status: &str) -> bool {
    tx_status == "DOUBLE_SPEND_ATTEMPTED"
}

/// Returns true iff `tx_status` indicates an orphan-mempool status (transient).
pub fn is_orphan_mempool_tx_status(tx_status: &str) -> bool {
    tx_status == "SEEN_IN_ORPHAN_MEMPOOL"
}

/// Returns true iff `tx_status` represents a definitive invalid/rejected verdict.
pub fn is_invalid_tx_status(tx_status: &str) -> bool {
    matches!(tx_status, "INVALID" | "MALFORMED" | "REJECTED")
}

/// Classify a non-accepted ARC / Arcade response into `DoubleSpend`, `Transient`, or `Terminal`.
///
/// Auth failures (401/403), rate limits (429), timeouts (408/476), 5xx errors,
/// orphan-mempool responses, and unrecognized/empty statuses are classified as
/// `Transient` (`service_error = true`) so valid wallet transactions and their
/// UTXOs are never destroyed by infrastructure or credential issues.
pub fn classify_arcade_rejection(
    tx_status: &str,
    http_status: Option<u16>,
    extra_info: Option<&str>,
    competing_txs: Option<&[String]>,
) -> ArcadeRejectionKind {
    let extra_lower = extra_info.unwrap_or("").to_ascii_lowercase();

    if is_double_spend_tx_status(tx_status)
        || competing_txs.is_some_and(|c| !c.is_empty())
        || extra_lower.contains("double spend")
        || extra_lower.contains("double-spend")
        || extra_lower.contains("txn-mempool-conflict")
        || extra_lower.contains("mempool-conflict")
    {
        return ArcadeRejectionKind::DoubleSpend;
    }

    if is_orphan_mempool_tx_status(tx_status) {
        return ArcadeRejectionKind::Transient;
    }

    if let Some(code) = http_status {
        if matches!(code, 401 | 403 | 408 | 429 | 476) || code >= 500 {
            return ArcadeRejectionKind::Transient;
        }
    }

    if extra_lower.contains("timeout")
        || extra_lower.contains("temporarily")
        || extra_lower.contains("rate limit")
        || extra_lower.contains("service unavailable")
        || extra_lower.contains("bad gateway")
        || extra_lower.contains("gateway timeout")
        || extra_lower.contains("connection reset")
        || extra_lower.contains("try again")
        || extra_lower.contains("overload")
        || extra_lower.contains("unauthorized")
        || extra_lower.contains("forbidden")
    {
        return ArcadeRejectionKind::Transient;
    }

    if is_invalid_tx_status(tx_status) {
        return ArcadeRejectionKind::Terminal;
    }

    if let Some(code) = http_status {
        if (400..500).contains(&code) {
            return ArcadeRejectionKind::Terminal;
        }
    }

    // Fail-closed as transient/service_error on unknown or empty txStatus
    ArcadeRejectionKind::Transient
}

/// Classify a single ARC/Arcade broadcast HTTP response into `(PostTxResultForTxid, Option<error_desc>)`.
pub fn classify_post_tx_response(
    txid: &str,
    http_status: reqwest::StatusCode,
    tx_status: &str,
    extra_info: Option<&str>,
    block_hash: Option<String>,
    block_height: Option<u32>,
    competing_txs: Option<Vec<String>>,
) -> (PostTxResultForTxid, Option<String>) {
    if http_status.is_success() && is_accepted_tx_status(tx_status) {
        return (
            PostTxResultForTxid {
                txid: txid.to_string(),
                status: "success".to_string(),
                already_known: None,
                double_spend: None,
                block_hash,
                block_height,
                competing_txs: None,
                service_error: None,
                orphan_mempool: None,
            },
            None,
        );
    }

    let kind = classify_arcade_rejection(
        tx_status,
        Some(http_status.as_u16()),
        extra_info,
        competing_txs.as_deref(),
    );
    let is_orphan = is_orphan_mempool_tx_status(tx_status);

    let (double_spend, service_error, orphan_mempool) = match kind {
        ArcadeRejectionKind::DoubleSpend => (Some(true), None, None),
        ArcadeRejectionKind::Transient => {
            if is_orphan {
                (None, None, Some(true))
            } else {
                (None, Some(true), None)
            }
        }
        ArcadeRejectionKind::Terminal => (None, None, None),
    };

    let err_desc = match (tx_status.is_empty(), extra_info.filter(|s| !s.is_empty())) {
        (false, Some(info)) => format!("HTTP {} {tx_status}: {info}", http_status.as_u16()),
        (false, None) => format!("HTTP {} {tx_status}", http_status.as_u16()),
        (true, Some(info)) => format!("HTTP {}: {info}", http_status.as_u16()),
        (true, None) => format!(
            "HTTP {} (missing or unrecognized txStatus)",
            http_status.as_u16()
        ),
    };

    (
        PostTxResultForTxid {
            txid: txid.to_string(),
            status: "error".to_string(),
            already_known: None,
            double_spend,
            block_hash,
            block_height,
            competing_txs,
            service_error,
            orphan_mempool,
        },
        Some(err_desc),
    )
}

/// ARC API JSON response structure for POST /v1/tx.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArcResponse {
    #[serde(default)]
    txid: String,
    #[serde(default)]
    extra_info: Option<String>,
    #[serde(default)]
    tx_status: Option<String>,
    #[serde(default)]
    block_hash: Option<String>,
    #[serde(default)]
    block_height: Option<u32>,
    #[serde(default)]
    competing_txs: Option<Vec<String>>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

/// ARC API JSON response structure for GET /v1/tx/{txid}.
///
/// Matches TS SDK's `ArcMinerGetTxData` interface.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct ArcGetTxData {
    #[serde(default)]
    txid: String,
    #[serde(default)]
    tx_status: Option<String>,
    #[serde(default)]
    block_hash: Option<String>,
    #[serde(default)]
    block_height: Option<u32>,
    #[serde(default)]
    merkle_path: Option<String>,
    #[serde(default)]
    competing_txs: Option<Vec<String>>,
    #[serde(default)]
    extra_info: Option<String>,
}

/// ARC transaction broadcaster.
///
/// Named `ArcProvider` to avoid conflict with `std::sync::Arc`.
/// Implements `PostBeefProvider`, `GetMerklePathProvider`, and `GetStatusForTxidsProvider`.
pub struct ArcProvider {
    name: String,
    base_url: String,
    config: ArcConfig,
    client: reqwest::Client,
}

enum ArcLookupResult {
    Found(ArcGetTxData),
    NotFound,
    Error(String),
}

impl ArcProvider {
    /// Create a new ARC provider.
    pub fn new(name: &str, base_url: &str, config: ArcConfig, client: reqwest::Client) -> Self {
        Self {
            name: name.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            config,
            client,
        }
    }

    /// Build request headers from the ARC configuration.
    ///
    /// Exposed as a standalone function for testability.
    pub fn build_headers(&self) -> HeaderMap {
        build_arc_headers(&self.config)
    }

    /// Query ARC for the status of a recently submitted transaction.
    ///
    /// Matches TS SDK's `getTxData(txid)` — calls `GET /v1/tx/{txid}`.
    /// Only works for recently submitted txids (ARC doesn't keep full history).
    async fn fetch_tx_data(&self, txid: &str) -> ArcLookupResult {
        let url = format!("{}/v1/tx/{}", self.base_url, txid);
        let headers = self.build_headers();

        match self
            .client
            .get(&url)
            .headers(headers)
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await
        {
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => {
                ArcLookupResult::NotFound
            }
            Ok(resp) if resp.status().is_success() => {
                match crate::utility::http::read_json_capped::<ArcGetTxData>(
                    resp,
                    crate::utility::http::MAX_JSON_BODY_BYTES,
                )
                .await
                {
                    Ok(data) => ArcLookupResult::Found(data),
                    Err(e) => ArcLookupResult::Error(format!("Failed to parse ARC tx data: {e}")),
                }
            }
            Ok(resp) => {
                let status = resp.status();
                tracing::debug!(txid = txid, status = %status, "get_tx_data: non-success status");
                ArcLookupResult::Error(format!("ARC GET /v1/tx/{txid} returned {status}"))
            }
            Err(e) => {
                tracing::debug!(txid = txid, error = %e, "get_tx_data: request failed");
                ArcLookupResult::Error(format!("ARC request failed: {e}"))
            }
        }
    }

    async fn get_tx_data(&self, txid: &str) -> Option<ArcGetTxData> {
        match self.fetch_tx_data(txid).await {
            ArcLookupResult::Found(d) => Some(d),
            _ => None,
        }
    }
}

/// Build the HTTP headers for an ARC request from the given config.
///
/// Extracted as a pub(crate) helper so it can be unit-tested independently.
pub fn build_arc_headers(config: &ArcConfig) -> HeaderMap {
    let mut headers = HeaderMap::new();

    headers.insert("Content-Type", HeaderValue::from_static("application/json"));

    headers.insert(
        "XDeployment-ID",
        HeaderValue::from_str(&config.deployment_id)
            .unwrap_or_else(|_| HeaderValue::from_static("wallet-toolbox")),
    );

    if let Some(ref api_key) = config.api_key {
        if !api_key.is_empty() {
            if let Ok(val) = HeaderValue::from_str(&format!("Bearer {api_key}")) {
                headers.insert("Authorization", val);
            }
        }
    }

    if let Some(ref callback_url) = config.callback_url {
        if !callback_url.is_empty() {
            if let Ok(val) = HeaderValue::from_str(callback_url) {
                headers.insert("X-CallbackUrl", val);
            }
        }
    }

    if let Some(ref callback_token) = config.callback_token {
        if !callback_token.is_empty() {
            if let Ok(val) = HeaderValue::from_str(callback_token) {
                headers.insert("X-CallbackToken", val);
            }
        }
    }

    // Additional custom headers (matches TS SDK's `headers` field).
    if let Some(ref custom_headers) = config.headers {
        for (key, value) in custom_headers {
            if let Ok(val) = HeaderValue::from_str(value) {
                if let Ok(name) = reqwest::header::HeaderName::from_bytes(key.as_bytes()) {
                    headers.insert(name, val);
                }
            }
        }
    }

    headers
}

/// Attempt to downgrade BEEF V2 to V1 format for the ARC post body.
///
/// TS counterpart: ARC.ts `postBeef` (wallet-toolbox), which posts a PLAIN
/// (never Atomic-framed) BEEF and prefers V1 when nothing in the BEEF needs
/// V2's txid-only entries.
///
/// Decides by PARSING the BEEF and reading its version — not by sniffing
/// leading bytes, which misclassified Atomic-framed input (`0x01010101` +
/// subject txid before the inner version) as "not V2" and posted the atomic
/// frame through to ARC.
///
///   * V2, no txid-only entries → re-serialized as plain V1.
///   * V2 with txid-only entries → cannot downgrade; still re-framed plain
///     if the input carried an atomic prefix.
///   * plain V1 → returned unchanged, byte-for-byte.
///   * Atomic-framed V1 → re-serialized plain (frame stripped).
///   * unparseable → returned unchanged (the post will fail loudly at ARC).
pub fn maybe_downgrade_beef_v2(beef: &[u8]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(beef);
    let parsed_beef = match bsv::transaction::Beef::from_binary(&mut cursor) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!("Failed to parse BEEF for V2 downgrade check: {}", e);
            return beef.to_vec();
        }
    };

    let was_atomic = parsed_beef.atomic_txid.is_some();
    let has_txid_only = parsed_beef.txs.iter().any(|btx| btx.is_txid_only());

    if parsed_beef.version == bsv::transaction::beef::BEEF_V1 && !was_atomic {
        // Already the target shape — keep the exact bytes.
        return beef.to_vec();
    }
    if has_txid_only && !was_atomic {
        // V2 with txid-only entries and already plain — cannot downgrade.
        return beef.to_vec();
    }

    let mut out_beef = parsed_beef;
    out_beef.atomic_txid = None; // broadcast copy is plain, never Atomic-framed
    if !has_txid_only {
        out_beef.version = bsv::transaction::beef::BEEF_V1;
    }
    let mut out = Vec::new();
    match out_beef.to_binary(&mut out) {
        Ok(()) => {
            tracing::debug!(
                "Reframed BEEF for ARC ({} bytes -> {} bytes, atomic: {}, v1: {})",
                beef.len(),
                out.len(),
                was_atomic,
                !has_txid_only
            );
            out
        }
        Err(e) => {
            tracing::warn!("Failed to serialize downgraded BEEF: {}", e);
            beef.to_vec()
        }
    }
}

/// Build the JSON body for an ARC `POST /v1/tx` request.
///
/// Returns `{ "rawTx": "<hex>" }` matching TS SDK's `postRawTx` data format.
/// The TS wallet-toolbox sends BEEF as hex inside JSON with
/// `Content-Type: application/json`, NOT as binary with `application/octet-stream`.
pub fn build_arc_post_body(beef_bytes: &[u8]) -> serde_json::Value {
    let beef_hex = beef_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    serde_json::json!({ "rawTx": beef_hex })
}

#[async_trait]
impl PostBeefProvider for ArcProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn post_beef(&self, beef: &[u8], txids: &[String]) -> PostBeefResult {
        // Attempt BEEF V2 -> V1 downgrade (matches TS wallet-toolbox pattern)
        let beef_bytes = maybe_downgrade_beef_v2(beef);

        // Build JSON body { "rawTx": <hex> } matching TS SDK postRawTx.
        let json_body = build_arc_post_body(&beef_bytes);

        let url = format!("{}/v1/tx", self.base_url);
        let headers = self.build_headers();

        let result = self
            .client
            .post(&url)
            .headers(headers)
            .json(&json_body)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await;

        match result {
            Ok(response) => {
                let status_code = response.status();
                match crate::utility::http::read_json_capped::<ArcResponse>(
                    response,
                    crate::utility::http::MAX_JSON_BODY_BYTES,
                )
                .await
                {
                    Ok(arc_resp) => {
                        let tx_status = arc_resp.tx_status.unwrap_or_default();
                        let extra_info = arc_resp.extra_info.or(arc_resp.detail).or(arc_resp.title);
                        let primary_txid = if arc_resp.txid.is_empty() {
                            txids.first().cloned().unwrap_or_default()
                        } else {
                            arc_resp.txid.clone()
                        };

                        let (primary_result, mut first_error) = classify_post_tx_response(
                            &primary_txid,
                            status_code,
                            &tx_status,
                            extra_info.as_deref(),
                            arc_resp.block_hash,
                            arc_resp.block_height,
                            arc_resp.competing_txs,
                        );

                        let mut overall_status = primary_result.status.clone();
                        let mut txid_results = vec![primary_result];

                        // For additional txids (multi-tx BEEF), query ARC for their status.
                        // Matches TS SDK's postBeef pattern: postRawTx for first, getTxData for rest.
                        for txid in txids {
                            if *txid == primary_txid {
                                continue;
                            }
                            let extra_result = if let Some(data) = self.get_tx_data(txid).await {
                                let data_status = data.tx_status.unwrap_or_default();
                                let (tr, err_desc) = classify_post_tx_response(
                                    txid,
                                    reqwest::StatusCode::OK,
                                    &data_status,
                                    data.extra_info.as_deref(),
                                    data.block_hash,
                                    data.block_height,
                                    data.competing_txs,
                                );
                                if tr.status != "success" {
                                    overall_status = "error".to_string();
                                    if first_error.is_none() {
                                        first_error = err_desc;
                                    }
                                }
                                tr
                            } else {
                                overall_status = "error".to_string();
                                if first_error.is_none() {
                                    first_error = Some(format!(
                                        "ARC did not return status for additional txid {txid}"
                                    ));
                                }
                                PostTxResultForTxid {
                                    txid: txid.clone(),
                                    status: "error".to_string(),
                                    already_known: None,
                                    double_spend: None,
                                    block_hash: None,
                                    block_height: None,
                                    competing_txs: None,
                                    service_error: Some(true),
                                    orphan_mempool: None,
                                }
                            };
                            txid_results.push(extra_result);
                        }

                        PostBeefResult {
                            name: self.name.clone(),
                            status: overall_status,
                            error: first_error,
                            txid_results,
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            "[{}] Failed to parse ARC response (status {}): {}",
                            self.name,
                            status_code,
                            e
                        );
                        PostBeefResult {
                            name: self.name.clone(),
                            status: "error".to_string(),
                            error: Some(format!("HTTP {status_code} - parse error: {e}")),
                            txid_results: txids
                                .iter()
                                .map(|txid| PostTxResultForTxid {
                                    txid: txid.clone(),
                                    status: "error".to_string(),
                                    already_known: None,
                                    double_spend: None,
                                    block_hash: None,
                                    block_height: None,
                                    competing_txs: None,
                                    service_error: Some(true),
                                    orphan_mempool: None,
                                })
                                .collect(),
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!("[{}] ARC request failed: {}", self.name, e);
                PostBeefResult {
                    name: self.name.clone(),
                    status: "error".to_string(),
                    error: Some(format!("Request failed: {e}")),
                    txid_results: txids
                        .iter()
                        .map(|txid| PostTxResultForTxid {
                            txid: txid.clone(),
                            status: "error".to_string(),
                            already_known: None,
                            double_spend: None,
                            block_hash: None,
                            block_height: None,
                            competing_txs: None,
                            service_error: Some(true),
                            orphan_mempool: None,
                        })
                        .collect(),
                }
            }
        }
    }
}

#[async_trait]
impl GetMerklePathProvider for ArcProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn get_merkle_path(
        &self,
        txid: &str,
        services: &dyn WalletServices,
    ) -> GetMerklePathResult {
        match self.fetch_tx_data(txid).await {
            ArcLookupResult::NotFound => GetMerklePathResult {
                name: Some(self.name.clone()),
                ..Default::default()
            },
            ArcLookupResult::Error(err) => GetMerklePathResult {
                name: Some(self.name.clone()),
                error: Some(err),
                ..Default::default()
            },
            ArcLookupResult::Found(data) => {
                let mp_hex = match data.merkle_path.filter(|s| !s.is_empty()) {
                    Some(h) => h,
                    None => {
                        return GetMerklePathResult {
                            name: Some(self.name.clone()),
                            ..Default::default()
                        };
                    }
                };
                let mp_bytes = match hex_to_bytes(&mp_hex) {
                    Ok(b) => b,
                    Err(e) => {
                        return GetMerklePathResult {
                            name: Some(self.name.clone()),
                            error: Some(format!("Invalid ARC merklePath hex: {e}")),
                            ..Default::default()
                        };
                    }
                };
                let header = if let Some(ref block_hash) = data.block_hash {
                    if !block_hash.is_empty() {
                        match services.hash_to_header(block_hash).await {
                            Ok(h) => Some(h),
                            Err(e) => {
                                return GetMerklePathResult {
                                    name: Some(self.name.clone()),
                                    error: Some(format!("hashToHeader failed: {e}")),
                                    ..Default::default()
                                };
                            }
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                GetMerklePathResult {
                    name: Some(self.name.clone()),
                    merkle_path: Some(mp_bytes),
                    header,
                    error: None,
                }
            }
        }
    }
}

#[async_trait]
impl GetStatusForTxidsProvider for ArcProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn get_status_for_txids(&self, txids: &[String]) -> GetStatusForTxidsResult {
        let mut results = Vec::with_capacity(txids.len());
        for chunk in txids.chunks(4) {
            let futs = chunk.iter().map(|txid| async move {
                let lookup = self.fetch_tx_data(txid).await;
                (txid.clone(), lookup)
            });
            for (txid, lookup) in join_all(futs).await {
                match lookup {
                    ArcLookupResult::Error(err) => {
                        return GetStatusForTxidsResult {
                            name: self.name.clone(),
                            status: "error".to_string(),
                            error: Some(err),
                            results: Vec::new(),
                        };
                    }
                    ArcLookupResult::NotFound => {
                        results.push(StatusForTxidResult {
                            txid,
                            status: "unknown".to_string(),
                            depth: None,
                        });
                    }
                    ArcLookupResult::Found(data) => {
                        let tx_status = data.tx_status.as_deref().unwrap_or("");
                        if is_mined_tx_status(tx_status) {
                            results.push(StatusForTxidResult {
                                txid,
                                status: "mined".to_string(),
                                depth: Some(1),
                            });
                        } else if is_accepted_tx_status(tx_status) {
                            results.push(StatusForTxidResult {
                                txid,
                                status: "known".to_string(),
                                depth: Some(0),
                            });
                        } else {
                            results.push(StatusForTxidResult {
                                txid,
                                status: "unknown".to_string(),
                                depth: None,
                            });
                        }
                    }
                }
            }
        }

        GetStatusForTxidsResult {
            name: self.name.clone(),
            status: "success".to_string(),
            error: None,
            results,
        }
    }
}

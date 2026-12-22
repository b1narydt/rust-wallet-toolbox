//! Arcade broadcaster implementing the Teranode-native `/tx` transport.

use async_trait::async_trait;
use bsv::transaction::Beef;
use futures::future::join_all;
use reqwest::header::HeaderMap;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

use crate::services::providers::whats_on_chain::hex_to_bytes;
use crate::services::traits::{
    GetMerklePathProvider, GetStatusForTxidsProvider, PostBeefProvider, WalletServices,
};
use crate::services::types::{
    ArcConfig, GetMerklePathResult, GetStatusForTxidsResult, PostBeefResult, PostTxResultForTxid,
    StatusForTxidResult,
};

use super::arc::{
    build_arc_headers, classify_post_tx_response, is_accepted_tx_status, is_mined_tx_status,
};

const ARCADE_POST_BEEF_CONCURRENCY: usize = 4;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArcadeResponse {
    #[serde(default)]
    txid: String,
    #[serde(default)]
    tx_status: String,
    #[serde(default)]
    extra_info: Option<String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    block_hash: Option<String>,
    #[serde(default)]
    block_height: Option<u32>,
    #[serde(default)]
    merkle_path: Option<String>,
    #[serde(default)]
    competing_txs: Option<Vec<String>>,
}

enum ArcadeLookupResult {
    Found(ArcadeResponse),
    NotFound,
    Error(String),
}

/// Broadcasts each requested BEEF transaction to Arcade as Extended Format.
pub struct ArcadeProvider {
    base_url: String,
    config: ArcConfig,
    client: reqwest::Client,
}

impl ArcadeProvider {
    pub fn new(base_url: &str, config: ArcConfig, client: reqwest::Client) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            config,
            client,
        }
    }

    pub fn build_headers(&self) -> HeaderMap {
        build_arc_headers(&self.config)
    }

    fn error_result(txid: &str) -> PostTxResultForTxid {
        PostTxResultForTxid {
            txid: txid.to_string(),
            status: "error".to_string(),
            already_known: None,
            double_spend: None,
            block_hash: None,
            block_height: None,
            competing_txs: None,
            service_error: Some(true),
            orphan_mempool: None,
        }
    }

    async fn fetch_tx_status(&self, txid: &str) -> ArcadeLookupResult {
        let url = format!("{}/tx/{txid}", self.base_url);
        let resp = match self
            .client
            .get(&url)
            .headers(self.build_headers())
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => return ArcadeLookupResult::Error(format!("Arcade request failed: {e}")),
        };

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return ArcadeLookupResult::NotFound;
        }
        if !resp.status().is_success() {
            return ArcadeLookupResult::Error(format!(
                "Arcade GET /tx/{txid} returned {}",
                resp.status()
            ));
        }

        match crate::utility::http::read_json_capped::<ArcadeResponse>(
            resp,
            crate::utility::http::MAX_JSON_BODY_BYTES,
        )
        .await
        {
            Ok(body) => ArcadeLookupResult::Found(body),
            Err(e) => ArcadeLookupResult::Error(format!("Failed to parse Arcade tx status: {e}")),
        }
    }

    async fn post_ef(&self, txid: &str, ef_hex: String) -> (PostTxResultForTxid, Option<String>) {
        let response = self
            .client
            .post(format!("{}/tx", self.base_url))
            .headers(self.build_headers())
            .json(&serde_json::json!({ "rawTx": ef_hex }))
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await;

        let response = match response {
            Ok(response) => response,
            Err(e) => {
                return (
                    Self::error_result(txid),
                    Some(format!("Arcade HTTP request failed for {txid}: {e}")),
                );
            }
        };
        let status = response.status();
        let body = match crate::utility::http::read_json_capped::<ArcadeResponse>(
            response,
            crate::utility::http::MAX_JSON_BODY_BYTES,
        )
        .await
        {
            Ok(body) => body,
            Err(e) => {
                // On non-JSON auth/server error responses (e.g. plain-text 401/403/502),
                // classify as transient service_error with accurate HTTP status.
                let (tr, err) = classify_post_tx_response(
                    txid,
                    status,
                    "",
                    Some(&format!("non-JSON response ({e})")),
                    None,
                    None,
                    None,
                );
                return (tr, err);
            }
        };

        let result_txid = if body.txid.is_empty() {
            txid.to_string()
        } else {
            body.txid
        };
        let extra_info = body.extra_info.or(body.detail).or(body.title);

        classify_post_tx_response(
            &result_txid,
            status,
            &body.tx_status,
            extra_info.as_deref(),
            body.block_hash,
            body.block_height,
            body.competing_txs,
        )
    }
}

#[async_trait]
impl PostBeefProvider for ArcadeProvider {
    fn name(&self) -> &str {
        "ArcadeBeef"
    }

    async fn post_beef(&self, beef: &[u8], txids: &[String]) -> PostBeefResult {
        let parsed = Beef::from_binary(&mut std::io::Cursor::new(beef));
        let mut result = PostBeefResult {
            name: PostBeefProvider::name(self).to_string(),
            status: "success".to_string(),
            error: None,
            txid_results: Vec::with_capacity(txids.len()),
        };

        let parsed = match parsed {
            Ok(parsed) => parsed,
            Err(error) => {
                result.status = "error".to_string();
                result.error = Some(format!("Failed to parse BEEF: {error}"));
                result.txid_results = txids.iter().map(|txid| Self::error_result(txid)).collect();
                return result;
            }
        };

        let txid_set: HashSet<&str> = txids.iter().map(String::as_str).collect();
        let prepared: Vec<_> = txids
            .iter()
            .map(|txid| {
                let transaction = parsed.find_atomic_transaction(txid);
                let dependencies = transaction
                    .as_ref()
                    .map(|tx| {
                        tx.inputs
                            .iter()
                            .filter_map(|input| input.source_txid.as_deref())
                            .filter(|source_txid| {
                                *source_txid != txid && txid_set.contains(source_txid)
                            })
                            .map(str::to_string)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let ef_hex = transaction.and_then(|tx| tx.to_hex_ef().ok());
                (txid, ef_hex, dependencies)
            })
            .collect();
        let index_by_txid: HashMap<&str, usize> = txids
            .iter()
            .enumerate()
            .map(|(index, txid)| (txid.as_str(), index))
            .collect();
        let mut pending: HashSet<usize> = (0..prepared.len()).collect();
        let mut txid_results: Vec<Option<(PostTxResultForTxid, Option<String>)>> =
            (0..prepared.len()).map(|_| None).collect();

        while !pending.is_empty() {
            let mut ready: Vec<usize> = pending
                .iter()
                .copied()
                .filter(|index| {
                    prepared[*index].2.iter().all(|dependency| {
                        index_by_txid
                            .get(dependency.as_str())
                            .is_none_or(|dependency_index| !pending.contains(dependency_index))
                    })
                })
                .collect();
            ready.sort_unstable();
            if ready.is_empty() {
                ready.push(*pending.iter().min().expect("pending is non-empty"));
            }

            for chunk in ready.chunks(ARCADE_POST_BEEF_CONCURRENCY) {
                let prepared = &prepared;
                let parsed_ref = &parsed;
                let posts = chunk.iter().copied().map(|index| async move {
                    let (txid, ef_hex, _) = &prepared[index];
                    let tx_outcome = match ef_hex {
                        Some(ef_hex) => self.post_ef(txid, ef_hex.clone()).await,
                        None => (
                            Self::error_result(txid),
                            Some(body_error_description(
                                txid,
                                parsed_ref.find_txid(txid).is_some(),
                            )),
                        ),
                    };
                    (index, tx_outcome)
                });
                for (index, tx_outcome) in join_all(posts).await {
                    txid_results[index] = Some(tx_outcome);
                }
            }

            for index in ready {
                pending.remove(&index);
            }
        }

        let mut first_error: Option<String> = None;
        result.txid_results = txid_results
            .into_iter()
            .enumerate()
            .map(|(index, tx_outcome)| match tx_outcome {
                Some((tr, err_desc)) => {
                    if tr.status != "success" && first_error.is_none() {
                        first_error = err_desc
                            .or_else(|| Some(format!("Arcade rejected transaction {}", tr.txid)));
                    }
                    tr
                }
                None => {
                    let txid = txids[index].as_str();
                    if first_error.is_none() {
                        first_error = Some(format!("No broadcast result produced for {txid}"));
                    }
                    Self::error_result(txid)
                }
            })
            .collect();

        if result
            .txid_results
            .iter()
            .any(|tx_result| tx_result.status != "success")
        {
            result.status = "error".to_string();
            result.error = first_error;
        }

        result
    }
}

#[async_trait]
impl GetMerklePathProvider for ArcadeProvider {
    fn name(&self) -> &str {
        "Arcade"
    }

    async fn get_merkle_path(
        &self,
        txid: &str,
        services: &dyn WalletServices,
    ) -> GetMerklePathResult {
        match self.fetch_tx_status(txid).await {
            ArcadeLookupResult::NotFound => GetMerklePathResult {
                name: Some("Arcade".to_string()),
                ..Default::default()
            },
            ArcadeLookupResult::Error(err) => GetMerklePathResult {
                name: Some("Arcade".to_string()),
                error: Some(err),
                ..Default::default()
            },
            ArcadeLookupResult::Found(body) => {
                let mp_hex = match body.merkle_path.filter(|s| !s.is_empty()) {
                    Some(h) => h,
                    None => {
                        return GetMerklePathResult {
                            name: Some("Arcade".to_string()),
                            ..Default::default()
                        };
                    }
                };
                let mp_bytes = match hex_to_bytes(&mp_hex) {
                    Ok(b) => b,
                    Err(e) => {
                        return GetMerklePathResult {
                            name: Some("Arcade".to_string()),
                            error: Some(format!("Invalid Arcade merklePath hex: {e}")),
                            ..Default::default()
                        };
                    }
                };
                let header = if let Some(ref block_hash) = body.block_hash {
                    if !block_hash.is_empty() {
                        match services.hash_to_header(block_hash).await {
                            Ok(h) => Some(h),
                            Err(e) => {
                                return GetMerklePathResult {
                                    name: Some("Arcade".to_string()),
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
                    name: Some("Arcade".to_string()),
                    merkle_path: Some(mp_bytes),
                    header,
                    error: None,
                }
            }
        }
    }
}

#[async_trait]
impl GetStatusForTxidsProvider for ArcadeProvider {
    fn name(&self) -> &str {
        "Arcade"
    }

    async fn get_status_for_txids(&self, txids: &[String]) -> GetStatusForTxidsResult {
        let mut results = Vec::with_capacity(txids.len());
        for chunk in txids.chunks(ARCADE_POST_BEEF_CONCURRENCY) {
            let futs = chunk.iter().map(|txid| async move {
                let lookup = self.fetch_tx_status(txid).await;
                (txid.clone(), lookup)
            });
            for (txid, lookup) in join_all(futs).await {
                match lookup {
                    ArcadeLookupResult::Error(err) => {
                        return GetStatusForTxidsResult {
                            name: "Arcade".to_string(),
                            status: "error".to_string(),
                            error: Some(err),
                            results: Vec::new(),
                        };
                    }
                    ArcadeLookupResult::NotFound => {
                        results.push(StatusForTxidResult {
                            txid,
                            status: "unknown".to_string(),
                            depth: None,
                        });
                    }
                    ArcadeLookupResult::Found(body) => {
                        if is_mined_tx_status(&body.tx_status) {
                            results.push(StatusForTxidResult {
                                txid,
                                status: "mined".to_string(),
                                depth: Some(1),
                            });
                        } else if is_accepted_tx_status(&body.tx_status) {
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
            name: "Arcade".to_string(),
            status: "success".to_string(),
            error: None,
            results,
        }
    }
}

fn body_error_description(txid: &str, found: bool) -> String {
    if found {
        format!("Could not build Extended Format transaction {txid}")
    } else {
        format!("Transaction {txid} not found in BEEF")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv::transaction::beef::BEEF_V2;
    use bsv::transaction::beef_tx::BeefTx;
    use bsv::transaction::Transaction;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn posts_extended_format_to_tx_with_callback_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 8192];
            let length = socket.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..length]).to_string();
            let body = r#"{"txid":"unused","txStatus":"RECEIVED"}"#;
            let response = format!(
                "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            request
        });

        let tx = Transaction::new();
        let txid = tx.id().unwrap();
        let mut parsed_beef = Beef::new(BEEF_V2);
        parsed_beef.txs.push(BeefTx::from_tx(tx, None).unwrap());
        let mut beef = Vec::new();
        parsed_beef.to_binary(&mut beef).unwrap();
        let config = ArcConfig {
            callback_token: Some("wallet-token".to_string()),
            ..Default::default()
        };
        let provider =
            ArcadeProvider::new(&format!("http://{address}"), config, reqwest::Client::new());

        let result = provider.post_beef(&beef, &[txid]).await;
        assert_eq!(result.status, "success");

        let request = server.await.unwrap();
        assert!(request.starts_with("POST /tx HTTP/1.1"));
        assert!(request
            .to_ascii_lowercase()
            .contains("x-callbacktoken: wallet-token"));
        assert!(request.contains("\"rawTx\""));
    }
}

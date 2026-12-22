//! Services struct implementing WalletServices trait.
//!
//! Wires together all providers (WhatsOnChain, ARC, Bitails, ChainTracker)
//! into a single struct that consumers use via `Arc<dyn WalletServices>`.
//!
//! Ported from wallet-toolbox/src/services/Services.ts.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use bsv::transaction::chain_tracker::ChainTracker;
use bsv::transaction::Beef;
use chrono::{DateTime, Utc};
use futures::future::join_all;
use tokio::sync::Mutex;

use crate::error::{WalletError, WalletResult};
use crate::types::Chain;

use super::chaintracker::{ChaintracksChainTracker, ChaintracksServiceClient};
use super::providers::exchange_rates::{fetch_bsv_exchange_rate, fetch_fiat_exchange_rates};
use super::providers::{ArcProvider, ArcadeProvider, Bitails, WhatsOnChain};
use super::service_collection::ServiceCollection;
use super::traits::{
    GetMerklePathProvider, GetRawTxProvider, GetScriptHashHistoryProvider,
    GetStatusForTxidsProvider, GetUtxoStatusProvider, PostBeefProvider, WalletServices,
};
use super::types::{
    BlockHeader, BsvExchangeRate, FiatExchangeRates, GetMerklePathResult, GetRawTxResult,
    GetScriptHashHistoryResult, GetStatusForTxidsResult, GetUtxoStatusOutputFormat,
    GetUtxoStatusResult, NLockTimeInput, OutputUtxoVerdict, PostBeefMode, PostBeefResult,
    ServiceCall, ServicesCallHistory, ServicesConfig,
};
use bsv::transaction::beef::BEEF_V2;
use bsv::transaction::beef_tx::BeefTx;
use bsv::transaction::merkle_path::MerklePath;
use bsv::transaction::Transaction as BsvTransaction;

/// Result of verifying a BUMP merkle path against the canonical chain tip.
#[derive(Debug, Clone)]
pub struct VerifiedMerkleProof {
    pub merkle_path: MerklePath,
    pub block_height: u32,
    pub merkle_root: String,
    pub index: u32,
}

/// Parse and cryptographically verify a BUMP merkle path for `txid` against `chain_tracker`.
///
/// Mirrors TS `getCanonicalMerklePath.ts` and Go `proof_main_chain.go`:
/// 1. Parses BUMP binary into `MerklePath`.
/// 2. Asserts `txid` is present at level 0 and extracts its true leaf `offset` as `index`.
/// 3. Computes the merkle root for `txid`.
/// 4. If `header` is provided, verifies `merkle_path.block_height == header.height`
///    and `computed_root == header.merkle_root`.
/// 5. Verifies `chain_tracker.is_valid_root_for_height(&computed_root, merkle_path.block_height) == Ok(true)`.
pub async fn validate_canonical_merkle_path(
    txid: &str,
    merkle_path_bytes: &[u8],
    header: Option<&BlockHeader>,
    chain_tracker: &dyn ChainTracker,
) -> WalletResult<VerifiedMerkleProof> {
    let merkle_path = MerklePath::from_binary(&mut std::io::Cursor::new(merkle_path_bytes))
        .map_err(|e| {
            WalletError::Internal(format!("Invalid merkle path binary for {txid}: {e}"))
        })?;

    let level0 = merkle_path.path.first().ok_or_else(|| {
        WalletError::Internal(format!("Merkle path for {txid} has empty path levels"))
    })?;

    let tx_leaf = level0
        .iter()
        .find(|leaf| {
            leaf.hash
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case(txid))
        })
        .ok_or_else(|| {
            WalletError::Internal(format!(
                "Merkle path for {txid} does not contain txid at level 0"
            ))
        })?;

    let index = u32::try_from(tx_leaf.offset).map_err(|_| {
        WalletError::Internal(format!(
            "Merkle path leaf offset {} overflows u32 for {txid}",
            tx_leaf.offset
        ))
    })?;

    let computed_root = merkle_path.compute_root(Some(txid)).map_err(|e| {
        WalletError::Internal(format!("Failed to compute merkle root for {txid}: {e}"))
    })?;

    if let Some(h) = header {
        if merkle_path.block_height != h.height {
            return Err(WalletError::Internal(format!(
                "Merkle path height {} mismatches header height {} for {txid}",
                merkle_path.block_height, h.height
            )));
        }
        if !computed_root.eq_ignore_ascii_case(&h.merkle_root) {
            return Err(WalletError::Internal(format!(
                "Merkle path computed root {computed_root} mismatches header merkle_root {} for {txid}",
                h.merkle_root
            )));
        }
    }

    let is_valid = chain_tracker
        .is_valid_root_for_height(&computed_root, merkle_path.block_height)
        .await
        .map_err(|e| {
            WalletError::Internal(format!(
                "ChainTracker root verification failed at height {} for {txid}: {e}",
                merkle_path.block_height
            ))
        })?;

    if !is_valid {
        return Err(WalletError::Internal(format!(
            "Merkle root {computed_root} is not valid on canonical chain at height {} for {txid}",
            merkle_path.block_height
        )));
    }

    Ok(VerifiedMerkleProof {
        block_height: merkle_path.block_height,
        merkle_path,
        merkle_root: computed_root,
        index,
    })
}

/// Classify a `GetUtxoStatusResult` into a tri-state `OutputUtxoVerdict`.
///
/// Mirrors TS `classifyOutputUtxo.ts` (Issue `#65`): provider failures or missing
/// verdicts map to `Unknown`, NEVER `Spent`.
pub fn classify_utxo_status(result: &GetUtxoStatusResult) -> OutputUtxoVerdict {
    if result.status == "success" && result.error.is_none() {
        match result.is_utxo {
            Some(true) => OutputUtxoVerdict::Unspent,
            Some(false) => OutputUtxoVerdict::Spent,
            None => OutputUtxoVerdict::Unknown,
        }
    } else {
        OutputUtxoVerdict::Unknown
    }
}

/// Compute the BIP113 Median Time Past from up to 11 consecutive block timestamps.
pub fn compute_median_time_past(times: &[u32]) -> u32 {
    if times.is_empty() {
        return 0;
    }
    let mut sorted = times.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

/// Validate that a `GetStatusForTxidsResult` contains valid entries for all requested txids.
fn validate_status_for_txids_result(
    result: &GetStatusForTxidsResult,
    requested_txids: &[String],
) -> Result<(), String> {
    if result.status != "success" {
        return Err(result
            .error
            .clone()
            .unwrap_or_else(|| "status != success".to_string()));
    }
    if result.results.len() != requested_txids.len() {
        return Err(format!(
            "expected {} status entries, got {}",
            requested_txids.len(),
            result.results.len()
        ));
    }
    for txid in requested_txids {
        let entry = result
            .results
            .iter()
            .find(|r| r.txid.eq_ignore_ascii_case(txid))
            .ok_or_else(|| format!("missing status entry for txid {txid}"))?;
        match entry.status.as_str() {
            "mined" => {
                if entry.depth.unwrap_or(0) == 0 {
                    return Err(format!(
                        "mined txid {txid} has invalid depth {:?}",
                        entry.depth
                    ));
                }
            }
            "known" | "unknown" => {}
            other => {
                return Err(format!("invalid status '{other}' for txid {txid}"));
            }
        }
    }
    Ok(())
}

/// Build the default hardened HTTP client with bounded connect/request timeouts
/// and redirects disabled (P1-11).
fn build_default_http_client() -> reqwest::Client {
    crate::utility::http::shared_http_client()
        .cloned()
        .unwrap_or_else(|e| {
            tracing::error!("failed to build shared hardened HTTP client: {e}");
            crate::utility::http::build_hardened_http_client(
                Duration::from_secs(10),
                Some(Duration::from_secs(30)),
            )
            .expect("default hardened TLS/HTTP client")
        })
}

/// The main services orchestrator struct.
///
/// Owns all provider instances and `ServiceCollection`s, exposes the
/// `WalletServices` trait for consumption by Wallet/Monitor.
pub struct Services {
    config: ServicesConfig,
    client: reqwest::Client,
    get_merkle_path: StdMutex<ServiceCollection<dyn GetMerklePathProvider>>,
    get_raw_tx: StdMutex<ServiceCollection<dyn GetRawTxProvider>>,
    post_beef: StdMutex<ServiceCollection<dyn PostBeefProvider>>,
    get_utxo_status: StdMutex<ServiceCollection<dyn GetUtxoStatusProvider>>,
    get_status_for_txids: StdMutex<ServiceCollection<dyn GetStatusForTxidsProvider>>,
    get_script_hash_history: StdMutex<ServiceCollection<dyn GetScriptHashHistoryProvider>>,
    chain_tracker: ChaintracksChainTracker,
    post_beef_mode: PostBeefMode,
    bsv_exchange_rate: Mutex<BsvExchangeRate>,
    fiat_exchange_rates: Mutex<FiatExchangeRates>,
    fiat_rate_timestamps: Mutex<HashMap<String, DateTime<Utc>>>,
}

impl Services {
    /// Create a Services instance from a full configuration.
    pub fn from_config(config: ServicesConfig) -> Self {
        let client = build_default_http_client();
        let chain = config.chain.clone();

        let has_bitails = matches!(chain, Chain::Main | Chain::Test);

        // Shared provider instances where a provider implements multiple traits
        let arcade_provider: Option<Arc<ArcadeProvider>> = config
            .arcade_url
            .as_deref()
            .filter(|u| !u.is_empty())
            .map(|url| {
                let arcade_config = config.arcade_config.clone().unwrap_or_default();
                Arc::new(ArcadeProvider::new(url, arcade_config, client.clone()))
            });

        let arc_gp_provider: Option<Arc<ArcProvider>> = config
            .arc_gorilla_pool_url
            .as_deref()
            .filter(|u| !u.is_empty())
            .map(|url| {
                let gp_config = config.arc_gorilla_pool_config.clone().unwrap_or_default();
                Arc::new(ArcProvider::new(
                    "GorillaPoolArcBeef",
                    url,
                    gp_config,
                    client.clone(),
                ))
            });

        let arc_taal_provider = Arc::new(ArcProvider::new(
            "TaalArcBeef",
            &config.arc_url,
            config.arc_config.clone(),
            client.clone(),
        ));

        let woc_provider = Arc::new(WhatsOnChain::new(
            chain.clone(),
            config.whats_on_chain_api_key.clone(),
            client.clone(),
        ));

        let bitails_provider = if has_bitails {
            Some(Arc::new(Bitails::new(
                chain.clone(),
                config.bitails_api_key.clone(),
                client.clone(),
            )))
        } else {
            None
        };

        // -- getMerklePath collection --
        // Arcade is first when configured (TS Services.ts:171-184), followed by WoC, Bitails, and ARC.
        let mut get_merkle_path_coll =
            ServiceCollection::<dyn GetMerklePathProvider>::new("getMerklePath");
        if let Some(ref arcade) = arcade_provider {
            get_merkle_path_coll.add_arc(
                "Arcade",
                Arc::clone(arcade) as Arc<dyn GetMerklePathProvider>,
            );
        }
        get_merkle_path_coll.add_arc(
            "WhatsOnChain",
            Arc::clone(&woc_provider) as Arc<dyn GetMerklePathProvider>,
        );
        if let Some(ref bitails) = bitails_provider {
            get_merkle_path_coll.add_arc(
                "Bitails",
                Arc::clone(bitails) as Arc<dyn GetMerklePathProvider>,
            );
        }
        if let Some(ref arc_gp) = arc_gp_provider {
            get_merkle_path_coll.add_arc(
                "GorillaPoolArc",
                Arc::clone(arc_gp) as Arc<dyn GetMerklePathProvider>,
            );
        }
        get_merkle_path_coll.add_arc(
            "TaalArc",
            Arc::clone(&arc_taal_provider) as Arc<dyn GetMerklePathProvider>,
        );

        // -- getRawTx collection --
        let mut get_raw_tx_coll = ServiceCollection::<dyn GetRawTxProvider>::new("getRawTx");
        get_raw_tx_coll.add_arc(
            "WhatsOnChain",
            Arc::clone(&woc_provider) as Arc<dyn GetRawTxProvider>,
        );

        // -- postBeef collection --
        // Arcade is the primary broadcaster when configured, followed by ARC and explorer fallbacks.
        let mut post_beef_coll = ServiceCollection::<dyn PostBeefProvider>::new("postBeef");
        if let Some(ref arcade) = arcade_provider {
            post_beef_coll.add_arc(
                "ArcadeBeef",
                Arc::clone(arcade) as Arc<dyn PostBeefProvider>,
            );
        }
        if let Some(ref arc_gp) = arc_gp_provider {
            post_beef_coll.add_arc(
                "GorillaPoolArcBeef",
                Arc::clone(arc_gp) as Arc<dyn PostBeefProvider>,
            );
        }
        post_beef_coll.add_arc(
            "TaalArcBeef",
            Arc::clone(&arc_taal_provider) as Arc<dyn PostBeefProvider>,
        );
        if let Some(ref bitails) = bitails_provider {
            post_beef_coll.add_arc("Bitails", Arc::clone(bitails) as Arc<dyn PostBeefProvider>);
        }
        post_beef_coll.add_arc(
            "WhatsOnChain",
            Arc::clone(&woc_provider) as Arc<dyn PostBeefProvider>,
        );

        // -- getUtxoStatus collection --
        let mut get_utxo_status_coll =
            ServiceCollection::<dyn GetUtxoStatusProvider>::new("getUtxoStatus");
        get_utxo_status_coll.add_arc(
            "WhatsOnChain",
            Arc::clone(&woc_provider) as Arc<dyn GetUtxoStatusProvider>,
        );

        // -- getStatusForTxids collection --
        // Keep WhatsOnChain first (full chain history), then Arcade and ARC fallbacks (TS Services.ts:200-216).
        let mut get_status_for_txids_coll =
            ServiceCollection::<dyn GetStatusForTxidsProvider>::new("getStatusForTxids");
        get_status_for_txids_coll.add_arc(
            "WhatsOnChain",
            Arc::clone(&woc_provider) as Arc<dyn GetStatusForTxidsProvider>,
        );
        if let Some(ref arcade) = arcade_provider {
            get_status_for_txids_coll.add_arc(
                "Arcade",
                Arc::clone(arcade) as Arc<dyn GetStatusForTxidsProvider>,
            );
        }
        get_status_for_txids_coll.add_arc(
            "TaalArc",
            Arc::clone(&arc_taal_provider) as Arc<dyn GetStatusForTxidsProvider>,
        );

        // -- getScriptHashHistory collection --
        let mut get_script_hash_history_coll =
            ServiceCollection::<dyn GetScriptHashHistoryProvider>::new("getScriptHashHistory");
        get_script_hash_history_coll.add_arc(
            "WhatsOnChain",
            Arc::clone(&woc_provider) as Arc<dyn GetScriptHashHistoryProvider>,
        );

        // -- ChainTracker --
        let chaintracks_url = config.chaintracks_url.as_deref();
        let service_client =
            ChaintracksServiceClient::new(chain.clone(), chaintracks_url, client.clone());
        let chain_tracker = ChaintracksChainTracker::new(service_client);

        // Seed per-currency timestamps from any pre-populated fiat rates in config
        let mut seeded_timestamps = HashMap::new();
        for currency in config.fiat_exchange_rates.rates.keys() {
            seeded_timestamps.insert(currency.clone(), config.fiat_exchange_rates.timestamp);
        }

        Services {
            bsv_exchange_rate: Mutex::new(config.bsv_exchange_rate.clone()),
            fiat_exchange_rates: Mutex::new(config.fiat_exchange_rates.clone()),
            fiat_rate_timestamps: Mutex::new(seeded_timestamps),
            config,
            client,
            get_merkle_path: StdMutex::new(get_merkle_path_coll),
            get_raw_tx: StdMutex::new(get_raw_tx_coll),
            post_beef: StdMutex::new(post_beef_coll),
            get_utxo_status: StdMutex::new(get_utxo_status_coll),
            get_status_for_txids: StdMutex::new(get_status_for_txids_coll),
            get_script_hash_history: StdMutex::new(get_script_hash_history_coll),
            chain_tracker,
            post_beef_mode: PostBeefMode::UntilSuccess,
        }
    }

    /// Create Services from a chain with default configuration.
    pub fn from_chain(chain: Chain) -> Self {
        let config = ServicesConfig::from(chain);
        Self::from_config(config)
    }

    /// Create default services and optionally install Arcade as the primary
    /// broadcaster using the callback token consumed by its SSE stream.
    pub(crate) fn from_chain_with_arcade(
        chain: Chain,
        arcade_url: Option<String>,
        callback_token: Option<String>,
    ) -> Self {
        let mut config = ServicesConfig::from(chain);
        if let Some(url) = arcade_url.filter(|url| !url.is_empty()) {
            let arcade_config = super::types::ArcConfig {
                callback_token,
                ..Default::default()
            };
            config.arcade_url = Some(url);
            config.arcade_config = Some(arcade_config);
        }
        Self::from_config(config)
    }

    /// Access the underlying config.
    pub fn config(&self) -> &ServicesConfig {
        &self.config
    }

    /// Access the shared HTTP client.
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Set the postBeef mode.
    pub fn set_post_beef_mode(&mut self, mode: PostBeefMode) {
        self.post_beef_mode = mode;
    }

    /// Replace the chain tracker backend (e.g. with a local Chaintracks instance).
    pub fn set_chain_tracker(&mut self, chain_tracker: ChaintracksChainTracker) {
        self.chain_tracker = chain_tracker;
    }

    /// Replace the `getMerklePath` provider collection (useful for custom deployments and tests).
    pub fn set_get_merkle_path_collection(
        &self,
        coll: ServiceCollection<dyn GetMerklePathProvider>,
    ) {
        if let Ok(mut guard) = self.get_merkle_path.lock() {
            *guard = coll;
        }
    }

    /// Replace the `postBeef` provider collection (useful for custom deployments and tests).
    pub fn set_post_beef_collection(&self, coll: ServiceCollection<dyn PostBeefProvider>) {
        if let Ok(mut guard) = self.post_beef.lock() {
            *guard = coll;
        }
    }

    /// Replace the `getUtxoStatus` provider collection (useful for custom deployments and tests).
    pub fn set_get_utxo_status_collection(
        &self,
        coll: ServiceCollection<dyn GetUtxoStatusProvider>,
    ) {
        if let Ok(mut guard) = self.get_utxo_status.lock() {
            *guard = coll;
        }
    }

    /// Replace the `getStatusForTxids` provider collection (useful for custom deployments and tests).
    pub fn set_get_status_for_txids_collection(
        &self,
        coll: ServiceCollection<dyn GetStatusForTxidsProvider>,
    ) {
        if let Ok(mut guard) = self.get_status_for_txids.lock() {
            *guard = coll;
        }
    }

    /// Compute the BIP113 11-block Median Time Past from the current chain tip.
    pub async fn get_median_time_past(&self) -> WalletResult<u32> {
        let mut current = match self.chain_tracker.get_chain_tip().await {
            Ok(Some(tip)) => tip,
            _ => {
                let tip_height = self.get_height().await?;
                self.chain_tracker.get_header_for_height(tip_height).await?
            }
        };
        let mut times = Vec::with_capacity(11);
        times.push(current.time);

        for _ in 1..11 {
            if current.height == 0 {
                break;
            }
            let prev = match self
                .chain_tracker
                .hash_to_header(&current.previous_hash)
                .await
            {
                Ok(h) => h,
                Err(_) => {
                    self.chain_tracker
                        .get_header_for_height(current.height - 1)
                        .await?
                }
            };
            times.push(prev.time);
            current = prev;
        }

        Ok(compute_median_time_past(&times))
    }
}

impl From<Chain> for Services {
    fn from(chain: Chain) -> Self {
        Services::from_chain(chain)
    }
}

// ---------------------------------------------------------------------------
// WalletServices trait implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl WalletServices for Services {
    fn chain(&self) -> Chain {
        self.config.chain.clone()
    }

    async fn get_chain_tracker(&self) -> WalletResult<Box<dyn ChainTracker>> {
        // Hand out a clone of the warm tracker, which shares its root cache.
        Ok(Box::new(self.chain_tracker.clone()))
    }

    async fn get_merkle_path(&self, txid: &str, use_next: bool) -> GetMerklePathResult {
        let providers = {
            let mut coll = self
                .get_merkle_path
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if use_next {
                coll.next();
            }
            coll.call_order()
        };

        let mut r0 = GetMerklePathResult::default();

        for (provider, provider_name) in providers {
            let start = Utc::now();
            let result = provider.get_merkle_path(txid, self).await;
            let elapsed = Utc::now().signed_duration_since(start).num_milliseconds();

            if r0.name.is_none() {
                r0.name = result.name.clone();
            }

            if let Some(ref mp_bytes) = result.merkle_path {
                // Verify the proof cryptographically against our canonical ChainTracker
                // before accepting it (P0-2 / TS getCanonicalMerklePath.ts).
                match validate_canonical_merkle_path(
                    txid,
                    mp_bytes,
                    result.header.as_ref(),
                    &self.chain_tracker,
                )
                .await
                {
                    Ok(verified) => {
                        let mut validated_result = result;
                        if validated_result.header.is_none() {
                            if let Ok(hdr) = self
                                .chain_tracker
                                .get_header_for_height(verified.block_height)
                                .await
                            {
                                validated_result.header = Some(hdr);
                            }
                        }
                        let mut coll = self
                            .get_merkle_path
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let call = ServiceCall {
                            when: start,
                            msecs: elapsed,
                            success: true,
                            result: None,
                            error: None,
                        };
                        coll.add_service_call_success(&provider_name, call, None);
                        return validated_result;
                    }
                    Err(e) => {
                        let err_msg =
                            format!("Non-canonical merkle path from {provider_name}: {e}");
                        tracing::warn!("{err_msg}");
                        let mut coll = self
                            .get_merkle_path
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let call = ServiceCall {
                            when: start,
                            msecs: elapsed,
                            success: false,
                            result: None,
                            error: None,
                        };
                        coll.add_service_call_error(&provider_name, call, &e);
                        coll.next();
                        if r0.error.is_none() {
                            r0.error = Some(err_msg);
                        }
                        continue;
                    }
                }
            }

            let mut coll = self
                .get_merkle_path
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ref err_str) = result.error {
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: false,
                    result: None,
                    error: None,
                };
                let err = WalletError::Internal(err_str.clone());
                coll.add_service_call_error(&provider_name, call, &err);
                if r0.error.is_none() {
                    r0.error = result.error.clone();
                }
            } else {
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: false,
                    result: None,
                    error: None,
                };
                coll.add_service_call_failure(&provider_name, call);
            }

            coll.next();
        }

        r0
    }

    async fn get_raw_tx(&self, txid: &str, use_next: bool) -> GetRawTxResult {
        let providers = {
            let mut coll = self.get_raw_tx.lock().unwrap_or_else(|e| e.into_inner());
            if use_next {
                coll.next();
            }
            coll.call_order()
        };

        let mut r0 = GetRawTxResult {
            txid: txid.to_string(),
            ..Default::default()
        };

        for (provider, provider_name) in providers {
            let start = Utc::now();
            let result = provider.get_raw_tx(txid).await;
            let elapsed = Utc::now().signed_duration_since(start).num_milliseconds();

            if result.raw_tx.is_some() && result.error.is_none() {
                let mut coll = self.get_raw_tx.lock().unwrap_or_else(|e| e.into_inner());
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: true,
                    result: None,
                    error: None,
                };
                coll.add_service_call_success(&provider_name, call, None);
                return result;
            }

            let mut coll = self.get_raw_tx.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref err_str) = result.error {
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: false,
                    result: None,
                    error: None,
                };
                let err = WalletError::Internal(err_str.clone());
                coll.add_service_call_error(&provider_name, call, &err);
                if r0.error.is_none() {
                    r0.error = result.error.clone();
                }
            } else if result.raw_tx.is_none() {
                // Not found -- still a success for the provider
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: true,
                    result: Some("not found".to_string()),
                    error: None,
                };
                coll.add_service_call_success(&provider_name, call, Some("not found".to_string()));
            } else {
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: false,
                    result: None,
                    error: None,
                };
                coll.add_service_call_failure(&provider_name, call);
            }

            coll.next();
        }

        r0
    }

    async fn post_beef(&self, beef: &[u8], txids: &[String]) -> Vec<PostBeefResult> {
        self.post_beef_impl(beef, txids).await
    }

    async fn get_utxo_status(
        &self,
        output: &str,
        output_format: Option<GetUtxoStatusOutputFormat>,
        outpoint: Option<&str>,
        use_next: bool,
    ) -> GetUtxoStatusResult {
        if use_next {
            let mut coll = self
                .get_utxo_status
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            coll.next();
        }

        let mut r0 = GetUtxoStatusResult {
            name: "<noservices>".to_string(),
            status: "error".to_string(),
            error: Some("WERR_INTERNAL: No services available.".to_string()),
            is_utxo: None,
            details: Vec::new(),
        };

        // Double retry loop (2 outer retries with 2000ms wait) matching TS — never holding mutex across .await
        for retry in 0..2u32 {
            let providers = {
                let coll = self
                    .get_utxo_status
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                coll.call_order()
            };

            for (provider, provider_name) in providers {
                let start = Utc::now();
                let result = provider
                    .get_utxo_status(output, output_format.clone(), outpoint)
                    .await;
                let elapsed = Utc::now().signed_duration_since(start).num_milliseconds();

                if result.status == "success" {
                    let mut coll = self
                        .get_utxo_status
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let call = ServiceCall {
                        when: start,
                        msecs: elapsed,
                        success: true,
                        result: None,
                        error: None,
                    };
                    coll.add_service_call_success(&provider_name, call, None);
                    return result;
                }

                let mut coll = self
                    .get_utxo_status
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(ref err_str) = result.error {
                    let call = ServiceCall {
                        when: start,
                        msecs: elapsed,
                        success: false,
                        result: None,
                        error: None,
                    };
                    let err = WalletError::Internal(err_str.clone());
                    coll.add_service_call_error(&provider_name, call, &err);
                } else {
                    let call = ServiceCall {
                        when: start,
                        msecs: elapsed,
                        success: false,
                        result: None,
                        error: None,
                    };
                    coll.add_service_call_failure(&provider_name, call);
                }

                r0 = result;
                coll.next();
            }

            if r0.status == "success" || retry + 1 >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2000)).await;
        }

        r0
    }

    async fn get_status_for_txids(
        &self,
        txids: &[String],
        use_next: bool,
    ) -> GetStatusForTxidsResult {
        let providers = {
            let mut coll = self
                .get_status_for_txids
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if use_next {
                coll.next();
            }
            coll.call_order()
        };

        let mut r0 = GetStatusForTxidsResult {
            name: "<noservices>".to_string(),
            status: "error".to_string(),
            error: Some("WERR_INTERNAL: No services available.".to_string()),
            results: Vec::new(),
        };

        for (provider, provider_name) in providers {
            let start = Utc::now();
            let result = provider.get_status_for_txids(txids).await;
            let elapsed = Utc::now().signed_duration_since(start).num_milliseconds();

            if validate_status_for_txids_result(&result, txids).is_ok() {
                let mut coll = self
                    .get_status_for_txids
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: true,
                    result: None,
                    error: None,
                };
                coll.add_service_call_success(&provider_name, call, None);
                return result;
            }

            let mut coll = self
                .get_status_for_txids
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let err_str = result
                .error
                .clone()
                .or_else(|| validate_status_for_txids_result(&result, txids).err());
            if let Some(ref msg) = err_str {
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: false,
                    result: None,
                    error: None,
                };
                let err = WalletError::Internal(msg.clone());
                coll.add_service_call_error(&provider_name, call, &err);
            } else {
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: false,
                    result: None,
                    error: None,
                };
                coll.add_service_call_failure(&provider_name, call);
            }

            r0 = GetStatusForTxidsResult {
                name: result.name,
                status: "error".to_string(),
                error: err_str,
                results: Vec::new(),
            };
            coll.next();
        }

        r0
    }

    async fn get_script_hash_history(
        &self,
        hash: &str,
        use_next: bool,
    ) -> GetScriptHashHistoryResult {
        let providers = {
            let mut coll = self
                .get_script_hash_history
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if use_next {
                coll.next();
            }
            coll.call_order()
        };

        let mut r0 = GetScriptHashHistoryResult {
            name: "<noservices>".to_string(),
            status: "error".to_string(),
            error: Some("WERR_INTERNAL: No services available.".to_string()),
            history: Vec::new(),
        };

        for (provider, provider_name) in providers {
            let start = Utc::now();
            let result = provider.get_script_hash_history(hash).await;
            let elapsed = Utc::now().signed_duration_since(start).num_milliseconds();

            if result.status == "success" {
                let mut coll = self
                    .get_script_hash_history
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: true,
                    result: None,
                    error: None,
                };
                coll.add_service_call_success(&provider_name, call, None);
                return result;
            }

            let mut coll = self
                .get_script_hash_history
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ref err_str) = result.error {
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: false,
                    result: None,
                    error: None,
                };
                let err = WalletError::Internal(err_str.clone());
                coll.add_service_call_error(&provider_name, call, &err);
            } else {
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: false,
                    result: None,
                    error: None,
                };
                coll.add_service_call_failure(&provider_name, call);
            }

            r0 = result;
            coll.next();
        }

        r0
    }

    async fn hash_to_header(&self, hash: &str) -> WalletResult<BlockHeader> {
        self.chain_tracker.hash_to_header(hash).await
    }

    async fn get_header_for_height(&self, height: u32) -> WalletResult<Vec<u8>> {
        let header = self.chain_tracker.get_header_for_height(height).await?;
        Ok(serialize_block_header(&header))
    }

    async fn get_height(&self) -> WalletResult<u32> {
        use bsv::transaction::chain_tracker::ChainTracker as _;
        self.chain_tracker
            .current_height()
            .await
            .map_err(|e| WalletError::Internal(format!("ChainTracker error: {e}")))
    }

    async fn n_lock_time_is_final(&self, input: NLockTimeInput) -> WalletResult<bool> {
        const MAXINT: u32 = 0xFFFF_FFFF;
        const BLOCK_LIMIT: u32 = 500_000_000;

        let n_lock_time = match input {
            NLockTimeInput::Raw(locktime) => locktime,
            NLockTimeInput::Transaction(tx) => {
                // If all input sequences are MAXINT, transaction is final regardless
                if tx.inputs.iter().all(|i| i.sequence == MAXINT) {
                    return Ok(true);
                }
                tx.lock_time
            }
        };

        if n_lock_time == 0 {
            return Ok(true);
        }

        if n_lock_time >= BLOCK_LIMIT {
            // BIP113 timestamp mode: compare against 11-block Median Time Past (TS #1544)
            let mtp = self.get_median_time_past().await?;
            return Ok(n_lock_time < mtp);
        }

        // Block height mode: final for inclusion in the next block (height + 1)
        let height = self.get_height().await?;
        Ok(n_lock_time < height.saturating_add(1))
    }

    async fn get_bsv_exchange_rate(&self) -> WalletResult<BsvExchangeRate> {
        self.get_bsv_exchange_rate_impl().await
    }

    async fn get_fiat_exchange_rate(
        &self,
        currency: &str,
        base: Option<&str>,
    ) -> WalletResult<f64> {
        self.get_fiat_exchange_rate_impl(currency, base).await
    }

    async fn get_fiat_exchange_rates(
        &self,
        target_currencies: &[String],
    ) -> WalletResult<FiatExchangeRates> {
        self.get_fiat_exchange_rates_impl(target_currencies).await
    }

    fn get_services_call_history(&self, reset: bool) -> ServicesCallHistory {
        // Collections use std::sync::Mutex and are never held across .await,
        // so locking here is fast and never drops telemetry.
        let services = vec![
            self.get_merkle_path
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_service_call_history(reset),
            self.get_raw_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_service_call_history(reset),
            self.post_beef
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_service_call_history(reset),
            self.get_utxo_status
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_service_call_history(reset),
            self.get_status_for_txids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_service_call_history(reset),
            self.get_script_hash_history
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_service_call_history(reset),
        ];

        ServicesCallHistory { services }
    }

    async fn get_beef_for_txid(&self, txid: &str) -> WalletResult<Beef> {
        // Build a proof-bearing ancestry BEEF from the chain services, mirroring
        // the TypeScript `getBeefForTxid`. A bare single-tx wrapper with no bump
        // and no inputs cannot be SPV-verified by a consumer (e.g. internalizeAction).
        build_beef_for_txid(self, txid).await
    }

    fn hash_output_script(&self, script: &[u8]) -> String {
        // Plain SHA-256 of the script bytes, hex-encoded in natural (unreversed)
        // byte order -- the "hashLE" convention, matching TS `Services.hashOutputScript`
        // (`toHex(sha256(script))`, no reverse). The single reversal into ElectrumX
        // byte order happens exactly once downstream in `validate_script_hash`, which
        // treats a 32-byte input as `hashLE` and reverses it for the WoC query.
        // Reversing here as well would double-reverse and query the wrong scripthash,
        // making `is_utxo` always false for real UTXOs.
        let hash = bsv::primitives::hash::sha256(script);
        let mut hex = String::with_capacity(hash.len() * 2);
        for b in hash.iter() {
            hex.push_str(&format!("{b:02x}"));
        }
        hex
    }

    async fn is_utxo(&self, locking_script: &[u8], txid: &str, vout: u32) -> WalletResult<bool> {
        let hash = self.hash_output_script(locking_script);
        let outpoint = format!("{txid}.{vout}");
        let result = self
            .get_utxo_status(&hash, None, Some(&outpoint), false)
            .await;
        match classify_utxo_status(&result) {
            OutputUtxoVerdict::Unspent => Ok(true),
            OutputUtxoVerdict::Spent => Ok(false),
            OutputUtxoVerdict::Unknown => Err(WalletError::UtxoReviewInconclusive(format!(
                "Inconclusive UTXO status for {outpoint}: {}",
                result.error.unwrap_or_else(|| format!(
                    "provider '{}' returned status '{}'",
                    result.name, result.status
                ))
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// postBeef orchestration and exchange rate caching
// ---------------------------------------------------------------------------

impl Services {
    /// Post BEEF with UntilSuccess or PromiseAll orchestration.
    async fn post_beef_impl(&self, beef: &[u8], txids: &[String]) -> Vec<PostBeefResult> {
        let soft_timeout_ms = self.config.get_post_beef_soft_timeout_ms(beef.len());

        match self.post_beef_mode {
            PostBeefMode::UntilSuccess => {
                self.post_beef_until_success(beef, txids, soft_timeout_ms)
                    .await
            }
            PostBeefMode::PromiseAll => self.post_beef_promise_all(beef, txids).await,
        }
    }

    /// UntilSuccess mode: try each provider sequentially with adaptive timeout,
    /// NEVER holding the collection mutex across `.await`.
    async fn post_beef_until_success(
        &self,
        beef: &[u8],
        txids: &[String],
        soft_timeout_ms: u64,
    ) -> Vec<PostBeefResult> {
        let mut results: Vec<PostBeefResult> = Vec::new();

        // Snapshot provider handles in call order without holding lock across .await
        let providers = {
            let coll = self.post_beef.lock().unwrap_or_else(|e| e.into_inner());
            coll.call_order()
        };

        for (provider, prov_name) in providers {
            let start = Utc::now();
            let result = if soft_timeout_ms > 0 {
                match tokio::time::timeout(
                    Duration::from_millis(soft_timeout_ms),
                    provider.post_beef(beef, txids),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => PostBeefResult::timeout(&prov_name, txids, soft_timeout_ms),
                }
            } else {
                provider.post_beef(beef, txids).await
            };
            let elapsed = Utc::now().signed_duration_since(start).num_milliseconds();

            let is_success = result.status == "success";
            let is_timeout = result
                .error
                .as_ref()
                .map(|e| e.contains("timeout"))
                .unwrap_or(false);
            let all_service_error = !is_success
                && !result.txid_results.is_empty()
                && result
                    .txid_results
                    .iter()
                    .all(|tr| tr.service_error == Some(true));

            // Record call history and rotate cursor under a short synchronous lock
            {
                let mut coll = self.post_beef.lock().unwrap_or_else(|e| e.into_inner());
                let call = ServiceCall {
                    when: start,
                    msecs: elapsed,
                    success: is_success,
                    result: None,
                    error: None,
                };
                if is_success {
                    coll.add_service_call_success(&prov_name, call, None);
                } else if let Some(ref err_str) = result.error {
                    let err = WalletError::Internal(err_str.clone());
                    coll.add_service_call_error(&prov_name, call, &err);
                } else {
                    coll.add_service_call_failure(&prov_name, call);
                }

                if !is_success {
                    // On non-timeout service error, move failing provider to last WITHOUT
                    // double-advancing via `next()` (P1-4 cursor fix).
                    if !is_timeout && all_service_error {
                        coll.move_service_to_last(&prov_name);
                    } else {
                        coll.next();
                    }
                }
            }

            results.push(result);

            if is_success {
                break;
            }
        }

        if results.is_empty() {
            vec![PostBeefResult {
                name: "<noservices>".to_string(),
                status: "error".to_string(),
                error: Some("No postBeef services available".to_string()),
                txid_results: Vec::new(),
            }]
        } else {
            results
        }
    }

    /// PromiseAll mode: call all providers concurrently via `join_all` without holding locks.
    async fn post_beef_promise_all(&self, beef: &[u8], txids: &[String]) -> Vec<PostBeefResult> {
        let providers = {
            let coll = self.post_beef.lock().unwrap_or_else(|e| e.into_inner());
            coll.all_services_arc()
        };

        if providers.is_empty() {
            return vec![PostBeefResult {
                name: "<noservices>".to_string(),
                status: "error".to_string(),
                error: Some("No postBeef services available".to_string()),
                txid_results: Vec::new(),
            }];
        }

        let futures = providers.into_iter().map(|(provider, name)| async move {
            let start = Utc::now();
            let result = provider.post_beef(beef, txids).await;
            let elapsed = Utc::now().signed_duration_since(start).num_milliseconds();
            (name, start, elapsed, result)
        });

        let outcomes = join_all(futures).await;

        // Record history for all results under a single brief lock
        {
            let mut coll = self.post_beef.lock().unwrap_or_else(|e| e.into_inner());
            for (name, start, elapsed, ref result) in &outcomes {
                let call = ServiceCall {
                    when: *start,
                    msecs: *elapsed,
                    success: result.status == "success",
                    result: None,
                    error: None,
                };
                if result.status == "success" {
                    coll.add_service_call_success(name, call, None);
                } else if let Some(ref err_str) = result.error {
                    let err = WalletError::Internal(err_str.clone());
                    coll.add_service_call_error(name, call, &err);
                } else {
                    coll.add_service_call_failure(name, call);
                }
            }
        }

        outcomes
            .into_iter()
            .map(|(_, _, _, result)| result)
            .collect()
    }

    /// BSV exchange rate with caching.
    ///
    /// Returns cached rate if within `bsv_update_msecs`, otherwise fetches fresh.
    async fn get_bsv_exchange_rate_impl(&self) -> WalletResult<BsvExchangeRate> {
        let update_ms = self.config.bsv_update_msecs;

        {
            let cached = self.bsv_exchange_rate.lock().await;
            let age_ms = Utc::now()
                .signed_duration_since(cached.timestamp)
                .num_milliseconds();
            if cached.rate_usd > 0.0 && age_ms >= 0 && (age_ms as u64) < update_ms {
                return Ok(cached.clone());
            }
        }

        // Fetch fresh rate
        let rate = fetch_bsv_exchange_rate(&self.client).await?;
        let new_rate = BsvExchangeRate {
            timestamp: Utc::now(),
            rate_usd: rate,
        };

        let mut cached = self.bsv_exchange_rate.lock().await;
        *cached = new_rate.clone();
        Ok(new_rate)
    }

    /// Single fiat exchange rate with caching.
    async fn get_fiat_exchange_rate_impl(
        &self,
        currency: &str,
        base: Option<&str>,
    ) -> WalletResult<f64> {
        let base = base.unwrap_or("USD");
        if currency == base {
            return Ok(1.0);
        }

        // Determine which currencies we need
        let required: Vec<String> = if base == "USD" {
            vec![currency.to_string()]
        } else {
            vec![currency.to_string(), base.to_string()]
        };

        // Update fiat rates (will use cache if fresh)
        self.update_fiat_exchange_rates(&required).await?;

        let cached = self.fiat_exchange_rates.lock().await;
        let c = cached
            .rates
            .get(currency)
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: "currency".to_string(),
                must_be: format!("valid fiat currency '{currency}' with an exchange rate"),
            })?;
        let b = cached
            .rates
            .get(base)
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: "base".to_string(),
                must_be: format!("valid fiat currency '{base}' with an exchange rate"),
            })?;

        Ok(c / b)
    }

    /// Multiple fiat exchange rates with caching.
    async fn get_fiat_exchange_rates_impl(
        &self,
        target_currencies: &[String],
    ) -> WalletResult<FiatExchangeRates> {
        self.update_fiat_exchange_rates(target_currencies).await?;

        let cached = self.fiat_exchange_rates.lock().await;
        let mut rates = std::collections::HashMap::new();
        for c in target_currencies {
            if let Some(v) = cached.rates.get(c.as_str()) {
                rates.insert(c.clone(), *v);
            }
        }

        Ok(FiatExchangeRates {
            timestamp: cached.timestamp,
            base: "USD".to_string(),
            rates,
        })
    }

    /// Internal: update fiat exchange rates cache if stale for any requested currencies (P1-16).
    async fn update_fiat_exchange_rates(&self, target_currencies: &[String]) -> WalletResult<()> {
        let update_ms = self.config.fiat_update_msecs;
        let now = Utc::now();
        let freshness_cutoff = now - chrono::Duration::milliseconds(update_ms as i64);

        let to_fetch: Vec<String> = {
            let cached = self.fiat_exchange_rates.lock().await;
            let timestamps = self.fiat_rate_timestamps.lock().await;
            target_currencies
                .iter()
                .filter(|c| {
                    if c.as_str() == "USD" {
                        return false; // USD is always 1.0
                    }
                    let has_rate = cached.rates.contains_key(c.as_str());
                    let is_fresh = timestamps
                        .get(c.as_str())
                        .is_some_and(|ts| *ts > freshness_cutoff);
                    !has_rate || !is_fresh
                })
                .cloned()
                .collect()
        };

        if to_fetch.is_empty() {
            // Ensure USD is always present
            let mut cached = self.fiat_exchange_rates.lock().await;
            cached.rates.entry("USD".to_string()).or_insert(1.0);
            return Ok(());
        }

        // Fetch from provider
        let fetched = fetch_fiat_exchange_rates(
            &self.client,
            self.config.exchangeratesapi_key.as_deref(),
            "USD",
            &to_fetch,
        )
        .await?;

        // Merge into cache and refresh per-currency timestamps (F-13: bounded cap).
        const MAX_FIAT_CURRENCIES: usize = 512;
        let fetched_at = Utc::now();
        let mut cached = self.fiat_exchange_rates.lock().await;
        let mut timestamps = self.fiat_rate_timestamps.lock().await;
        for (currency, rate) in &fetched.rates {
            if cached.rates.len() >= MAX_FIAT_CURRENCIES && !cached.rates.contains_key(currency) {
                let oldest = timestamps
                    .iter()
                    .filter(|(k, _)| k.as_str() != "USD")
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k.clone())
                    .or_else(|| cached.rates.keys().find(|k| k.as_str() != "USD").cloned());
                if let Some(evict_key) = oldest {
                    cached.rates.remove(&evict_key);
                    timestamps.remove(&evict_key);
                }
            }
            cached.rates.insert(currency.clone(), *rate);
            timestamps.insert(currency.clone(), fetched_at);
        }
        cached.rates.entry("USD".to_string()).or_insert(1.0);
        if fetched.timestamp > cached.timestamp {
            cached.timestamp = fetched.timestamp;
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Serialize a BlockHeader to 80 bytes in standard Bitcoin block header format.
///
/// Format: version(4) + prevHash(32) + merkleRoot(32) + time(4) + bits(4) + nonce(4) = 80 bytes.
/// Hash fields are written in reversed byte order (internal byte order).
fn serialize_block_header(header: &BlockHeader) -> Vec<u8> {
    let mut buf = Vec::with_capacity(80);

    // version (4 bytes LE)
    buf.extend_from_slice(&header.version.to_le_bytes());

    // previous hash (32 bytes, reversed from display hex)
    if let Ok(bytes) = hex_to_bytes_reversed(&header.previous_hash) {
        buf.extend_from_slice(&bytes);
    } else {
        buf.extend_from_slice(&[0u8; 32]);
    }

    // merkle root (32 bytes, reversed from display hex)
    if let Ok(bytes) = hex_to_bytes_reversed(&header.merkle_root) {
        buf.extend_from_slice(&bytes);
    } else {
        buf.extend_from_slice(&[0u8; 32]);
    }

    // time (4 bytes LE)
    buf.extend_from_slice(&header.time.to_le_bytes());

    // bits (4 bytes LE)
    buf.extend_from_slice(&header.bits.to_le_bytes());

    // nonce (4 bytes LE)
    buf.extend_from_slice(&header.nonce.to_le_bytes());

    buf
}

/// Decode a hex string into bytes with reversed byte order.
/// Used for block header hash fields which are displayed in reverse byte order.
fn hex_to_bytes_reversed(hex: &str) -> Result<Vec<u8>, WalletError> {
    if !hex.len().is_multiple_of(2) {
        return Err(WalletError::InvalidParameter {
            parameter: "hex".to_string(),
            must_be: "an even-length hex string".to_string(),
        });
    }
    let mut bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| WalletError::InvalidParameter {
                parameter: "hex".to_string(),
                must_be: "valid hex characters".to_string(),
            })
        })
        .collect::<Result<Vec<u8>, _>>()?;
    bytes.reverse();
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Proof-bearing BEEF construction for a txid via chain services (BRC-62 / BRC-74)
// ---------------------------------------------------------------------------

/// Chain-service data source used to build a proof-bearing BEEF for a txid.
///
/// Abstracts the two lookups the builder needs -- the raw transaction bytes and,
/// for a mined transaction, its BUMP merkle path. Implemented for [`Services`]
/// against the live provider collections; the seam keeps the recursive builder
/// unit-testable without real HTTP.
#[async_trait]
trait BeefTxSource {
    /// BUMP merkle path bytes for `txid`, or `None` when unmined/unknown.
    async fn source_merkle_path(&self, txid: &str) -> WalletResult<Option<Vec<u8>>>;
    /// Raw transaction bytes for `txid`, or `None` when unknown.
    async fn source_raw_tx(&self, txid: &str) -> WalletResult<Option<Vec<u8>>>;
}

#[async_trait]
impl BeefTxSource for Services {
    async fn source_merkle_path(&self, txid: &str) -> WalletResult<Option<Vec<u8>>> {
        Ok(self.get_merkle_path(txid, false).await.merkle_path)
    }

    async fn source_raw_tx(&self, txid: &str) -> WalletResult<Option<Vec<u8>>> {
        Ok(self.get_raw_tx(txid, false).await.raw_tx)
    }
}

/// Maximum ancestry recursion depth when building a BEEF from chain lookups.
const MAX_BEEF_ANCESTRY_DEPTH: usize = 64;

/// Build a valid, proof-bearing BEEF for `txid` from chain-service lookups.
///
/// Mirrors the TypeScript `getBeefForTxid`: walk the input ancestry, stopping each
/// branch at the first mined ancestor whose BUMP merkle path proves it. Every
/// included transaction carries either its own merkle proof or the raw transactions
/// of its unproven inputs, so the result verifies under SPV -- unlike a bare
/// single-transaction wrapper with `bump_index: None` and no inputs.
async fn build_beef_for_txid<S>(source: &S, txid: &str) -> WalletResult<Beef>
where
    S: BeefTxSource + Sync + ?Sized,
{
    let mut beef = Beef::new(BEEF_V2);
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    merge_txid_into_beef(source, txid, &mut beef, &mut visited, 0).await?;
    if beef.txs.is_empty() {
        return Err(WalletError::Internal(format!(
            "Could not retrieve raw transaction for txid {txid}"
        )));
    }
    Ok(beef)
}

/// Recursively merge `txid` (and, if unproven, its input ancestry) into `beef`.
async fn merge_txid_into_beef<S>(
    source: &S,
    txid: &str,
    beef: &mut Beef,
    visited: &mut std::collections::HashSet<String>,
    depth: usize,
) -> WalletResult<()>
where
    S: BeefTxSource + Sync + ?Sized,
{
    if depth > MAX_BEEF_ANCESTRY_DEPTH {
        return Err(WalletError::Internal(format!(
            "BEEF ancestry recursion depth exceeded {MAX_BEEF_ANCESTRY_DEPTH} at txid {txid}"
        )));
    }
    if !visited.insert(txid.to_string()) {
        return Ok(());
    }

    let raw_tx = source.source_raw_tx(txid).await?.ok_or_else(|| {
        WalletError::Internal(format!(
            "Could not retrieve raw transaction for txid {txid}"
        ))
    })?;
    let tx = BsvTransaction::from_binary(&mut std::io::Cursor::new(&raw_tx))
        .map_err(|e| WalletError::Internal(format!("Failed to parse transaction {txid}: {e}")))?;

    // A mined transaction is self-proving: attach (or deduplicate) its BUMP and stop the branch.
    if let Some(mp_bytes) = source.source_merkle_path(txid).await? {
        let merkle_path =
            MerklePath::from_binary(&mut std::io::Cursor::new(&mp_bytes)).map_err(|e| {
                WalletError::Internal(format!("Failed to parse merkle path for {txid}: {e}"))
            })?;
        let bump_index = beef
            .merge_bump(&merkle_path)
            .map_err(|e| WalletError::Internal(format!("Failed to merge bump for {txid}: {e}")))?;
        let beef_tx = BeefTx::from_tx(tx, Some(bump_index)).map_err(|e| {
            WalletError::Internal(format!("Failed to build BeefTx for {txid}: {e}"))
        })?;
        beef.txs.push(beef_tx);
        return Ok(());
    }

    // Unproven: include the raw transaction and recurse over its input ancestry.
    let input_txids: Vec<String> = tx
        .inputs
        .iter()
        .filter_map(|input| input.source_txid.clone())
        .collect();
    let beef_tx = BeefTx::from_tx(tx, None)
        .map_err(|e| WalletError::Internal(format!("Failed to build BeefTx for {txid}: {e}")))?;
    beef.txs.push(beef_tx);

    for input_txid in input_txids {
        if !visited.contains(&input_txid) {
            Box::pin(merge_txid_into_beef(
                source,
                &input_txid,
                beef,
                visited,
                depth + 1,
            ))
            .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod beef_builder_tests {
    use super::*;
    use bsv::transaction::merkle_path::{MerklePath, MerklePathLeaf};
    use bsv::transaction::transaction_input::TransactionInput;
    use std::collections::HashMap;
    use std::io::Cursor;

    #[tokio::test]
    async fn arcade_sse_defaults_install_primary_broadcaster_with_same_token() {
        let services = Services::from_chain_with_arcade(
            Chain::Test,
            Some("https://arcade.example".to_string()),
            Some("wallet-token".to_string()),
        );

        assert_eq!(
            services.config.arcade_url.as_deref(),
            Some("https://arcade.example")
        );
        assert_eq!(
            services
                .config
                .arcade_config
                .as_ref()
                .and_then(|config| config.callback_token.as_deref()),
            Some("wallet-token")
        );

        let providers: Vec<String> = services
            .post_beef
            .lock()
            .unwrap()
            .all_services()
            .map(|(_, name)| name.to_string())
            .collect();
        assert_eq!(providers.first().map(String::as_str), Some("ArcadeBeef"));
    }

    #[derive(Default)]
    struct MockTxSource {
        raw: HashMap<String, Vec<u8>>,
        merkle: HashMap<String, Vec<u8>>,
    }

    #[async_trait]
    impl BeefTxSource for MockTxSource {
        async fn source_merkle_path(&self, txid: &str) -> WalletResult<Option<Vec<u8>>> {
            Ok(self.merkle.get(txid).cloned())
        }
        async fn source_raw_tx(&self, txid: &str) -> WalletResult<Option<Vec<u8>>> {
            Ok(self.raw.get(txid).cloned())
        }
    }

    /// A minimal valid single-tx-block BUMP proving `txid_hash`, serialized to bytes.
    fn bump_bytes_for(txid_hash: &str) -> Vec<u8> {
        let level0 = vec![MerklePathLeaf {
            offset: 0,
            hash: Some(txid_hash.to_string()),
            txid: true,
            duplicate: false,
        }];
        let mp = MerklePath::new(800_000, vec![level0]).expect("valid merkle path");
        let mut buf = Vec::new();
        mp.to_binary(&mut buf).expect("serialize merkle path");
        buf
    }

    /// A minimal transaction with no inputs -- returns (raw_bytes, txid).
    fn leaf_tx() -> (Vec<u8>, String) {
        let raw = vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let tx = BsvTransaction::from_binary(&mut Cursor::new(&raw)).unwrap();
        let txid = tx.id().unwrap();
        (raw, txid)
    }

    /// A transaction spending `parent_txid`:0 -- returns (raw_bytes, txid).
    fn tx_spending(parent_txid: &str) -> (Vec<u8>, String) {
        let mut tx = BsvTransaction::new();
        tx.add_input(TransactionInput {
            source_txid: Some(parent_txid.to_string()),
            ..Default::default()
        })
        .expect("spend input has a source txid");
        let mut raw = Vec::new();
        tx.to_binary(&mut raw).unwrap();
        let txid = tx.id().unwrap();
        (raw, txid)
    }

    /// The core parity fix: a proven txid yields a BEEF that carries its merkle
    /// proof (a bump), not the old degenerate `bump_index: None` / empty-inputs wrapper.
    #[tokio::test]
    async fn build_beef_for_proven_txid_carries_merkle_proof() {
        let (raw, txid) = leaf_tx();
        let mut source = MockTxSource::default();
        source.raw.insert(txid.clone(), raw);
        source.merkle.insert(txid.clone(), bump_bytes_for(&txid));

        let beef = build_beef_for_txid(&source, &txid).await.unwrap();

        assert_eq!(
            beef.bumps.len(),
            1,
            "BEEF must carry the merkle proof (bump)"
        );
        assert_eq!(beef.txs.len(), 1);
        assert_eq!(beef.txs[0].txid, txid);
        assert_eq!(
            beef.txs[0].bump_index,
            Some(0),
            "the proven tx must reference its bump, not None"
        );
    }

    /// Unproven target with a proven parent: the BEEF includes the full ancestry
    /// (target raw tx + parent) and the parent's merkle proof.
    #[tokio::test]
    async fn build_beef_for_unproven_txid_includes_proven_ancestry() {
        let (parent_raw, parent_txid) = leaf_tx();
        let (child_raw, child_txid) = tx_spending(&parent_txid);

        let mut source = MockTxSource::default();
        source.raw.insert(parent_txid.clone(), parent_raw);
        source
            .merkle
            .insert(parent_txid.clone(), bump_bytes_for(&parent_txid));
        source.raw.insert(child_txid.clone(), child_raw);
        // child has no merkle proof (unmined)

        let beef = build_beef_for_txid(&source, &child_txid).await.unwrap();

        assert_eq!(beef.bumps.len(), 1, "ancestry proof must be present");
        assert!(beef.find_txid(&child_txid).is_some(), "child tx included");
        assert!(
            beef.find_txid(&parent_txid).is_some(),
            "proven parent included"
        );
    }

    /// A txid the services cannot resolve is an error, not a silent empty BEEF.
    #[tokio::test]
    async fn build_beef_for_unknown_txid_errors() {
        let source = MockTxSource::default();
        let missing = "ee".repeat(32);
        assert!(
            build_beef_for_txid(&source, &missing).await.is_err(),
            "unknown txid must error"
        );
    }

    /// TS parity: `hashOutputScript` returns the plain (unreversed) sha256 of the
    /// script -- the "hashLE" convention -- and the single reversal into ElectrumX
    /// byte order happens once in `validate_script_hash`. Pre-fix, Rust reversed in
    /// BOTH places, so the value queried at WhatsOnChain had the opposite byte order
    /// from TS and `is_utxo` always returned false for real UTXOs.
    ///
    /// Vectors were computed independently (Python hashlib) for a fixed P2PKH script.
    #[test]
    fn hash_output_script_matches_ts_and_query_is_not_double_reversed() {
        use crate::services::providers::whats_on_chain::validate_script_hash;

        // 76a914 <20-byte zero pubkeyhash> 88ac
        let script = hex::decode("76a914000000000000000000000000000000000000000088ac").unwrap();
        // sha256(script), natural (big-endian) byte order == TS `toHex(sha256(script))`.
        let expected_hash = "75def5fcc8bd1a6e9718970604e2728eb114750f6cfd2a2e2cca9d319679b8ac";
        // The scripthash actually sent to WhatsOnChain: validate_script_hash treats a
        // 32-byte default input as hashLE and reverses it exactly once (ElectrumX order).
        let expected_woc_query = "acb87996319dca2c2e2afd6c0f7514b18e72e204069718976e1abdc8fcf5de75";

        let services = Services::from_chain(Chain::Main);
        let hash = services.hash_output_script(&script);
        assert_eq!(
            hash, expected_hash,
            "hash_output_script must return plain sha256(script) (hashLE convention), matching TS"
        );

        // The end-to-end invariant: feeding that hash through the provider's
        // validate_script_hash (default format -> hashLE) yields exactly one reversal,
        // matching TS's WhatsOnChain query -- not a double-reverse back to big-endian.
        let query = validate_script_hash(&hash, None).unwrap();
        assert_eq!(
            query, expected_woc_query,
            "the scripthash sent to WhatsOnChain must be reverse(sha256(script)), matching TS"
        );
    }
}

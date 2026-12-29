//! CDN Bulk Header Ingestor
//!
//! Downloads bulk block headers from Babbage CDN.
//! Based on TypeScript: `wallet-toolbox/src/services/chaintracker/chaintracks/Ingest/BulkIngestorCDN.ts`

use async_trait::async_trait;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use crate::chaintracks::{
    validate_block_header_pow, BlockHeader, BulkIngestor, BulkSyncResult, ChaintracksStorageIngest,
    HeightRange, LiveBlockHeader,
};
use crate::error::{WalletError, WalletResult};
use crate::types::Chain;

use base64::Engine as _;
use sha2::{Digest, Sha256};

#[cfg(test)]
use super::LEGACY_CDN_URL;
use super::{BulkHeaderFileInfo, BulkHeaderFilesInfo, DEFAULT_CDN_URL};

/// Options for the CDN bulk ingestor.
#[derive(Debug, Clone)]
pub struct BulkCdnOptions {
    /// Chain to ingest.
    pub chain: Chain,
    /// CDN base URL.
    pub cdn_url: String,
    /// JSON resource name for the file listing.
    pub json_resource: String,
    /// Maximum headers per file to select (None = no limit).
    pub max_per_file: Option<u32>,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
    /// User-agent string for HTTP requests.
    pub user_agent: String,
}

impl Default for BulkCdnOptions {
    fn default() -> Self {
        BulkCdnOptions {
            chain: Chain::Main,
            cdn_url: DEFAULT_CDN_URL.to_string(),
            json_resource: "mainNetBlockHeaders.json".to_string(),
            max_per_file: None,
            timeout_secs: 60,
            user_agent: "BsvWalletToolbox/1.0".to_string(),
        }
    }
}

impl BulkCdnOptions {
    /// Create options for mainnet.
    pub fn mainnet() -> Self {
        BulkCdnOptions {
            chain: Chain::Main,
            json_resource: "mainNetBlockHeaders.json".to_string(),
            ..Default::default()
        }
    }

    /// Create options for testnet.
    pub fn testnet() -> Self {
        BulkCdnOptions {
            chain: Chain::Test,
            json_resource: "testNetBlockHeaders.json".to_string(),
            ..Default::default()
        }
    }
}

/// CDN-based bulk header ingestor.
///
/// Downloads binary header files from Babbage CDN.
/// Files are organised by height ranges and contain 80 bytes per header.
pub struct BulkCdnIngestor {
    options: BulkCdnOptions,
    client: &'static reqwest::Client,
    storage: RwLock<Option<Arc<dyn ChaintracksStorageIngest>>>,
    /// Cached file listing from the CDN JSON index.
    available_files: RwLock<Option<BulkHeaderFilesInfo>>,
}

impl BulkCdnIngestor {
    /// Create a new CDN bulk ingestor from `options`.
    pub fn new(options: BulkCdnOptions) -> WalletResult<Self> {
        let client = crate::utility::http::shared_streaming_http_client()?;

        Ok(BulkCdnIngestor {
            options,
            client,
            storage: RwLock::new(None),
            available_files: RwLock::new(None),
        })
    }

    /// Create a default mainnet ingestor.
    pub fn mainnet() -> WalletResult<Self> {
        Self::new(BulkCdnOptions::mainnet())
    }

    /// Create a default testnet ingestor.
    pub fn testnet() -> WalletResult<Self> {
        Self::new(BulkCdnOptions::testnet())
    }

    fn get_request(&self, url: &str) -> reqwest::RequestBuilder {
        self.client
            .get(url)
            .timeout(std::time::Duration::from_secs(self.options.timeout_secs))
            .header(reqwest::header::USER_AGENT, &self.options.user_agent)
    }

    /// Build the full URL for a given resource path.
    fn build_url(&self, resource: &str) -> String {
        let base = self.options.cdn_url.trim_end_matches('/');
        format!("{base}/{resource}")
    }

    /// Verify a downloaded file's bytes against an expected SHA-256 digest
    /// (encoded as either lowercase/uppercase hex or standard base64).
    pub fn verify_file_hash(data: &[u8], expected_hash: &str) -> bool {
        let digest = Sha256::digest(data);
        let hex_digest = hex::encode(digest);
        if expected_hash.eq_ignore_ascii_case(&hex_digest) {
            return true;
        }
        let b64_digest = base64::engine::general_purpose::STANDARD.encode(digest);
        expected_hash == b64_digest
    }

    /// Fetch the JSON file listing from the CDN.
    async fn fetch_file_listing(&self) -> WalletResult<BulkHeaderFilesInfo> {
        let url = self.build_url(&self.options.json_resource);
        debug!("Fetching CDN file listing from: {}", url);

        let response = self
            .get_request(&url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| WalletError::Internal(e.to_string()))?;

        if !response.status().is_success() {
            return Err(WalletError::Internal(format!(
                "CDN returned status {}: {}",
                response.status(),
                url
            )));
        }

        let info: BulkHeaderFilesInfo = crate::utility::http::read_json_capped(
            response,
            crate::utility::http::MAX_JSON_BODY_BYTES,
        )
        .await?;

        info!("CDN has {} files available", info.files.len());
        Ok(info)
    }

    /// Validate a manifest-supplied `source_url` against SSRF and insecure schemes.
    ///
    /// URLs matching the caller-configured `cdn_url` origin are always permitted
    /// (allowing local test servers). Any other origin MUST use `https://` and
    /// target a public host (rejecting loopback, private, link-local, unspecified,
    /// and multicast addresses).
    fn validate_source_url(&self, source: &str) -> WalletResult<()> {
        let parsed = reqwest::Url::parse(source).map_err(|e| {
            WalletError::Internal(format!("Invalid CDN source_url '{source}': {e}"))
        })?;
        if let Ok(cdn_base) = reqwest::Url::parse(&self.options.cdn_url) {
            if parsed.origin() == cdn_base.origin() {
                return Ok(());
            }
        }
        if parsed.scheme() != "https" {
            return Err(WalletError::Internal(format!(
                "Refusing non-HTTPS manifest source_url: {source}"
            )));
        }
        let host_raw = parsed.host_str().ok_or_else(|| {
            WalletError::Internal(format!("Manifest source_url missing host: {source}"))
        })?;
        let host = host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw);
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            let is_disallowed_v4 = |v4: std::net::Ipv4Addr| -> bool {
                let octets = v4.octets();
                let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
                let is_benchmark = octets[0] == 198 && (octets[1] & 0xfe) == 18;
                let is_this_net = octets[0] == 0;
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || is_cgnat
                    || is_benchmark
                    || is_this_net
            };
            match ip {
                std::net::IpAddr::V4(v4) => {
                    if is_disallowed_v4(v4) {
                        return Err(WalletError::Internal(format!(
                            "Refusing private/local/reserved IP in manifest source_url: {source}"
                        )));
                    }
                }
                std::net::IpAddr::V6(v6) => {
                    let seg0 = v6.segments()[0];
                    let is_ula = (seg0 & 0xfe00) == 0xfc00;
                    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                    let mapped_private = v6.to_ipv4_mapped().is_some_and(is_disallowed_v4);
                    if v6.is_loopback()
                        || v6.is_unspecified()
                        || v6.is_multicast()
                        || is_ula
                        || is_link_local
                        || mapped_private
                    {
                        return Err(WalletError::Internal(format!(
                            "Refusing private/local IPv6 in manifest source_url: {source}"
                        )));
                    }
                }
            }
        } else {
            let lower = host.to_ascii_lowercase();
            if lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
            {
                return Err(WalletError::Internal(format!(
                    "Refusing local domain in manifest source_url: {source}"
                )));
            }
        }
        Ok(())
    }

    /// Download a binary header file from the CDN, verifying expected size and SHA-256 `file_hash`.
    async fn download_file(&self, file: &BulkHeaderFileInfo) -> WalletResult<Vec<u8>> {
        let valid_file_name = !file.file_name.is_empty()
            && !file.file_name.starts_with('/')
            && !file.file_name.contains("..")
            && file
                .file_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'));
        if !valid_file_name {
            return Err(WalletError::Internal(format!(
                "Invalid CDN manifest file_name: {}",
                file.file_name
            )));
        }
        let source = match file.source_url.as_deref() {
            Some(src) if !src.is_empty() => {
                self.validate_source_url(src)?;
                src
            }
            _ => &self.options.cdn_url,
        };
        let url = format!("{}/{}", source.trim_end_matches('/'), file.file_name);

        debug!(
            "Downloading header file: {} (heights {}-{})",
            file.file_name,
            file.from_height,
            file.effective_to_height()
        );

        let response = self
            .get_request(&url)
            .send()
            .await
            .map_err(|e| WalletError::Internal(e.to_string()))?;

        if !response.status().is_success() {
            return Err(WalletError::Internal(format!(
                "Failed to download {}: status {}",
                url,
                response.status()
            )));
        }

        let data = crate::utility::http::read_body_capped(
            response,
            crate::utility::http::MAX_BULK_HEADERS_BODY_BYTES,
        )
        .await?;

        if data.len() % 80 != 0 {
            return Err(WalletError::Internal(format!(
                "File {} has truncated header data: {} bytes (not a multiple of 80)",
                file.file_name,
                data.len()
            )));
        }

        // Validate expected size when `count` is declared.
        if file.count > 0 {
            let expected_size = (file.count as usize).checked_mul(80).ok_or_else(|| {
                WalletError::Internal(format!(
                    "File {} declared count {} overflows byte size",
                    file.file_name, file.count
                ))
            })?;
            if data.len() != expected_size {
                return Err(WalletError::Internal(format!(
                    "File {} size mismatch: expected {} bytes, got {}",
                    file.file_name,
                    expected_size,
                    data.len()
                )));
            }
        }

        // Validate SHA-256 hash when present in manifest.
        if let Some(ref expected_hash) = file.file_hash {
            if !expected_hash.is_empty() && !Self::verify_file_hash(&data, expected_hash) {
                return Err(WalletError::Internal(format!(
                    "File {} SHA-256 hash verification failed",
                    file.file_name
                )));
            }
        }

        debug!(
            "Downloaded {} bytes for heights {}-{}",
            data.len(),
            file.from_height,
            file.effective_to_height()
        );

        Ok(data)
    }

    /// Parse binary data into `BlockHeader`s, starting at `start_height`.
    pub fn parse_headers(&self, data: &[u8], start_height: u32) -> Vec<BlockHeader> {
        let mut headers = Vec::with_capacity(data.len() / 80);

        for (i, chunk) in data.chunks(80).enumerate() {
            if chunk.len() != 80 {
                warn!("Incomplete header chunk at index {}", i);
                break;
            }

            let Some(offset) = u32::try_from(i).ok() else {
                warn!("Header index {} overflows u32", i);
                break;
            };
            let Some(height) = start_height.checked_add(offset) else {
                warn!("Header height overflows u32 at index {}", i);
                break;
            };

            let header = self.deserialize_header(chunk, height);
            headers.push(header);
        }

        headers
    }

    /// Deserialize a single 80-byte Bitcoin wire header at the given `height`.
    ///
    /// Wire bytes for `previous_hash` (`[4..36]`) and `merkle_root` (`[36..68]`) are
    /// in internal little-endian byte order and MUST be reversed to big-endian display
    /// hex to match `BaseBlockHeader::to_bytes()` and `BulkWocIngestor::deserialize_header()`.
    pub fn deserialize_header(&self, data: &[u8], height: u32) -> BlockHeader {
        // Version (4 bytes, little-endian)
        let version = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);

        // Previous hash (32 bytes internal LE → reversed display hex)
        let mut prev_hash = [0u8; 32];
        prev_hash.copy_from_slice(&data[4..36]);
        prev_hash.reverse();
        let previous_hash = hex::encode(prev_hash);

        // Merkle root (32 bytes internal LE → reversed display hex)
        let mut merkle = [0u8; 32];
        merkle.copy_from_slice(&data[36..68]);
        merkle.reverse();
        let merkle_root = hex::encode(merkle);

        // Time (4 bytes, little-endian)
        let time = u32::from_le_bytes([data[68], data[69], data[70], data[71]]);

        // Bits (4 bytes, little-endian)
        let bits = u32::from_le_bytes([data[72], data[73], data[74], data[75]]);

        // Nonce (4 bytes, little-endian)
        let nonce = u32::from_le_bytes([data[76], data[77], data[78], data[79]]);

        // Compute block hash via the free function in crate::chaintracks::types.
        let arr: &[u8; 80] = data.try_into().expect("already checked len == 80");
        let hash = crate::chaintracks::compute_block_hash(arr);

        BlockHeader {
            version,
            previous_hash,
            merkle_root,
            time,
            bits,
            nonce,
            height,
            hash,
        }
    }

    /// Select files from `files` that overlap with `range` and belong to the correct chain.
    fn select_files_for_range(
        &self,
        files: &[BulkHeaderFileInfo],
        range: &HeightRange,
    ) -> Vec<BulkHeaderFileInfo> {
        let chain_str = self.options.chain.to_string();

        files
            .iter()
            .filter(|f| {
                if !f.chain.is_empty() && f.chain != chain_str {
                    return false;
                }
                let file_range = HeightRange::new(f.from_height, f.effective_to_height());
                range.overlaps(&file_range)
            })
            .cloned()
            .collect()
    }

    /// Ensure the file listing cache is populated, then return headers for `fetch_range`.
    pub async fn fetch_headers_for_range(
        &self,
        fetch_range: &HeightRange,
    ) -> WalletResult<Vec<BlockHeader>> {
        // Ensure file listing is cached.
        {
            let mut cached = self.available_files.write().await;
            if cached.is_none() {
                *cached = Some(self.fetch_file_listing().await?);
            }
        }

        let files_info = self.available_files.read().await;
        let files = files_info
            .as_ref()
            .map(|i| i.files.clone())
            .unwrap_or_default();

        let selected = self.select_files_for_range(&files, fetch_range);

        if selected.is_empty() {
            debug!("No CDN files available for range {:?}", fetch_range);
            return Ok(vec![]);
        }

        let mut all_headers = Vec::new();

        for file in selected {
            let data = self.download_file(&file).await?;
            let headers = self.parse_headers(&data, file.from_height);

            for header in headers {
                if fetch_range.contains(header.height) {
                    all_headers.push(header);
                }
            }
        }

        // Sort by height.
        all_headers.sort_by_key(|h| h.height);

        info!(
            "Fetched {} headers from CDN for range {:?}",
            all_headers.len(),
            fetch_range
        );

        Ok(all_headers)
    }

    /// Get the available height range from the cached file listing.
    async fn get_available_range_from_cache(&self) -> WalletResult<Option<HeightRange>> {
        let cached = self.available_files.read().await;

        if let Some(ref info) = *cached {
            let chain_str = self.options.chain.to_string();
            let mut low = u32::MAX;
            let mut high = 0u32;

            for file in &info.files {
                if file.chain.is_empty() || file.chain == chain_str {
                    low = low.min(file.from_height);
                    high = high.max(file.effective_to_height());
                }
            }

            if low <= high {
                return Ok(Some(HeightRange::new(low, high)));
            }
        }

        Ok(None)
    }

    /// Synchronize missing height ranges from CDN files into attached storage,
    /// streaming one file at a time in bounded batches so peak RAM stays flat.
    async fn sync_missing_files(&self) -> WalletResult<BulkSyncResult> {
        const BULK_BATCH_SIZE: usize = 10_000;
        const LIVE_TIP_WINDOW: u32 = 200;

        let listing = self.fetch_file_listing().await?;
        let files = listing.files.clone();
        *self.available_files.write().await = Some(listing);

        let avail = match self.get_available_range_from_cache().await? {
            Some(r) => r,
            None => {
                return Ok(BulkSyncResult {
                    live_headers: vec![],
                    done: true,
                });
            }
        };

        let storage = self.storage.read().await.clone();

        // Compute missing ranges relative to storage (both bulk and live).
        let mut missing_ranges = vec![avail.clone()];
        if let Some(ref stor) = storage {
            let mut covered = stor.get_available_height_ranges().await?;
            if let Some(live_range) = stor.find_live_height_range().await? {
                covered.push(live_range);
            }
            for cov in covered {
                missing_ranges = missing_ranges
                    .into_iter()
                    .flat_map(|r| r.subtract(&cov))
                    .collect();
            }
        }

        missing_ranges.sort_by_key(|r| r.low);

        let bulk_cutoff = avail.high.saturating_sub(LIVE_TIP_WINDOW);
        let mut bulk_batch: Vec<BlockHeader> = Vec::with_capacity(BULK_BATCH_SIZE);
        let mut recent_live: Vec<BlockHeader> = Vec::new();
        let mut prev_height_hash: Option<(u32, String)> = None;

        for range in missing_ranges {
            let mut selected = self.select_files_for_range(&files, &range);
            selected.sort_by_key(|f| f.from_height);

            for file in selected {
                let data = self.download_file(&file).await?;
                let (chunks, remainder) = data.as_chunks::<80>();
                if !remainder.is_empty() {
                    return Err(WalletError::Internal(format!(
                        "CDN header file {} has truncated data: {} bytes ({} trailing bytes)",
                        file.file_name,
                        data.len(),
                        remainder.len()
                    )));
                }
                if !chunks.is_empty() {
                    if let Some(ref expected_prev) = file.prev_hash {
                        if !expected_prev.is_empty() {
                            let first_hdr = self.deserialize_header(&chunks[0], file.from_height);
                            if !first_hdr.previous_hash.eq_ignore_ascii_case(expected_prev) {
                                return Err(WalletError::Internal(format!(
                                    "CDN file {} first header previous_hash mismatch: expected {}, got {}",
                                    file.file_name, expected_prev, first_hdr.previous_hash
                                )));
                            }
                        }
                    }
                    if let Some(ref expected_last) = file.last_hash {
                        if !expected_last.is_empty() {
                            let last_idx = u32::try_from(chunks.len() - 1).map_err(|_| {
                                WalletError::Internal("CDN header index overflow".to_string())
                            })?;
                            let last_height =
                                file.from_height.checked_add(last_idx).ok_or_else(|| {
                                    WalletError::Internal("CDN header height overflow".to_string())
                                })?;
                            let last_hdr =
                                self.deserialize_header(&chunks[chunks.len() - 1], last_height);
                            if !last_hdr.hash.eq_ignore_ascii_case(expected_last) {
                                return Err(WalletError::Internal(format!(
                                    "CDN file {} last header hash mismatch: expected {}, got {}",
                                    file.file_name, expected_last, last_hdr.hash
                                )));
                            }
                        }
                    }
                }
                for (i, chunk) in chunks.iter().enumerate() {
                    let offset = u32::try_from(i).map_err(|_| {
                        WalletError::Internal("CDN header index overflow".to_string())
                    })?;
                    let height = file.from_height.checked_add(offset).ok_or_else(|| {
                        WalletError::Internal("CDN header height overflow".to_string())
                    })?;
                    if !range.contains(height) {
                        continue;
                    }
                    let header = self.deserialize_header(chunk, height);
                    if !validate_block_header_pow(&header) {
                        return Err(WalletError::Internal(format!(
                            "CDN header at height {} ({}) failed Proof-of-Work validation",
                            header.height, header.hash
                        )));
                    }

                    // Verify continuous previous_hash chain linkage.
                    if height > 0 {
                        let expected_prev = match &prev_height_hash {
                            Some((ph, hash)) if *ph == height - 1 => Some(hash.clone()),
                            _ => match &storage {
                                Some(stor) => stor
                                    .find_header_for_height(height - 1)
                                    .await?
                                    .map(|p| p.hash),
                                None => None,
                            },
                        };
                        if let Some(expected) = expected_prev {
                            if header.previous_hash != expected {
                                return Err(WalletError::Internal(format!(
                                    "CDN header at height {} ({}) has broken previous_hash: expected {}, got {}",
                                    header.height, header.hash, expected, header.previous_hash
                                )));
                            }
                        }
                    }
                    prev_height_hash = Some((height, header.hash.clone()));

                    if let Some(ref stor) = storage {
                        if header.height < bulk_cutoff {
                            bulk_batch.push(header);
                            if bulk_batch.len() >= BULK_BATCH_SIZE {
                                stor.insert_bulk_headers_batch(&bulk_batch).await?;
                                bulk_batch.clear();
                            }
                        } else {
                            if !bulk_batch.is_empty() {
                                stor.insert_bulk_headers_batch(&bulk_batch).await?;
                                bulk_batch.clear();
                            }
                            let live = LiveBlockHeader {
                                version: header.version,
                                previous_hash: header.previous_hash.clone(),
                                merkle_root: header.merkle_root.clone(),
                                time: header.time,
                                bits: header.bits,
                                nonce: header.nonce,
                                height: header.height,
                                hash: header.hash.clone(),
                                chain_work: String::new(),
                                is_chain_tip: false,
                                is_active: false,
                                header_id: None,
                                previous_header_id: None,
                            };
                            stor.insert_header(live).await?;
                            recent_live.push(header);
                            if recent_live.len() > crate::chaintracks::MAX_LIVE_HEADER_CACHE {
                                let excess =
                                    recent_live.len() - crate::chaintracks::MAX_LIVE_HEADER_CACHE;
                                recent_live.drain(..excess);
                            }
                        }
                    } else {
                        recent_live.push(header);
                        if recent_live.len() > crate::chaintracks::MAX_LIVE_HEADER_CACHE {
                            let excess =
                                recent_live.len() - crate::chaintracks::MAX_LIVE_HEADER_CACHE;
                            recent_live.drain(..excess);
                        }
                    }
                }
            }
        }

        if !bulk_batch.is_empty() {
            if let Some(ref stor) = storage {
                stor.insert_bulk_headers_batch(&bulk_batch).await?;
            }
            bulk_batch.clear();
        }

        recent_live.sort_by_key(|h| h.height);

        Ok(BulkSyncResult {
            live_headers: recent_live,
            done: true,
        })
    }
}

#[async_trait]
impl BulkIngestor for BulkCdnIngestor {
    /// Returns the highest height available in the cached CDN listing, or 0 if not yet fetched.
    async fn get_present_height(&self) -> WalletResult<u32> {
        Ok(self
            .get_available_range_from_cache()
            .await?
            .map(|r| r.high)
            .unwrap_or(0))
    }

    /// Synchronize missing bulk headers from the CDN into attached storage,
    /// validating file SHA-256 hashes and Proof-of-Work.
    async fn synchronize(&self) -> WalletResult<BulkSyncResult> {
        info!("CDN bulk sync: starting synchronize()");
        self.sync_missing_files().await
    }

    /// Fetch missing bulk headers from the CDN (delegates to `sync_missing_files`).
    async fn fetch_headers(&self) -> WalletResult<BulkSyncResult> {
        info!("CDN bulk sync: starting fetch_headers()");
        self.sync_missing_files().await
    }

    async fn set_storage(&self, storage: Arc<dyn ChaintracksStorageIngest>) -> WalletResult<()> {
        let mut guard = self.storage.write().await;
        *guard = Some(storage);
        Ok(())
    }

    async fn shutdown(&self) -> WalletResult<()> {
        info!("CDN bulk ingestor shutting down");
        *self.storage.write().await = None;
        *self.available_files.write().await = None;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deserialize_header() {
        let ingestor = BulkCdnIngestor::new(BulkCdnOptions::mainnet()).unwrap();

        // Genesis block header bytes (80 bytes)
        let genesis_hex = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
        let genesis_bytes = hex::decode(genesis_hex).unwrap();

        let header = ingestor.deserialize_header(&genesis_bytes, 0);

        assert_eq!(header.height, 0);
        assert_eq!(header.version, 1);
        assert_eq!(header.nonce, 2083236893);
    }

    #[test]
    fn test_options_creation() {
        let mainnet = BulkCdnOptions::mainnet();
        assert_eq!(mainnet.chain, Chain::Main);
        assert!(mainnet.json_resource.contains("main"));

        let testnet = BulkCdnOptions::testnet();
        assert_eq!(testnet.chain, Chain::Test);
        assert!(testnet.json_resource.contains("test"));
    }

    #[tokio::test]
    async fn test_build_url() {
        let ingestor = BulkCdnIngestor::new(BulkCdnOptions::mainnet()).unwrap();
        let url = ingestor.build_url("test.json");
        assert!(url.ends_with("/test.json"));
        assert!(!url.contains("//test")); // No double slashes
    }

    #[test]
    fn test_default_cdn_url() {
        assert!(DEFAULT_CDN_URL.starts_with("https://"));
        assert!(DEFAULT_CDN_URL.contains("bsv-headers"));
    }

    #[test]
    fn test_legacy_cdn_url() {
        assert!(LEGACY_CDN_URL.starts_with("https://"));
        assert!(LEGACY_CDN_URL.contains("projectbabbage"));
    }

    #[test]
    fn test_options_default() {
        let opts = BulkCdnOptions::default();
        assert_eq!(opts.chain, Chain::Main);
        assert_eq!(opts.timeout_secs, 60);
        assert!(opts.cdn_url.contains("bsv-headers"));
    }

    #[test]
    fn test_bulk_header_file_info_serialization() {
        let info = BulkHeaderFileInfo {
            file_name: "0_99999_headers.bin".to_string(),
            from_height: 0,
            to_height: 99999,
            count: 100000,
            file_hash: Some("abc123".to_string()),
            chain: "main".to_string(),
            source_url: None,
            ..Default::default()
        };

        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("fileName"));
        assert!(json.contains("fromHeight"));
        assert!(json.contains("toHeight"));

        let deserialized: BulkHeaderFileInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.from_height, 0);
        assert_eq!(deserialized.to_height, 99999);
    }

    #[test]
    fn test_bulk_header_files_info_serialization() {
        let info = BulkHeaderFilesInfo {
            files: vec![],
            headers_per_file: 100000,
            last_updated: Some("2024-01-01".to_string()),
            ..Default::default()
        };

        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("headersPerFile"));
        assert!(json.contains("lastUpdated"));
    }

    #[test]
    fn test_select_files_for_range() {
        let ingestor = BulkCdnIngestor::new(BulkCdnOptions::mainnet()).unwrap();

        let files = vec![
            BulkHeaderFileInfo {
                file_name: "0_99999.bin".to_string(),
                from_height: 0,
                to_height: 99999,
                count: 100000,
                file_hash: None,
                chain: "main".to_string(),
                source_url: None,
                ..Default::default()
            },
            BulkHeaderFileInfo {
                file_name: "100000_199999.bin".to_string(),
                from_height: 100000,
                to_height: 199999,
                count: 100000,
                file_hash: None,
                chain: "main".to_string(),
                source_url: None,
                ..Default::default()
            },
            BulkHeaderFileInfo {
                file_name: "0_99999_test.bin".to_string(),
                from_height: 0,
                to_height: 99999,
                count: 100000,
                file_hash: None,
                chain: "test".to_string(),
                source_url: None,
                ..Default::default()
            },
        ];

        // Test selecting mainnet files in range
        let range = HeightRange::new(50000, 150000);
        let selected = ingestor.select_files_for_range(&files, &range);

        assert_eq!(selected.len(), 2);
        assert!(selected.iter().all(|f| f.chain == "main"));
    }

    #[test]
    fn test_parse_headers_multiple() {
        let ingestor = BulkCdnIngestor::new(BulkCdnOptions::mainnet()).unwrap();

        // Create 2 headers worth of data (160 bytes)
        let genesis_hex = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
        let genesis_bytes = hex::decode(genesis_hex).unwrap();

        let mut data = Vec::new();
        data.extend_from_slice(&genesis_bytes);
        data.extend_from_slice(&genesis_bytes);

        let headers = ingestor.parse_headers(&data, 0);

        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0].height, 0);
        assert_eq!(headers[1].height, 1);
    }

    #[test]
    fn test_parse_headers_incomplete() {
        let ingestor = BulkCdnIngestor::new(BulkCdnOptions::mainnet()).unwrap();

        // 90 bytes — 1 complete header + 10 bytes
        let genesis_hex = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
        let genesis_bytes = hex::decode(genesis_hex).unwrap();

        let mut data = Vec::new();
        data.extend_from_slice(&genesis_bytes);
        data.extend_from_slice(&[0u8; 10]); // Incomplete header

        let headers = ingestor.parse_headers(&data, 0);

        // Should only parse the complete header
        assert_eq!(headers.len(), 1);
    }

    #[test]
    fn test_compute_block_hash() {
        let ingestor = BulkCdnIngestor::new(BulkCdnOptions::mainnet()).unwrap();

        // Genesis block header
        let genesis_hex = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
        let genesis_bytes = hex::decode(genesis_hex).unwrap();

        // Call deserialize_header which internally calls compute_block_hash
        let header = ingestor.deserialize_header(&genesis_bytes, 0);

        // Genesis block hash (reversed for display)
        assert_eq!(
            header.hash,
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
    }

    #[tokio::test]
    async fn test_ingestor_creation() {
        let mainnet = BulkCdnIngestor::mainnet();
        assert!(mainnet.is_ok());

        let testnet = BulkCdnIngestor::testnet();
        assert!(testnet.is_ok());
    }

    #[tokio::test]
    async fn test_get_present_height() {
        let ingestor = BulkCdnIngestor::mainnet().unwrap();

        // CDN returns 0 for present height
        let height = ingestor.get_present_height().await;
        assert!(height.is_ok());
        assert_eq!(height.unwrap(), 0);
    }

    #[test]
    fn test_validate_source_url_ssrf_guards() {
        let ingestor = BulkCdnIngestor::new(BulkCdnOptions::mainnet()).unwrap();

        // Public HTTPS URLs and the configured CDN origin are allowed.
        assert!(ingestor
            .validate_source_url("https://cdn.example.com/headers/0_99999.bin")
            .is_ok());
        assert!(ingestor
            .validate_source_url(&format!("{DEFAULT_CDN_URL}/0_99999.bin"))
            .is_ok());

        // Plain HTTP, loopback, RFC1918, CGNAT, benchmark, 0.0.0.0/8, cloud metadata, IPv6 local, and .local domains are rejected.
        for blocked in [
            "http://cdn.example.com/headers.bin",
            "https://127.0.0.1/secret",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://192.168.1.1/router",
            "https://100.64.0.1/cgnat",
            "https://198.18.0.1/benchmark",
            "https://0.0.0.0/this-net",
            "https://0.1.2.3/this-net",
            "https://[::1]/loopback",
            "https://[fc00::1]/ula",
            "https://[::ffff:127.0.0.1]/mapped",
            "https://[::ffff:100.64.0.1]/mapped-cgnat",
            "https://localhost/admin",
            "https://sub.localhost/admin",
            "https://metadata.google.internal/computeMetadata",
        ] {
            assert!(
                ingestor.validate_source_url(blocked).is_err(),
                "expected validate_source_url to reject {blocked}"
            );
        }

        // Same-origin local test servers explicitly configured via cdn_url remain allowed.
        let mut local_opts = BulkCdnOptions::mainnet();
        local_opts.cdn_url = "http://127.0.0.1:18080".to_string();
        let local_ingestor = BulkCdnIngestor::new(local_opts).unwrap();
        assert!(local_ingestor
            .validate_source_url("http://127.0.0.1:18080/0_99.bin")
            .is_ok());
        // Different local port/origin is still rejected.
        assert!(local_ingestor
            .validate_source_url("http://127.0.0.1:19999/other.bin")
            .is_err());
    }

    #[tokio::test]
    async fn test_download_file_rejects_invalid_file_name() {
        let ingestor = BulkCdnIngestor::new(BulkCdnOptions::mainnet()).unwrap();
        for bad_name in [
            "",
            "/etc/passwd",
            "../secret.bin",
            "dir/../../secret.bin",
            "headers.bin?token=1",
            "headers.bin#frag",
            "headers.bin\\evil",
            "headers with spaces.bin",
        ] {
            let info = BulkHeaderFileInfo {
                file_name: bad_name.to_string(),
                count: 1,
                ..Default::default()
            };
            let err = ingestor
                .download_file(&info)
                .await
                .expect_err(&format!("expected invalid file_name '{bad_name}' to fail"));
            assert!(
                err.to_string().contains("Invalid CDN manifest file_name"),
                "unexpected error for '{bad_name}': {err}"
            );
        }
    }
}

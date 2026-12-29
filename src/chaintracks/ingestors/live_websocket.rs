//! WebSocket-based Live Header Ingestor
//!
//! Connects to WhatsOnChain WebSocket for real-time block header updates.
//! Based on TypeScript: `wallet-toolbox/src/services/chaintracker/chaintracks/Ingest/LiveIngestorWhatsOnChainWs.ts`

use async_trait::async_trait;
use serde::Deserialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex, RwLock};
use tracing::{debug, error, info, warn};

use super::{
    ws_header_to_block_header, WocWsBlockHeader, WOC_API_URL_MAIN, WOC_API_URL_TEST,
    WOC_WS_URL_MAIN, WOC_WS_URL_TEST,
};
use crate::chaintracks::{BlockHeader, ChaintracksStorageIngest, LiveBlockHeader, LiveIngestor};
use crate::error::{WalletError, WalletResult};
use crate::types::Chain;

// ---------------------------------------------------------------------------
// History URL constants (not in mod.rs)
// ---------------------------------------------------------------------------

/// WebSocket URL for historical headers (mainnet)
#[allow(dead_code)]
pub const WOC_WS_HISTORY_URL_MAIN: &str =
    "wss://socket-v2.whatsonchain.com/websocket/blockheaders/history";

/// WebSocket URL for historical headers (testnet)
#[allow(dead_code)]
pub const WOC_WS_HISTORY_URL_TEST: &str =
    "wss://socket-v2-testnet.whatsonchain.com/websocket/blockheaders/history";

// ---------------------------------------------------------------------------
// WsError
// ---------------------------------------------------------------------------

/// Error types specific to WebSocket operations
#[derive(Debug)]
#[allow(dead_code)]
pub enum WsError {
    ConnectionFailed(String),
    MessageParseFailed(String),
    IdleTimeout,
    Stopped,
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WsError::ConnectionFailed(msg) => write!(f, "WebSocket connection failed: {msg}"),
            WsError::MessageParseFailed(msg) => write!(f, "Failed to parse message: {msg}"),
            WsError::IdleTimeout => write!(f, "WebSocket idle timeout"),
            WsError::Stopped => write!(f, "WebSocket stopped"),
        }
    }
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/// Options for WebSocket live ingestor
#[derive(Debug, Clone)]
pub struct LiveWebSocketOptions {
    /// Chain to monitor
    pub chain: Chain,
    /// API key (optional)
    pub api_key: Option<String>,
    /// Idle timeout in milliseconds before reconnecting
    pub idle_timeout_ms: u64,
    /// Ping interval in milliseconds
    pub ping_interval_ms: u64,
    /// Maximum reconnection attempts
    pub max_reconnect_attempts: u32,
    /// Reconnect delay in milliseconds
    pub reconnect_delay_ms: u64,
    /// User agent for HTTP requests (fallback)
    pub user_agent: String,
    /// HTTP timeout for fallback requests
    pub http_timeout_secs: u64,
}

impl Default for LiveWebSocketOptions {
    fn default() -> Self {
        LiveWebSocketOptions {
            chain: Chain::Main,
            api_key: None,
            idle_timeout_ms: 100_000,
            ping_interval_ms: 10_000,
            max_reconnect_attempts: 10,
            reconnect_delay_ms: 5000,
            user_agent: "BsvWalletToolbox/1.0".to_string(),
            http_timeout_secs: 30,
        }
    }
}

impl LiveWebSocketOptions {
    /// Create options for mainnet
    pub fn mainnet() -> Self {
        Self::default()
    }

    /// Create options for testnet
    pub fn testnet() -> Self {
        LiveWebSocketOptions {
            chain: Chain::Test,
            ..Default::default()
        }
    }

    /// Set API key
    pub fn with_api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = Some(key.into());
        self
    }

    /// Set idle timeout
    pub fn with_idle_timeout(mut self, ms: u64) -> Self {
        self.idle_timeout_ms = ms;
        self
    }
}

// ---------------------------------------------------------------------------
// Ingestor struct
// ---------------------------------------------------------------------------

/// WebSocket-based live header ingestor
///
/// Connects to WhatsOnChain WebSocket for real-time block notifications.
/// Provides lower latency than polling but requires persistent connection.
pub struct LiveWebSocketIngestor {
    options: LiveWebSocketOptions,
    http_client: &'static reqwest::Client,
    api_key_header: Option<reqwest::header::HeaderValue>,
    storage: Arc<RwLock<Option<Arc<dyn ChaintracksStorageIngest>>>>,

    /// Whether the ingestor should be running
    running: Arc<AtomicBool>,

    /// Broadcast channel for new headers
    sender: broadcast::Sender<LiveBlockHeader>,

    /// Error count for monitoring
    error_count: Arc<RwLock<Vec<(i32, String)>>>,

    /// Cancellation token interrupting reconnect sleeps and active socket reads
    cancel: Arc<Mutex<tokio_util::sync::CancellationToken>>,

    /// Tracked background listener task handle for clean shutdown
    task_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl Drop for LiveWebSocketIngestor {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Ok(token) = self.cancel.try_lock() {
            token.cancel();
        }
        if let Ok(mut guard) = self.task_handle.try_lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl LiveWebSocketIngestor {
    /// Create a new WebSocket live ingestor
    pub fn new(options: LiveWebSocketOptions) -> WalletResult<Self> {
        let api_key_header = match options.api_key {
            Some(ref key) => Some(reqwest::header::HeaderValue::from_str(key).map_err(|_| {
                WalletError::InvalidParameter {
                    parameter: "api_key".to_string(),
                    must_be: "a valid HTTP header value".to_string(),
                }
            })?),
            None => None,
        };

        let http_client = crate::utility::http::shared_streaming_http_client()?;

        let (sender, _) = broadcast::channel(100);

        Ok(LiveWebSocketIngestor {
            options,
            http_client,
            api_key_header,
            storage: Arc::new(RwLock::new(None)),
            running: Arc::new(AtomicBool::new(false)),
            sender,
            error_count: Arc::new(RwLock::new(Vec::new())),
            cancel: Arc::new(Mutex::new(tokio_util::sync::CancellationToken::new())),
            task_handle: Arc::new(Mutex::new(None)),
        })
    }

    /// Create a default mainnet ingestor
    pub fn mainnet() -> WalletResult<Self> {
        Self::new(LiveWebSocketOptions::mainnet())
    }

    /// Create a default testnet ingestor
    pub fn testnet() -> WalletResult<Self> {
        Self::new(LiveWebSocketOptions::testnet())
    }

    fn get_request(&self, url: &str) -> reqwest::RequestBuilder {
        let mut req = self
            .http_client
            .get(url)
            .timeout(std::time::Duration::from_secs(
                self.options.http_timeout_secs,
            ))
            .header(reqwest::header::USER_AGENT, &self.options.user_agent);
        if let Some(ref key) = self.api_key_header {
            req = req.header("woc-api-key", key.clone());
        }
        req
    }

    /// Get WebSocket URL for the configured chain
    fn ws_url(&self) -> &'static str {
        match self.options.chain {
            Chain::Main => WOC_WS_URL_MAIN,
            Chain::Test | Chain::Stn | Chain::Ttn | Chain::Tstn | Chain::Regtest | Chain::Mock => {
                WOC_WS_URL_TEST
            }
        }
    }

    /// Get REST API URL for the configured chain
    fn api_url(&self) -> &'static str {
        match self.options.chain {
            Chain::Main => WOC_API_URL_MAIN,
            Chain::Test | Chain::Stn | Chain::Ttn | Chain::Tstn | Chain::Regtest | Chain::Mock => {
                WOC_API_URL_TEST
            }
        }
    }

    /// Compute capped exponential reconnect delay in milliseconds (capped at 60s).
    pub fn reconnect_delay_for_attempt(&self, attempt: u32) -> u64 {
        let base = self.options.reconnect_delay_ms.max(500);
        let shift = attempt.saturating_sub(1).min(6);
        base.saturating_mul(1u64 << shift).min(60_000)
    }

    /// Fetch a header by hash via HTTP (fallback)
    async fn fetch_header_by_hash_http(&self, hash: &str) -> WalletResult<Option<BlockHeader>> {
        let url = format!("{}/block/{}/header", self.api_url(), hash);
        debug!("Fetching header by hash via HTTP: {}", hash);

        let response = self
            .get_request(&url)
            .send()
            .await
            .map_err(|e| WalletError::NetworkChain(e.to_string()))?;

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }

        if !response.status().is_success() {
            return Err(WalletError::NetworkChain(format!(
                "WOC header lookup returned status {}",
                response.status()
            )));
        }

        #[derive(Deserialize)]
        struct WocHeaderResp {
            hash: String,
            height: u32,
            version: u32,
            merkleroot: String,
            time: u32,
            bits: String,
            nonce: u32,
            previousblockhash: Option<String>,
        }

        let woc: WocHeaderResp = crate::utility::http::read_json_capped(
            response,
            crate::utility::http::MAX_JSON_BODY_BYTES,
        )
        .await?;
        let bits = u32::from_str_radix(&woc.bits, 16).unwrap_or(0);

        Ok(Some(BlockHeader {
            version: woc.version,
            previous_hash: woc.previousblockhash.unwrap_or_else(|| "0".repeat(64)),
            merkle_root: woc.merkleroot,
            time: woc.time,
            bits,
            nonce: woc.nonce,
            height: woc.height,
            hash: woc.hash,
        }))
    }

    /// Run the WebSocket listener loop with infinite capped exponential backoff.
    async fn websocket_loop(
        self: Arc<Self>,
        live_headers: Arc<RwLock<Vec<BlockHeader>>>,
        cancel: tokio_util::sync::CancellationToken,
    ) {
        info!("Starting WebSocket listener for {:?}", self.options.chain);

        let mut reconnect_attempts: u32 = 0;

        while self.running.load(Ordering::SeqCst) && !cancel.is_cancelled() {
            let outcome = tokio::select! {
                _ = cancel.cancelled() => {
                    info!("WebSocket listener cancelled");
                    break;
                }
                res = self.connect_and_listen(&live_headers) => res,
            };
            match outcome {
                Ok((true, _)) => {
                    // Normal shutdown requested
                    info!("WebSocket listener stopped normally");
                    break;
                }
                Ok((false, received_any)) => {
                    if received_any {
                        reconnect_attempts = 0;
                    }
                    reconnect_attempts = reconnect_attempts.saturating_add(1);
                    let delay_ms = self.reconnect_delay_for_attempt(reconnect_attempts);
                    warn!(
                        "WebSocket connection lost, reconnecting in {}ms (attempt {})",
                        delay_ms, reconnect_attempts
                    );
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(tokio::time::Duration::from_millis(delay_ms)) => {}
                    }
                }
                Err(e) => {
                    reconnect_attempts = reconnect_attempts.saturating_add(1);
                    let delay_ms = self.reconnect_delay_for_attempt(reconnect_attempts);
                    error!(
                        "WebSocket error: {}, reconnecting in {}ms (attempt {})",
                        e, delay_ms, reconnect_attempts
                    );
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(tokio::time::Duration::from_millis(delay_ms)) => {}
                    }
                }
            }
        }

        self.running.store(false, Ordering::SeqCst);
        info!("WebSocket loop terminated");
    }

    /// Connect to WebSocket and listen for messages.
    ///
    /// Returns `Ok((true, _))` if stopped normally, `Ok((false, received_any))` if connection lost.
    async fn connect_and_listen(
        &self,
        live_headers: &Arc<RwLock<Vec<BlockHeader>>>,
    ) -> WalletResult<(bool, bool)> {
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::connect_async;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::Message;

        let url = self.ws_url();
        info!("Connecting to WebSocket: {}", url);

        let mut request = url.into_client_request().map_err(|e| {
            WalletError::NetworkChain(format!("Invalid WebSocket request URL: {e}"))
        })?;
        if let Some(ref api_key) = self.options.api_key {
            if let Ok(val) = tokio_tungstenite::tungstenite::http::HeaderValue::from_str(api_key) {
                request.headers_mut().insert("woc-api-key", val);
            }
        }

        let (ws_stream, _) = connect_async(request)
            .await
            .map_err(|e| WalletError::NetworkChain(format!("WebSocket connect failed: {e}")))?;

        info!("WebSocket connected");

        let (mut write, mut read) = ws_stream.split();

        // Send Centrifugo/WoC v2 connect + blockHeaders channel subscription frames
        write
            .send(Message::Text(
                r#"{"connect":{"name":"bsv-wallet-toolbox"},"id":1}"#.to_string(),
            ))
            .await
            .map_err(|e| {
                WalletError::NetworkChain(format!("WebSocket connect frame failed: {e}"))
            })?;
        write
            .send(Message::Text(
                r#"{"subscribe":{"channel":"blockHeaders"},"id":2}"#.to_string(),
            ))
            .await
            .map_err(|e| {
                WalletError::NetworkChain(format!("WebSocket subscribe frame failed: {e}"))
            })?;

        let mut last_message_time = std::time::Instant::now();
        let idle_timeout = std::time::Duration::from_millis(self.options.idle_timeout_ms);
        let ping_interval = std::time::Duration::from_millis(self.options.ping_interval_ms);
        let mut last_ping_time = std::time::Instant::now();
        let mut received_any = false;

        loop {
            // Check if we should stop
            if !self.running.load(Ordering::SeqCst) {
                info!("Stop signal received, closing WebSocket");
                let _ = write.close().await;
                return Ok((true, received_any));
            }

            // Send ping if needed
            if last_ping_time.elapsed() > ping_interval {
                debug!("Sending ping");
                if write.send(Message::Text("{}".to_string())).await.is_err() {
                    warn!("Failed to send ping");
                    return Ok((false, received_any));
                }
                last_ping_time = std::time::Instant::now();
            }

            // Check for idle timeout
            if last_message_time.elapsed() > idle_timeout {
                warn!("WebSocket idle timeout");
                return Ok((false, received_any));
            }

            // Try to receive a message with timeout
            let receive_timeout =
                tokio::time::timeout(std::time::Duration::from_secs(1), read.next()).await;

            match receive_timeout {
                Ok(Some(Ok(message))) => {
                    last_message_time = std::time::Instant::now();
                    received_any = true;

                    match message {
                        Message::Text(text) => {
                            if text.is_empty() {
                                continue;
                            }

                            if let Err(e) = self.process_message(&text, live_headers).await {
                                warn!("Error processing message: {}", e);
                            }
                        }
                        Message::Binary(data) => {
                            if let Ok(text) = String::from_utf8(data.to_vec()) {
                                if let Err(e) = self.process_message(&text, live_headers).await {
                                    warn!("Error processing binary message: {}", e);
                                }
                            }
                        }
                        Message::Close(_) => {
                            info!("WebSocket closed by server");
                            return Ok((false, received_any));
                        }
                        Message::Ping(data) => {
                            let _ = write.send(Message::Pong(data)).await;
                        }
                        Message::Pong(_) => {}
                        _ => {}
                    }
                }
                Ok(Some(Err(e))) => {
                    warn!("WebSocket receive error: {}", e);
                    return Ok((false, received_any));
                }
                Ok(None) => {
                    info!("WebSocket stream ended");
                    return Ok((false, received_any));
                }
                Err(_) => {
                    continue;
                }
            }
        }
    }

    /// Process a WebSocket message
    async fn process_message(
        &self,
        text: &str,
        live_headers: &Arc<RwLock<Vec<BlockHeader>>>,
    ) -> WalletResult<()> {
        // Handle empty or ping
        if text.is_empty() || text == "{}" {
            return Ok(());
        }

        // Try to parse as JSON
        let msg: serde_json::Value = serde_json::from_str(text)?;

        // Check for typed message
        if let Some(msg_type) = msg.get("type").and_then(|v| v.as_u64()) {
            match msg_type {
                3 => debug!("Unsubscribe message received"),
                5 => debug!("Subscribed to channel"),
                6 => debug!("Subscribe confirmation received"),
                7 => {
                    if let Some(data) = msg.get("data") {
                        if let Some(code) = data.get("code").and_then(|v| v.as_i64()) {
                            if code != 200 {
                                let reason = data
                                    .get("reason")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("unknown");
                                warn!("WOC message type 7: code={}, reason={}", code, reason);
                            }
                        }
                    }
                }
                _ => debug!("Unknown message type: {}", msg_type),
            }
            return Ok(());
        }

        // Try to extract header data from nested structures:
        // push.pub.data / pub.data / data.data / message.data
        let header_data = msg
            .get("push")
            .and_then(|p| p.get("pub"))
            .and_then(|p| p.get("data"))
            .or_else(|| msg.get("pub").and_then(|p| p.get("data")))
            .or_else(|| msg.get("data").and_then(|d| d.get("data")))
            .or_else(|| msg.get("message").and_then(|m| m.get("data")));

        if let Some(data) = header_data {
            let woc_header: WocWsBlockHeader = serde_json::from_value(data.clone())
                .map_err(|e| WalletError::Internal(format!("Invalid header data: {e}")))?;

            let header = ws_header_to_block_header(&woc_header);
            if !crate::chaintracks::validate_block_header_pow(&header) {
                warn!(
                    "LiveWebSocketIngestor skipping header height={} ({}): failed PoW validation",
                    header.height, header.hash
                );
                return Ok(());
            }

            info!(
                "New block from WebSocket: height={}, hash={}",
                header.height,
                &header.hash[..header.hash.len().min(16)]
            );

            let live_header = block_header_to_live_header(header.clone());
            if let Some(ref stor) = *self.storage.read().await {
                if let Err(e) = stor.insert_header(live_header.clone()).await {
                    warn!(
                        "LiveWebSocketIngestor failed to insert header height={}: {}",
                        header.height, e
                    );
                }
            }

            // Add to bounded live headers window
            {
                let mut live = live_headers.write().await;
                live.push(header);
                if live.len() > crate::chaintracks::MAX_LIVE_HEADER_CACHE {
                    let excess = live.len() - crate::chaintracks::MAX_LIVE_HEADER_CACHE;
                    live.drain(..excess);
                }
            }

            // Broadcast to subscribers
            let _ = self.sender.send(live_header);
        }

        Ok(())
    }

    /// Subscribe to new header notifications
    pub fn subscribe(&self) -> broadcast::Receiver<LiveBlockHeader> {
        self.sender.subscribe()
    }

    /// Check if currently running
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Get recent errors
    pub async fn get_errors(&self) -> Vec<(i32, String)> {
        self.error_count.read().await.clone()
    }
}

// ---------------------------------------------------------------------------
// LiveIngestor trait implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl LiveIngestor for LiveWebSocketIngestor {
    async fn get_header_by_hash(&self, hash: &str) -> WalletResult<Option<BlockHeader>> {
        self.fetch_header_by_hash_http(hash).await
    }

    async fn start_listening(&self, live_headers: &mut Vec<BlockHeader>) -> WalletResult<()> {
        if self.running.load(Ordering::SeqCst) {
            warn!("WebSocket ingestor already running");
            return Ok(());
        }

        // Fresh cancellation token for this session
        let cancel = tokio_util::sync::CancellationToken::new();
        {
            let mut guard = self.cancel.lock().await;
            *guard = cancel.clone();
        }
        self.running.store(true, Ordering::SeqCst);

        // Wrap only the bounded tail of existing headers in Arc for the WebSocket loop
        let start = live_headers
            .len()
            .saturating_sub(crate::chaintracks::MAX_LIVE_HEADER_CACHE);
        let headers_arc = Arc::new(RwLock::new(live_headers[start..].to_vec()));

        // Clone self into Arc for the spawned task (with a fresh empty task_handle
        // so the spawned task never owns or drops its own JoinHandle).
        let self_arc = Arc::new(LiveWebSocketIngestor {
            options: self.options.clone(),
            http_client: self.http_client,
            api_key_header: self.api_key_header.clone(),
            storage: self.storage.clone(),
            running: self.running.clone(),
            sender: self.sender.clone(),
            error_count: self.error_count.clone(),
            cancel: self.cancel.clone(),
            task_handle: Arc::new(Mutex::new(None)),
        });

        let headers_clone = headers_arc.clone();

        // Spawn and track the WebSocket loop
        let handle = tokio::spawn(async move {
            self_arc.websocket_loop(headers_clone, cancel).await;
        });
        if let Some(prev) = self.task_handle.lock().await.replace(handle) {
            prev.abort();
        }

        // Wait for initial connection
        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

        // Copy bounded recent headers back
        let updated = headers_arc.read().await;
        let copy_start = updated
            .len()
            .saturating_sub(crate::chaintracks::MAX_LIVE_HEADER_CACHE);
        live_headers.clear();
        live_headers.extend(updated[copy_start..].iter().cloned());
        crate::utility::maybe_shrink_vec(live_headers);

        Ok(())
    }

    async fn stop_listening(&self) -> WalletResult<()> {
        info!("Stopping WebSocket ingestor");
        self.running.store(false, Ordering::SeqCst);
        {
            let token = self.cancel.lock().await;
            token.cancel();
        }
        let handle = self.task_handle.lock().await.take();
        if let Some(mut handle) = handle {
            if tokio::time::timeout(std::time::Duration::from_secs(2), &mut handle)
                .await
                .is_err()
            {
                warn!("WebSocket ingestor task did not exit within 2s; aborting");
                handle.abort();
                let _ = handle.await;
            }
        }
        Ok(())
    }

    async fn set_storage(&self, storage: Arc<dyn ChaintracksStorageIngest>) -> WalletResult<()> {
        *self.storage.write().await = Some(storage);
        Ok(())
    }

    async fn shutdown(&self) -> WalletResult<()> {
        let res = self.stop_listening().await;
        *self.storage.write().await = None;
        res
    }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Convert BlockHeader to LiveBlockHeader
fn block_header_to_live_header(header: BlockHeader) -> LiveBlockHeader {
    LiveBlockHeader {
        version: header.version,
        previous_hash: header.previous_hash,
        merkle_root: header.merkle_root,
        time: header.time,
        bits: header.bits,
        nonce: header.nonce,
        height: header.height,
        hash: header.hash,
        chain_work: "0".repeat(64),
        is_chain_tip: true,
        is_active: true,
        header_id: None,
        previous_header_id: None,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_options_creation() {
        let mainnet = LiveWebSocketOptions::mainnet();
        assert_eq!(mainnet.chain, Chain::Main);

        let testnet = LiveWebSocketOptions::testnet();
        assert_eq!(testnet.chain, Chain::Test);

        let custom = LiveWebSocketOptions::mainnet()
            .with_api_key("test-key")
            .with_idle_timeout(50000);
        assert_eq!(custom.api_key, Some("test-key".to_string()));
        assert_eq!(custom.idle_timeout_ms, 50000);
    }

    #[test]
    fn test_ws_url() {
        let mainnet = LiveWebSocketIngestor::new(LiveWebSocketOptions::mainnet()).unwrap();
        assert!(mainnet.ws_url().contains("socket-v2.whatsonchain"));

        let testnet = LiveWebSocketIngestor::new(LiveWebSocketOptions::testnet()).unwrap();
        assert!(testnet.ws_url().contains("testnet"));
    }

    #[test]
    fn test_ws_header_conversion() {
        let woc = WocWsBlockHeader {
            hash: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f".to_string(),
            height: 0,
            version: 1,
            previous_block_hash: None,
            merkleroot: "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
                .to_string(),
            time: 1231006505,
            bits: 486604799,
            nonce: 2083236893,
            confirmations: 800000,
            size: 285,
        };

        let header = ws_header_to_block_header(&woc);
        assert_eq!(header.height, 0);
        assert_eq!(header.nonce, 2083236893);
        assert_eq!(header.bits, 486604799);
        assert_eq!(header.previous_hash, "0".repeat(64));
    }

    #[tokio::test]
    async fn test_ingestor_lifecycle() {
        let ingestor = LiveWebSocketIngestor::new(LiveWebSocketOptions::mainnet()).unwrap();

        assert!(!ingestor.is_running());

        // Don't actually start listening in unit tests
        ingestor.stop_listening().await.unwrap();
        assert!(!ingestor.is_running());
    }

    #[test]
    fn test_options_defaults() {
        let opts = LiveWebSocketOptions::default();
        assert_eq!(opts.chain, Chain::Main);
        assert_eq!(opts.idle_timeout_ms, 100_000);
        assert_eq!(opts.ping_interval_ms, 10_000);
        assert_eq!(opts.max_reconnect_attempts, 10);
        assert_eq!(opts.reconnect_delay_ms, 5000);
        assert!(opts.api_key.is_none());
    }

    #[test]
    fn test_ws_url_constants() {
        assert!(WOC_WS_URL_MAIN.starts_with("wss://"));
        assert!(WOC_WS_URL_MAIN.contains("whatsonchain"));
        assert!(!WOC_WS_URL_MAIN.contains("testnet"));

        assert!(WOC_WS_URL_TEST.starts_with("wss://"));
        assert!(WOC_WS_URL_TEST.contains("whatsonchain"));
        assert!(WOC_WS_URL_TEST.contains("testnet"));

        assert!(WOC_WS_HISTORY_URL_MAIN.contains("history"));
        assert!(WOC_WS_HISTORY_URL_TEST.contains("history"));
    }

    #[test]
    fn test_api_url_constants() {
        assert!(WOC_API_URL_MAIN.starts_with("https://"));
        assert!(WOC_API_URL_MAIN.contains("main"));

        assert!(WOC_API_URL_TEST.starts_with("https://"));
        assert!(WOC_API_URL_TEST.contains("test"));
    }

    #[test]
    fn test_ws_header_with_previous() {
        let woc = WocWsBlockHeader {
            hash: "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048".to_string(),
            height: 1,
            version: 1,
            previous_block_hash: Some(
                "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f".to_string(),
            ),
            merkleroot: "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098"
                .to_string(),
            time: 1231469665,
            bits: 486604799,
            nonce: 2573394689,
            confirmations: 799999,
            size: 215,
        };

        let header = ws_header_to_block_header(&woc);
        assert_eq!(header.height, 1);
        assert_eq!(
            header.previous_hash,
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
    }

    #[test]
    fn test_ws_block_header_deserialization() {
        let json = r#"{
            "hash": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
            "height": 0,
            "version": 1,
            "merkleroot": "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
            "time": 1231006505,
            "bits": 486604799,
            "nonce": 2083236893
        }"#;

        let header: WocWsBlockHeader = serde_json::from_str(json).unwrap();
        assert_eq!(header.height, 0);
        assert_eq!(header.nonce, 2083236893);
        assert!(header.previous_block_hash.is_none());
    }

    #[test]
    fn test_ws_error_display() {
        let err1 = WsError::ConnectionFailed("test".to_string());
        assert!(err1.to_string().contains("connection failed"));

        let err2 = WsError::MessageParseFailed("parse error".to_string());
        assert!(err2.to_string().contains("parse"));

        let err3 = WsError::IdleTimeout;
        assert!(err3.to_string().contains("idle"));

        let err4 = WsError::Stopped;
        assert!(err4.to_string().contains("stopped"));
    }

    #[test]
    fn test_block_header_to_live_header() {
        let header = BlockHeader {
            version: 1,
            previous_hash: "0".repeat(64),
            merkle_root: "abc".repeat(21) + "a",
            time: 1231006505,
            bits: 0x1d00ffff,
            nonce: 2083236893,
            height: 0,
            hash: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f".to_string(),
        };

        let live = block_header_to_live_header(header.clone());
        assert_eq!(live.height, header.height);
        assert_eq!(live.hash, header.hash);
        assert!(live.is_chain_tip);
        assert!(live.is_active);
        assert!(live.header_id.is_none());
        assert!(live.previous_header_id.is_none());
    }

    #[tokio::test]
    async fn test_ingestor_subscribe() {
        let ingestor = LiveWebSocketIngestor::new(LiveWebSocketOptions::mainnet()).unwrap();
        let _receiver = ingestor.subscribe();
        // Verify subscription works without panicking
    }

    #[tokio::test]
    async fn test_get_errors() {
        let ingestor = LiveWebSocketIngestor::new(LiveWebSocketOptions::mainnet()).unwrap();
        let errors = ingestor.get_errors().await;
        assert!(errors.is_empty());
    }

    #[test]
    fn test_mainnet_testnet_creation() {
        let mainnet = LiveWebSocketIngestor::mainnet();
        assert!(mainnet.is_ok());

        let testnet = LiveWebSocketIngestor::testnet();
        assert!(testnet.is_ok());
    }

    #[test]
    fn test_api_url_method() {
        let mainnet = LiveWebSocketIngestor::new(LiveWebSocketOptions::mainnet()).unwrap();
        assert!(mainnet.api_url().contains("main"));

        let testnet = LiveWebSocketIngestor::new(LiveWebSocketOptions::testnet()).unwrap();
        assert!(testnet.api_url().contains("test"));
    }
}

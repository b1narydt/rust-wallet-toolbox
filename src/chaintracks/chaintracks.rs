//! Main Chaintracks orchestrator.
//!
//! Coordinates storage, bulk ingestors, and live ingestors to maintain
//! a synchronized view of the blockchain header chain.

use async_trait::async_trait;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

use super::{
    compute_block_hash, validate_block_header_pow, validate_header_pow, BaseBlockHeader,
    BlockHeader, BulkIngestor, ChaintracksClient, ChaintracksInfo, ChaintracksManagement,
    ChaintracksOptions, ChaintracksStorage, ChaintracksStorageIngest, ChaintracksStorageQuery,
    HeaderCallback, HeightRange, InsertHeaderResult, LiveBlockHeader, LiveIngestor, ReorgCallback,
    ReorgEvent,
};
use crate::error::{WalletError, WalletResult};
use crate::types::Chain;

const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum number of recent live headers cached in memory across Chaintracks
/// and its ingestors so long-running nodes never accumulate unbounded headers.
pub(crate) const MAX_LIVE_HEADER_CACHE: usize = 256;

/// Adapter allowing `Arc<RwLock<Box<dyn ChaintracksStorage>>>` to be shared with
/// `BulkIngestor` and `LiveIngestor` instances as `Arc<dyn ChaintracksStorageIngest>`.
struct StorageIngestAdapter {
    storage: Arc<RwLock<Box<dyn ChaintracksStorage>>>,
    chain: Chain,
    live_height_threshold: u32,
    reorg_height_threshold: u32,
}

#[async_trait]
impl ChaintracksStorageQuery for StorageIngestAdapter {
    fn chain(&self) -> Chain {
        self.chain.clone()
    }

    fn live_height_threshold(&self) -> u32 {
        self.live_height_threshold
    }

    fn reorg_height_threshold(&self) -> u32 {
        self.reorg_height_threshold
    }

    async fn find_chain_tip_header(&self) -> WalletResult<Option<LiveBlockHeader>> {
        self.storage.read().await.find_chain_tip_header().await
    }

    async fn find_chain_tip_hash(&self) -> WalletResult<Option<String>> {
        self.storage.read().await.find_chain_tip_hash().await
    }

    async fn find_header_for_height(&self, height: u32) -> WalletResult<Option<BlockHeader>> {
        self.storage
            .read()
            .await
            .find_header_for_height(height)
            .await
    }

    async fn find_live_header_for_block_hash(
        &self,
        hash: &str,
    ) -> WalletResult<Option<LiveBlockHeader>> {
        self.storage
            .read()
            .await
            .find_live_header_for_block_hash(hash)
            .await
    }

    async fn find_header_for_block_hash(&self, hash: &str) -> WalletResult<Option<BlockHeader>> {
        self.storage
            .read()
            .await
            .find_header_for_block_hash(hash)
            .await
    }

    async fn find_live_header_for_merkle_root(
        &self,
        merkle_root: &str,
    ) -> WalletResult<Option<LiveBlockHeader>> {
        self.storage
            .read()
            .await
            .find_live_header_for_merkle_root(merkle_root)
            .await
    }

    async fn get_headers_bytes(&self, height: u32, count: u32) -> WalletResult<Vec<u8>> {
        self.storage
            .read()
            .await
            .get_headers_bytes(height, count)
            .await
    }

    async fn get_live_headers(&self) -> WalletResult<Vec<LiveBlockHeader>> {
        self.storage.read().await.get_live_headers().await
    }

    async fn get_available_height_ranges(&self) -> WalletResult<Vec<HeightRange>> {
        self.storage
            .read()
            .await
            .get_available_height_ranges()
            .await
    }

    async fn find_live_height_range(&self) -> WalletResult<Option<HeightRange>> {
        self.storage.read().await.find_live_height_range().await
    }

    async fn find_common_ancestor(
        &self,
        h1: &LiveBlockHeader,
        h2: &LiveBlockHeader,
    ) -> WalletResult<Option<LiveBlockHeader>> {
        self.storage.read().await.find_common_ancestor(h1, h2).await
    }

    async fn find_reorg_depth(&self, new_header: &LiveBlockHeader) -> WalletResult<u32> {
        self.storage.read().await.find_reorg_depth(new_header).await
    }
}

#[async_trait]
impl ChaintracksStorageIngest for StorageIngestAdapter {
    async fn insert_header(&self, header: LiveBlockHeader) -> WalletResult<InsertHeaderResult> {
        self.storage.read().await.insert_header(header).await
    }

    async fn insert_bulk_headers_batch(&self, headers: &[BlockHeader]) -> WalletResult<u32> {
        self.storage
            .read()
            .await
            .insert_bulk_headers_batch(headers)
            .await
    }

    async fn prune_live_block_headers(&self, active_tip_height: u32) -> WalletResult<u32> {
        self.storage
            .read()
            .await
            .prune_live_block_headers(active_tip_height)
            .await
    }

    async fn migrate_live_to_bulk(&self, count: u32) -> WalletResult<u32> {
        self.storage.read().await.migrate_live_to_bulk(count).await
    }

    async fn delete_older_live_block_headers(&self, max_height: u32) -> WalletResult<u32> {
        self.storage
            .read()
            .await
            .delete_older_live_block_headers(max_height)
            .await
    }

    async fn make_available(&self) -> WalletResult<()> {
        self.storage.read().await.make_available().await
    }

    async fn migrate_latest(&self) -> WalletResult<()> {
        self.storage.read().await.migrate_latest().await
    }

    async fn drop_all_data(&self) -> WalletResult<()> {
        self.storage.read().await.drop_all_data().await
    }

    async fn destroy(&self) -> WalletResult<()> {
        self.storage.read().await.destroy().await
    }
}

type SharedHeaderCallback = Arc<dyn Fn(BlockHeader) + Send + Sync>;
type SharedReorgCallback = Arc<dyn Fn(ReorgEvent) + Send + Sync>;

/// Main Chaintracks orchestrator.
///
/// Coordinates storage, bulk ingestors, and live ingestors to maintain
/// a synchronized view of the blockchain header chain.
pub struct Chaintracks {
    options: ChaintracksOptions,
    storage: Arc<RwLock<Box<dyn ChaintracksStorage>>>,

    // State
    available: Arc<RwLock<bool>>,
    listening: Arc<RwLock<bool>>,
    synchronized: Arc<RwLock<bool>>,
    is_syncing: Arc<AtomicBool>,
    destroyed: Arc<AtomicBool>,
    listening_notify: Arc<tokio::sync::Notify>,

    // Registered ingestors + explicit override counts for backwards compatibility
    bulk_ingestors: Arc<RwLock<Vec<Arc<dyn BulkIngestor>>>>,
    live_ingestors: Arc<RwLock<Vec<Arc<dyn LiveIngestor>>>>,
    bulk_ingestor_count: Arc<RwLock<usize>>,
    live_ingestor_count: Arc<RwLock<usize>>,

    // Subscriptions (wrapped in Arc so callbacks can be cloned and invoked outside the lock)
    header_subscribers: Arc<RwLock<Vec<(String, SharedHeaderCallback)>>>,
    reorg_subscribers: Arc<RwLock<Vec<(String, SharedReorgCallback)>>>,

    // Queues for header processing
    base_headers: Arc<RwLock<Vec<BaseBlockHeader>>>,
    live_headers: Arc<RwLock<Vec<BlockHeader>>>,

    // Background sync task handle + cancellation notifier
    sync_handle: Arc<std::sync::Mutex<Option<JoinHandle<()>>>>,
    stop_notify: Arc<tokio::sync::Notify>,
}

impl Drop for Chaintracks {
    fn drop(&mut self) {
        self.destroyed.store(true, Ordering::SeqCst);
        self.is_syncing.store(false, Ordering::SeqCst);
        self.stop_notify.notify_waiters();
        self.listening_notify.notify_waiters();
        if let Ok(mut guard) = self.sync_handle.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl Chaintracks {
    /// Create a new Chaintracks instance with the given storage.
    pub fn new(options: ChaintracksOptions, storage: Box<dyn ChaintracksStorage>) -> Self {
        if options.require_ingestors {
            tracing::warn!(
                "Chaintracks created - ingestor validation deferred to start_background_sync"
            );
        }

        Chaintracks {
            options,
            storage: Arc::new(RwLock::new(storage)),
            available: Arc::new(RwLock::new(false)),
            listening: Arc::new(RwLock::new(false)),
            synchronized: Arc::new(RwLock::new(false)),
            is_syncing: Arc::new(AtomicBool::new(false)),
            destroyed: Arc::new(AtomicBool::new(false)),
            listening_notify: Arc::new(tokio::sync::Notify::new()),
            bulk_ingestors: Arc::new(RwLock::new(vec![])),
            live_ingestors: Arc::new(RwLock::new(vec![])),
            bulk_ingestor_count: Arc::new(RwLock::new(0)),
            live_ingestor_count: Arc::new(RwLock::new(0)),
            header_subscribers: Arc::new(RwLock::new(vec![])),
            reorg_subscribers: Arc::new(RwLock::new(vec![])),
            base_headers: Arc::new(RwLock::new(vec![])),
            live_headers: Arc::new(RwLock::new(vec![])),
            sync_handle: Arc::new(std::sync::Mutex::new(None)),
            stop_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Register a bulk ingestor to drive during synchronization.
    pub async fn add_bulk_ingestor(&self, ingestor: Arc<dyn BulkIngestor>) {
        let mut list = self.bulk_ingestors.write().await;
        list.push(ingestor);
        let len = list.len();
        drop(list);
        *self.bulk_ingestor_count.write().await = len;
    }

    /// Register a live ingestor for real-time updates and missing-parent backfill.
    pub async fn add_live_ingestor(&self, ingestor: Arc<dyn LiveIngestor>) {
        let mut list = self.live_ingestors.write().await;
        list.push(ingestor);
        let len = list.len();
        drop(list);
        *self.live_ingestor_count.write().await = len;
    }

    /// Set the number of bulk ingestors.
    pub async fn set_bulk_ingestor_count(&self, count: usize) {
        *self.bulk_ingestor_count.write().await = count;
    }

    /// Set the number of live ingestors.
    pub async fn set_live_ingestor_count(&self, count: usize) {
        *self.live_ingestor_count.write().await = count;
    }

    /// Build a `ChaintracksStorageIngest` adapter backed by this instance's storage.
    fn storage_adapter(&self) -> Arc<dyn ChaintracksStorageIngest> {
        Arc::new(StorageIngestAdapter {
            storage: Arc::clone(&self.storage),
            chain: self.options.chain.clone(),
            live_height_threshold: self.options.live_height_threshold,
            reorg_height_threshold: self.options.reorg_height_threshold,
        })
    }

    /// Initialize storage and mark the instance as available.
    pub async fn make_available(&self) -> WalletResult<()> {
        {
            let storage = self.storage.read().await;
            storage.make_available().await?;
        }

        *self.available.write().await = true;
        Ok(())
    }

    fn generate_subscription_id() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    /// Set the listening state.
    async fn set_listening(&self, value: bool) {
        *self.listening.write().await = value;
        if value {
            self.listening_notify.notify_waiters();
        }
    }

    /// Shared core ingestion pipeline for a single `BaseBlockHeader`.
    ///
    /// - Validates Proof-of-Work when `options.validate_pow` is enabled.
    /// - Resolves the parent across live + bulk storage; if missing, recursively
    ///   backfills up to `options.add_live_recursion_limit` ancestors via live ingestors.
    /// - Rejects unanchored orphans instead of inserting them at `height = 0`.
    /// - Inserts into storage, triggers auto-migration to bulk when the live window
    ///   exceeds `live_height_threshold + bulk_migration_chunk_size`.
    /// - Fires `header_subscribers` ONLY after canonical insertion with the real height,
    ///   and fires `reorg_subscribers` on reorganizations.
    async fn ingest_base_header_inner(
        options: &ChaintracksOptions,
        storage: &Arc<RwLock<Box<dyn ChaintracksStorage>>>,
        live_ingestors: &Arc<RwLock<Vec<Arc<dyn LiveIngestor>>>>,
        header_subscribers: &Arc<RwLock<Vec<(String, SharedHeaderCallback)>>>,
        reorg_subscribers: &Arc<RwLock<Vec<(String, SharedReorgCallback)>>>,
        base_header: BaseBlockHeader,
    ) -> WalletResult<()> {
        if options.validate_pow && !validate_header_pow(&base_header) {
            return Err(WalletError::InvalidParameter {
                parameter: "header".to_string(),
                must_be: "a block header satisfying Proof-of-Work".to_string(),
            });
        }

        let block_hash = compute_block_hash(&base_header.to_bytes());

        // Resolve parent height & optional live header_id (with recursive backfill if needed).
        let (height, previous_header_id) = if base_header.previous_hash == ZERO_HASH
            || base_header.previous_hash.is_empty()
        {
            (0u32, None)
        } else {
            // First check live storage, then bulk storage.
            let found_parent = {
                let stor = storage.read().await;
                if let Some(live_parent) = stor
                    .find_live_header_for_block_hash(&base_header.previous_hash)
                    .await?
                {
                    Some((live_parent.height + 1, live_parent.header_id))
                } else if let Some(bulk_parent) = stor
                    .find_header_for_block_hash(&base_header.previous_hash)
                    .await?
                {
                    Some((bulk_parent.height + 1, None))
                } else {
                    None
                }
            };

            if let Some(resolved) = found_parent {
                resolved
            } else {
                // Attempt recursive missing-parent backfill via registered live ingestors
                // bounded by `options.add_live_recursion_limit`.
                let mut chain_to_insert: Vec<BlockHeader> = Vec::new();
                let mut needed_hash = base_header.previous_hash.clone();
                let mut anchor_height: Option<u32> = None;

                let ingestors = live_ingestors.read().await.clone();
                for _depth in 0..options.add_live_recursion_limit {
                    let mut fetched: Option<BlockHeader> = None;
                    for ing in &ingestors {
                        match ing.get_header_by_hash(&needed_hash).await {
                            Ok(Some(hdr)) => {
                                let computed_hash = compute_block_hash(
                                    &BaseBlockHeader {
                                        version: hdr.version,
                                        previous_hash: hdr.previous_hash.clone(),
                                        merkle_root: hdr.merkle_root.clone(),
                                        time: hdr.time,
                                        bits: hdr.bits,
                                        nonce: hdr.nonce,
                                    }
                                    .to_bytes(),
                                );
                                if hdr.hash != needed_hash || computed_hash != needed_hash {
                                    tracing::warn!(
                                        expected = %needed_hash,
                                        claimed = %hdr.hash,
                                        computed = %computed_hash,
                                        "Backfilled ancestor hash mismatch; ignoring ingestor response"
                                    );
                                    continue;
                                }
                                if options.validate_pow && !validate_block_header_pow(&hdr) {
                                    tracing::warn!(
                                        "Backfilled ancestor {} failed Proof-of-Work validation; ignoring ingestor response",
                                        hdr.hash
                                    );
                                    continue;
                                }
                                fetched = Some(hdr);
                                break;
                            }
                            _ => continue,
                        }
                    }

                    let hdr = match fetched {
                        Some(h) => h,
                        None => {
                            chain_to_insert.clear();
                            break;
                        }
                    };

                    let parent_hash = hdr.previous_hash.clone();
                    chain_to_insert.push(hdr);

                    if parent_hash == ZERO_HASH || parent_hash.is_empty() {
                        anchor_height = Some(0);
                        break;
                    }

                    let stor = storage.read().await;
                    if let Some(existing_parent) =
                        stor.find_header_for_block_hash(&parent_hash).await?
                    {
                        anchor_height = Some(existing_parent.height + 1);
                        break;
                    }
                    needed_hash = parent_hash;
                }

                if let Some(mut cur_height) = anchor_height {
                    // Insert ancestors oldest-first
                    chain_to_insert.reverse();
                    let stor = storage.read().await;
                    for anc in chain_to_insert {
                        let prev_id = stor
                            .find_live_header_for_block_hash(&anc.previous_hash)
                            .await?
                            .and_then(|p| p.header_id);
                        let live_anc = LiveBlockHeader {
                            version: anc.version,
                            previous_hash: anc.previous_hash.clone(),
                            merkle_root: anc.merkle_root.clone(),
                            time: anc.time,
                            bits: anc.bits,
                            nonce: anc.nonce,
                            height: cur_height,
                            hash: anc.hash.clone(),
                            chain_work: String::new(),
                            is_chain_tip: false,
                            is_active: false,
                            header_id: None,
                            previous_header_id: prev_id,
                        };
                        stor.insert_header(live_anc).await?;
                        cur_height += 1;
                    }
                    // Now look up the direct parent again
                    if let Some(parent) = stor
                        .find_live_header_for_block_hash(&base_header.previous_hash)
                        .await?
                    {
                        (parent.height + 1, parent.header_id)
                    } else {
                        tracing::warn!(
                                "Parent header {} still unavailable after backfill for {}; skipping orphan",
                                &base_header.previous_hash[..16.min(base_header.previous_hash.len())],
                                &block_hash[..16.min(block_hash.len())]
                            );
                        return Ok(());
                    }
                } else {
                    tracing::warn!(
                            "Parent header {} not found for header {}; skipping orphan instead of inserting at height 0",
                            &base_header.previous_hash[..16.min(base_header.previous_hash.len())],
                            &block_hash[..16.min(block_hash.len())]
                        );
                    return Ok(());
                }
            }
        };

        let live_header = LiveBlockHeader {
            version: base_header.version,
            previous_hash: base_header.previous_hash.clone(),
            merkle_root: base_header.merkle_root.clone(),
            time: base_header.time,
            bits: base_header.bits,
            nonce: base_header.nonce,
            height,
            hash: block_hash.clone(),
            // Left empty: storage computes cumulative chain work from the parent.
            chain_work: String::new(),
            is_chain_tip: false,
            is_active: false,
            header_id: None,
            previous_header_id,
        };

        let result = {
            let stor = storage.read().await;
            stor.insert_header(live_header).await?
        };

        if result.dupe {
            tracing::debug!(
                "Skipping duplicate header {}",
                &block_hash[..block_hash.len().min(16)]
            );
            return Ok(());
        }

        if result.added {
            let canonical = base_header.to_block_header_at_height(height);
            tracing::debug!(
                "Inserted header at height {} hash={}",
                height,
                &canonical.hash[..canonical.hash.len().min(16)]
            );

            // Notify header subscribers ONLY AFTER canonical insertion with the real height.
            // Clone callback handles under the read lock and invoke lock-free so user callbacks
            // can re-entrantly subscribe or unsubscribe without deadlocking.
            let header_callbacks: Vec<SharedHeaderCallback> = {
                let callbacks = header_subscribers.read().await;
                callbacks.iter().map(|(_id, cb)| Arc::clone(cb)).collect()
            };
            for cb in header_callbacks {
                cb(canonical.clone());
            }

            // Fire reorg callbacks if a reorg was detected
            if result.reorg_depth > 0 {
                let old_tip_header: BlockHeader = result
                    .prior_tip
                    .clone()
                    .unwrap_or_else(|| canonical.clone());

                let event = ReorgEvent {
                    depth: result.reorg_depth,
                    old_tip: old_tip_header,
                    new_tip: canonical,
                    deactivated_headers: result.deactivated_headers.clone(),
                };

                let reorg_callbacks: Vec<SharedReorgCallback> = {
                    let callbacks = reorg_subscribers.read().await;
                    callbacks.iter().map(|(_id, cb)| Arc::clone(cb)).collect()
                };

                tracing::info!(
                    "Reorg detected: depth={}, firing {} callbacks",
                    result.reorg_depth,
                    reorg_callbacks.len()
                );

                for cb in reorg_callbacks {
                    cb(event.clone());
                }
            }

            // Auto-trigger live-to-bulk migration when live window exceeds threshold + chunk size.
            if options.bulk_migration_chunk_size > 0 {
                let stor = storage.read().await;
                if let Some(live_range) = stor.find_live_height_range().await? {
                    let span = live_range.high.saturating_sub(live_range.low);
                    let trigger_span = options
                        .live_height_threshold
                        .saturating_add(options.bulk_migration_chunk_size);
                    if span >= trigger_span {
                        if let Err(e) = stor
                            .migrate_live_to_bulk(options.bulk_migration_chunk_size)
                            .await
                        {
                            tracing::warn!(
                                "Auto live-to-bulk migration failed (chunk_size={}): {}",
                                options.bulk_migration_chunk_size,
                                e
                            );
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Process all pending base headers from the queue.
    ///
    /// Drains the `base_headers` queue, validates Proof-of-Work, resolves parent
    /// linkage (backfilling missing parents via live ingestors if needed), inserts
    /// valid headers into storage, and fires header/reorg callbacks only after
    /// canonical insertion.
    pub async fn process_pending_headers(&self) -> WalletResult<()> {
        let pending: Vec<BaseBlockHeader> = {
            let mut queue = self.base_headers.write().await;
            std::mem::take(&mut *queue)
        };

        if pending.is_empty() {
            return Ok(());
        }

        tracing::debug!("Processing {} pending headers", pending.len());

        for base_header in pending {
            Self::ingest_base_header_inner(
                &self.options,
                &self.storage,
                &self.live_ingestors,
                &self.header_subscribers,
                &self.reorg_subscribers,
                base_header,
            )
            .await?;
        }

        Ok(())
    }

    /// Start background synchronization.
    ///
    /// Spawns an async task that coordinates bulk and live ingestors,
    /// processes header queues automatically, and fires callbacks to subscribers.
    pub async fn start_background_sync(&self) -> WalletResult<()> {
        if self
            .is_syncing
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            tracing::warn!("Background sync already running");
            return Ok(());
        }

        // Guard resets `is_syncing` back to false if pre-spawn setup fails or is cancelled.
        struct SyncResetGuard<'a> {
            flag: &'a AtomicBool,
            armed: bool,
        }
        impl Drop for SyncResetGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.flag.store(false, Ordering::SeqCst);
                }
            }
        }
        let mut reset_guard = SyncResetGuard {
            flag: &self.is_syncing,
            armed: true,
        };

        tracing::info!("Starting background header sync");

        // Validate ingestor configuration if required
        if self.options.require_ingestors {
            self.validate_ingestor_config().await?;
        }

        // Attach storage to all registered bulk and live ingestors
        let adapter = self.storage_adapter();
        let bulk_list = self.bulk_ingestors.read().await.clone();
        for bulk in &bulk_list {
            bulk.set_storage(Arc::clone(&adapter)).await?;
        }
        let live_list = self.live_ingestors.read().await.clone();
        for live in &live_list {
            live.set_storage(Arc::clone(&adapter)).await?;
        }

        // Mark as listening
        self.set_listening(true).await;

        let options = self.options.clone();
        let is_syncing = Arc::clone(&self.is_syncing);
        let stop_notify = Arc::clone(&self.stop_notify);
        let synchronized = Arc::clone(&self.synchronized);
        let base_headers = Arc::clone(&self.base_headers);
        let live_headers_cache = Arc::clone(&self.live_headers);
        let storage = Arc::clone(&self.storage);
        let bulk_ingestors = Arc::clone(&self.bulk_ingestors);
        let live_ingestors = Arc::clone(&self.live_ingestors);
        let header_subscribers = Arc::clone(&self.header_subscribers);
        let reorg_subscribers = Arc::clone(&self.reorg_subscribers);

        reset_guard.armed = false;
        let handle = tokio::spawn(async move {
            let mut bulk_synced = false;
            let mut live_started = false;

            while is_syncing.load(Ordering::SeqCst) {
                // 1. Run registered bulk ingestors until synchronized
                if !bulk_synced {
                    let bulks = bulk_ingestors.read().await.clone();
                    let mut all_bulk_ok = true;
                    for bulk in &bulks {
                        match bulk.synchronize().await {
                            Ok(sync_res) => {
                                if !sync_res.live_headers.is_empty() {
                                    let mut lh = live_headers_cache.write().await;
                                    lh.extend(sync_res.live_headers);
                                    if lh.len() > MAX_LIVE_HEADER_CACHE {
                                        let excess = lh.len() - MAX_LIVE_HEADER_CACHE;
                                        lh.drain(..excess);
                                    }
                                    crate::utility::maybe_shrink_vec(&mut lh);
                                }
                                if !sync_res.done {
                                    all_bulk_ok = false;
                                }
                            }
                            Err(e) => {
                                tracing::warn!("Background sync: bulk ingestor failed: {}", e);
                                all_bulk_ok = false;
                            }
                        }
                    }

                    // Start live ingestors once bulk sync completes (or when no bulk ingestors exist).
                    // Snapshot `initial_live` and drop the lock before calling network-bound
                    // `start_listening().await`, and only mark `live_started = true` if at least
                    // one ingestor succeeded (or none are configured).
                    if all_bulk_ok && !live_started {
                        let lives = live_ingestors.read().await.clone();
                        let mut initial_live = live_headers_cache.read().await.clone();
                        let mut any_live_ok = lives.is_empty();
                        for live in &lives {
                            match live.start_listening(&mut initial_live).await {
                                Ok(()) => {
                                    any_live_ok = true;
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        "Background sync: live ingestor failed to start: {}",
                                        e
                                    );
                                }
                            }
                        }
                        {
                            let mut lh = live_headers_cache.write().await;
                            if !initial_live.is_empty() {
                                let mut seen: std::collections::HashSet<(u32, String)> =
                                    lh.iter().map(|h| (h.height, h.hash.clone())).collect();
                                for header in initial_live {
                                    if seen.insert((header.height, header.hash.clone())) {
                                        lh.push(header);
                                    }
                                }
                                lh.sort_by_key(|h| h.height);
                            }
                            if lh.len() > MAX_LIVE_HEADER_CACHE {
                                let excess = lh.len() - MAX_LIVE_HEADER_CACHE;
                                lh.drain(..excess);
                            }
                            crate::utility::maybe_shrink_vec(&mut lh);
                        }
                        if any_live_ok {
                            live_started = true;
                        }
                    }

                    // Only mark synchronized when:
                    // - all registered bulk ingestors succeeded, AND
                    // - either we have headers in storage OR no ingestors are required & none configured.
                    let has_tip = storage
                        .read()
                        .await
                        .find_chain_tip_header()
                        .await
                        .ok()
                        .flatten()
                        .is_some();
                    let has_ingestors =
                        !bulks.is_empty() || !live_ingestors.read().await.is_empty();
                    if all_bulk_ok && (has_tip || (!options.require_ingestors && !has_ingestors)) {
                        bulk_synced = true;
                        if has_tip {
                            *synchronized.write().await = true;
                            tracing::info!("Background sync: initial synchronization complete");
                        }
                    }
                }

                // 2. Drain queued base headers
                let pending: Vec<BaseBlockHeader> = {
                    let mut queue = base_headers.write().await;
                    std::mem::take(&mut *queue)
                };

                if !pending.is_empty() {
                    tracing::debug!(
                        "Background sync: processing {} pending headers",
                        pending.len()
                    );
                    for base_header in pending {
                        if let Err(e) = Self::ingest_base_header_inner(
                            &options,
                            &storage,
                            &live_ingestors,
                            &header_subscribers,
                            &reorg_subscribers,
                            base_header,
                        )
                        .await
                        {
                            tracing::error!("Background sync: failed to ingest header: {}", e);
                        }
                    }

                    if !*synchronized.read().await {
                        if let Ok(Some(_)) = storage.read().await.find_chain_tip_header().await {
                            *synchronized.write().await = true;
                        }
                    }
                }

                if !is_syncing.load(Ordering::SeqCst) {
                    break;
                }

                tokio::select! {
                    _ = stop_notify.notified() => break,
                    _ = tokio::time::sleep(tokio::time::Duration::from_millis(500)) => {}
                }
            }

            tracing::info!("Background sync task exiting");
        });

        let prev = self
            .sync_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .replace(handle);
        if let Some(old) = prev {
            old.abort();
        }

        Ok(())
    }

    /// Stop background synchronization.
    pub async fn stop_background_sync(&self) -> WalletResult<()> {
        let was_syncing = self.is_syncing.swap(false, Ordering::SeqCst);
        self.stop_notify.notify_waiters();
        if was_syncing {
            tracing::info!("Stopping background header sync");
        }
        self.set_listening(false).await;

        // Stop registered live ingestors
        let lives = self.live_ingestors.read().await.clone();
        for live in &lives {
            let _ = live.stop_listening().await;
        }

        // Wait briefly for graceful exit, then abort if still running
        let handle = self
            .sync_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(mut h) = handle {
            if tokio::time::timeout(tokio::time::Duration::from_secs(2), &mut h)
                .await
                .is_err()
            {
                h.abort();
                let _ = h.await;
            }
        }

        Ok(())
    }

    /// Check if background sync is currently running.
    pub fn is_background_syncing(&self) -> bool {
        self.is_syncing.load(Ordering::SeqCst)
    }

    /// Validate that required ingestors are configured.
    pub async fn validate_ingestor_config(&self) -> WalletResult<()> {
        let bulk_count =
            (*self.bulk_ingestor_count.read().await).max(self.bulk_ingestors.read().await.len());
        let live_count =
            (*self.live_ingestor_count.read().await).max(self.live_ingestors.read().await.len());

        if bulk_count == 0 {
            tracing::warn!("No bulk ingestors configured - bulk sync will not be available");
        }
        if live_count == 0 {
            tracing::warn!(
                "No live ingestors configured - real-time header updates will not be available"
            );
        }
        Ok(())
    }

    /// Check if the instance is in readonly mode.
    fn check_readonly(&self) -> WalletResult<()> {
        if self.options.readonly {
            return Err(WalletError::InvalidOperation(
                "Chaintracks is in readonly mode".to_string(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl ChaintracksClient for Chaintracks {
    async fn get_chain(&self) -> Chain {
        self.options.chain.clone()
    }

    async fn get_info(&self) -> WalletResult<ChaintracksInfo> {
        let storage = self.storage.read().await;
        let tip = storage.find_chain_tip_header().await?;
        let live_range = storage.find_live_height_range().await?;
        let bulk_n =
            (*self.bulk_ingestor_count.read().await).max(self.bulk_ingestors.read().await.len());
        let live_n =
            (*self.live_ingestor_count.read().await).max(self.live_ingestors.read().await.len());

        Ok(ChaintracksInfo {
            chain: Some(self.options.chain.clone()),
            storage_type: storage.storage_type().to_string(),
            ingestor_count: (bulk_n + live_n) as u32,
            tip_height: tip.as_ref().map(|h| h.height),
            live_range,
            is_listening: *self.listening.read().await,
            is_synchronized: *self.synchronized.read().await,
        })
    }

    async fn get_present_height(&self) -> WalletResult<u32> {
        let storage = self.storage.read().await;
        if let Some(tip) = storage.find_chain_tip_header().await? {
            Ok(tip.height)
        } else {
            Ok(0)
        }
    }

    async fn is_listening(&self) -> bool {
        *self.listening.read().await
    }

    async fn is_synchronized(&self) -> bool {
        *self.synchronized.read().await
    }

    async fn current_height(&self) -> WalletResult<u32> {
        let storage = self.storage.read().await;
        if let Some(tip) = storage.find_chain_tip_header().await? {
            Ok(tip.height)
        } else {
            Ok(0)
        }
    }

    async fn find_header_for_height(&self, height: u32) -> WalletResult<Option<BlockHeader>> {
        let storage = self.storage.read().await;
        storage.find_header_for_height(height).await
    }

    async fn find_header_for_block_hash(&self, hash: &str) -> WalletResult<Option<BlockHeader>> {
        let storage = self.storage.read().await;
        storage.find_header_for_block_hash(hash).await
    }

    async fn find_chain_tip_header(&self) -> WalletResult<Option<BlockHeader>> {
        let storage = self.storage.read().await;
        Ok(storage.find_chain_tip_header().await?.map(|h| h.into()))
    }

    async fn find_chain_tip_hash(&self) -> WalletResult<Option<String>> {
        let storage = self.storage.read().await;
        storage.find_chain_tip_hash().await
    }

    async fn is_valid_root_for_height(&self, root: &str, height: u32) -> WalletResult<bool> {
        let storage = self.storage.read().await;
        if let Some(header) = storage.find_header_for_height(height).await? {
            Ok(header.merkle_root == root)
        } else {
            Ok(false)
        }
    }

    async fn get_headers(&self, height: u32, count: u32) -> WalletResult<String> {
        let storage = self.storage.read().await;
        let bytes = storage.get_headers_bytes(height, count).await?;
        Ok(hex::encode(bytes))
    }

    async fn add_header(&self, header: BaseBlockHeader) -> WalletResult<()> {
        self.check_readonly()?;
        if self.options.validate_pow && !validate_header_pow(&header) {
            return Err(WalletError::InvalidParameter {
                parameter: "header".to_string(),
                must_be: "a block header satisfying Proof-of-Work".to_string(),
            });
        }
        let mut queue = self.base_headers.write().await;
        queue.push(header);
        // Subscribers are notified ONLY AFTER canonical insertion in `process_pending_headers`
        // / `start_background_sync`, with the resolved canonical height.
        Ok(())
    }

    async fn start_listening(&self) -> WalletResult<()> {
        self.check_readonly()?;
        *self.listening.write().await = true;
        self.listening_notify.notify_waiters();
        Ok(())
    }

    async fn listening(&self) -> WalletResult<()> {
        loop {
            let notified = self.listening_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if *self.listening.read().await {
                return Ok(());
            }
            if self.destroyed.load(Ordering::SeqCst) {
                return Err(WalletError::Internal(
                    "Chaintracks destroyed before listening started".to_string(),
                ));
            }
            notified.await;
        }
    }

    async fn subscribe_headers(&self, callback: HeaderCallback) -> WalletResult<String> {
        let id = Self::generate_subscription_id();
        let mut subs = self.header_subscribers.write().await;
        subs.push((id.clone(), Arc::from(callback)));
        Ok(id)
    }

    async fn subscribe_reorgs(&self, callback: ReorgCallback) -> WalletResult<String> {
        let id = Self::generate_subscription_id();
        let mut subs = self.reorg_subscribers.write().await;
        subs.push((id.clone(), Arc::from(callback)));
        Ok(id)
    }

    async fn unsubscribe(&self, subscription_id: &str) -> WalletResult<bool> {
        let mut header_subs = self.header_subscribers.write().await;
        let original_len = header_subs.len();
        header_subs.retain(|(id, _)| id != subscription_id);

        if header_subs.len() != original_len {
            return Ok(true);
        }

        let mut reorg_subs = self.reorg_subscribers.write().await;
        let original_len = reorg_subs.len();
        reorg_subs.retain(|(id, _)| id != subscription_id);

        Ok(reorg_subs.len() != original_len)
    }
}

#[async_trait]
impl ChaintracksManagement for Chaintracks {
    async fn destroy(&self) -> WalletResult<()> {
        self.destroyed.store(true, Ordering::SeqCst);
        *self.listening.write().await = false;
        *self.available.write().await = false;
        *self.synchronized.write().await = false;
        self.listening_notify.notify_waiters();

        // Stop background sync and shutdown registered ingestors
        self.stop_background_sync().await?;

        let live_ingestors = {
            let mut guard = self.live_ingestors.write().await;
            let taken = std::mem::take(&mut *guard);
            guard.shrink_to(0);
            taken
        };
        let bulk_ingestors = {
            let mut guard = self.bulk_ingestors.write().await;
            let taken = std::mem::take(&mut *guard);
            guard.shrink_to(0);
            taken
        };
        *self.live_ingestor_count.write().await = 0;
        *self.bulk_ingestor_count.write().await = 0;

        for live in live_ingestors {
            let _ = live.shutdown().await;
        }
        for bulk in bulk_ingestors {
            let _ = bulk.shutdown().await;
        }

        // Clear subscribers and in-memory queues so closure captures and Arc cycles are released
        {
            let mut subs = self.header_subscribers.write().await;
            subs.clear();
            subs.shrink_to(0);
        }
        {
            let mut subs = self.reorg_subscribers.write().await;
            subs.clear();
            subs.shrink_to(0);
        }
        {
            let mut queue = self.base_headers.write().await;
            queue.clear();
            queue.shrink_to(0);
        }
        {
            let mut cache = self.live_headers.write().await;
            cache.clear();
            cache.shrink_to(0);
        }

        let storage = self.storage.read().await;
        storage.destroy().await?;

        Ok(())
    }

    async fn validate(&self) -> WalletResult<bool> {
        /// Number of 80-byte headers fetched per storage batch during validation.
        const VALIDATE_BATCH_SIZE: u32 = 5_000;

        // Fetch height bounds under a brief read lock, then release before batch scanning.
        let (bulk_ranges, live_range) = {
            let storage = self.storage.read().await;
            let bulk_ranges = storage.get_available_height_ranges().await?;
            let live_range = storage.find_live_height_range().await?;
            (bulk_ranges, live_range)
        };

        let mut min_height: Option<u32> = None;
        let mut max_height: Option<u32> = None;
        for r in &bulk_ranges {
            min_height = Some(min_height.map_or(r.low, |m| m.min(r.low)));
            max_height = Some(max_height.map_or(r.high, |m| m.max(r.high)));
        }
        if let Some(ref r) = live_range {
            min_height = Some(min_height.map_or(r.low, |m| m.min(r.low)));
            max_height = Some(max_height.map_or(r.high, |m| m.max(r.high)));
        }

        let (low, high) = match (min_height, max_height) {
            (Some(l), Some(h)) => (l, h),
            _ => return Ok(true),
        };

        // Validate hash linkage, PoW (when enabled), and height continuity across
        // BOTH bulk and live ranges in batches so writers are not starved.
        let mut prev_hash: Option<String> = None;
        let mut cursor = u64::from(low);
        let end = u64::from(high);

        while cursor <= end {
            let batch_count = (end - cursor + 1).min(u64::from(VALIDATE_BATCH_SIZE)) as u32;
            let batch_start = cursor as u32;

            let raw_bytes = {
                let storage = self.storage.read().await;
                storage.get_headers_bytes(batch_start, batch_count).await?
            };

            let expected_len = (batch_count as usize) * 80;
            if raw_bytes.len() != expected_len {
                tracing::warn!(
                    batch_start = batch_start,
                    batch_count = batch_count,
                    actual_bytes = raw_bytes.len(),
                    expected_bytes = expected_len,
                    "Chain validation failed: missing height gap"
                );
                return Ok(false);
            }

            for (offset, raw_arr) in raw_bytes.as_chunks::<80>().0.iter().enumerate() {
                let height = batch_start + offset as u32;
                let base = BaseBlockHeader::from_bytes(raw_arr);
                let hash = compute_block_hash(raw_arr);

                if self.options.validate_pow && !validate_header_pow(&base) {
                    tracing::warn!(
                        height = height,
                        hash = %hash,
                        "Chain validation failed: invalid PoW"
                    );
                    return Ok(false);
                }

                if let Some(expected_prev) = &prev_hash {
                    if base.previous_hash != *expected_prev {
                        tracing::warn!(
                            height = height,
                            expected = %expected_prev,
                            actual = %base.previous_hash,
                            "Chain validation failed: previous hash mismatch"
                        );
                        return Ok(false);
                    }
                }
                prev_hash = Some(hash);
            }

            cursor += u64::from(batch_count);
            if cursor <= end {
                tokio::task::yield_now().await;
            }
        }

        Ok(true)
    }

    async fn export_bulk_headers(
        &self,
        folder: &str,
        headers_per_file: Option<u32>,
        max_height: Option<u32>,
    ) -> WalletResult<()> {
        use std::fs::{self, File};
        use std::io::Write;

        let per_file = headers_per_file.unwrap_or(500);
        if per_file == 0 {
            return Err(WalletError::InvalidParameter {
                parameter: "headers_per_file".to_string(),
                must_be: "greater than 0".to_string(),
            });
        }

        let storage = self.storage.read().await;
        let tip = storage.find_chain_tip_header().await?;

        if tip.is_none() {
            return Ok(()); // No headers to export
        }

        let tip = tip.unwrap();
        let max_h = max_height.unwrap_or(tip.height);

        // Create output folder
        fs::create_dir_all(folder)
            .map_err(|e| WalletError::Internal(format!("Failed to create export folder: {e}")))?;

        let mut file_num = 0;
        let mut height = 0u32;

        while height <= max_h {
            let end_height = height.saturating_add(per_file - 1).min(max_h);

            // Collect headers for this file
            let mut header_bytes = Vec::new();
            for h in height..=end_height {
                if let Some(header) = storage.find_header_for_height(h).await? {
                    // Serialize header to 80 bytes
                    let base = BaseBlockHeader {
                        version: header.version,
                        previous_hash: header.previous_hash,
                        merkle_root: header.merkle_root,
                        time: header.time,
                        bits: header.bits,
                        nonce: header.nonce,
                    };
                    header_bytes.extend_from_slice(&base.to_bytes());
                }
            }

            if !header_bytes.is_empty() {
                let filename = format!("{folder}/headers_{file_num:08}.bin");
                let mut file = File::create(&filename).map_err(|e| {
                    WalletError::Internal(format!("Failed to create file {filename}: {e}"))
                })?;

                file.write_all(&header_bytes).map_err(|e| {
                    WalletError::Internal(format!("Failed to write to {filename}: {e}"))
                })?;

                tracing::debug!(
                    file = %filename,
                    from_height = height,
                    to_height = end_height,
                    headers = header_bytes.len() / 80,
                    "Exported headers"
                );
                file_num += 1;
            }

            if end_height == max_h {
                break;
            }
            height = end_height + 1;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaintracks::storage::MemoryStorage;

    #[tokio::test]
    async fn test_chaintracks_basic() {
        let storage = Box::new(MemoryStorage::new(Chain::Test));
        let options = ChaintracksOptions::default_testnet();
        let ct = Chaintracks::new(options, storage);

        ct.make_available().await.unwrap();

        let info = ct.get_info().await.unwrap();
        assert_eq!(info.chain, Some(Chain::Test));
        assert_eq!(info.storage_type, "memory");
    }

    #[tokio::test]
    async fn test_ingestor_tracking() {
        let storage = Box::new(MemoryStorage::new(Chain::Test));
        let options = ChaintracksOptions::default_testnet();
        let ct = Chaintracks::new(options, storage);

        ct.make_available().await.unwrap();

        // Initially zero
        let info = ct.get_info().await.unwrap();
        assert_eq!(info.ingestor_count, 0);

        // Set counts
        ct.set_bulk_ingestor_count(2).await;
        ct.set_live_ingestor_count(1).await;

        let info = ct.get_info().await.unwrap();
        assert_eq!(info.ingestor_count, 3);
    }

    #[tokio::test]
    async fn test_start_listening() {
        let storage = Box::new(MemoryStorage::new(Chain::Test));
        let options = ChaintracksOptions::default_testnet();
        let ct = Chaintracks::new(options, storage);

        ct.make_available().await.unwrap();

        assert!(!ct.is_listening().await);
        ct.start_listening().await.unwrap();
        assert!(ct.is_listening().await);
    }

    #[tokio::test]
    async fn test_validate_empty_storage() {
        let storage = Box::new(MemoryStorage::new(Chain::Test));
        let options = ChaintracksOptions::default_testnet();
        let ct = Chaintracks::new(options, storage);

        ct.make_available().await.unwrap();

        // Empty storage should validate as true
        assert!(ct.validate().await.unwrap());
    }

    #[tokio::test]
    async fn test_background_sync_lifecycle() {
        let storage = Box::new(MemoryStorage::new(Chain::Test));
        let options = ChaintracksOptions::default_testnet();
        let ct = Chaintracks::new(options, storage);

        ct.make_available().await.unwrap();

        // Initially not syncing
        assert!(!ct.is_background_syncing());

        // Start background sync
        ct.start_background_sync().await.unwrap();
        assert!(ct.is_background_syncing());
        assert!(ct.is_listening().await);

        // Starting again should be a no-op (warn but not error)
        ct.start_background_sync().await.unwrap();
        assert!(ct.is_background_syncing());

        // Stop background sync
        ct.stop_background_sync().await.unwrap();
        assert!(!ct.is_background_syncing());
        assert!(!ct.is_listening().await);

        // Stopping again should be a no-op
        ct.stop_background_sync().await.unwrap();
        assert!(!ct.is_background_syncing());
    }

    #[tokio::test]
    async fn test_validate_ingestor_config() {
        let storage = Box::new(MemoryStorage::new(Chain::Test));
        let options = ChaintracksOptions::default_testnet();
        let ct = Chaintracks::new(options, storage);

        ct.make_available().await.unwrap();

        // Should succeed (just logs warnings, no errors)
        ct.validate_ingestor_config().await.unwrap();

        // Set ingestor counts and validate again
        ct.set_bulk_ingestor_count(1).await;
        ct.set_live_ingestor_count(1).await;
        ct.validate_ingestor_config().await.unwrap();
    }

    #[tokio::test]
    async fn test_require_ingestors_option() {
        let storage = Box::new(MemoryStorage::new(Chain::Test));
        let mut options = ChaintracksOptions::default_testnet();
        options.require_ingestors = true;
        let ct = Chaintracks::new(options, storage);

        ct.make_available().await.unwrap();

        // start_background_sync should call validate_ingestor_config
        ct.start_background_sync().await.unwrap();
        assert!(ct.is_background_syncing());

        // Clean up
        ct.stop_background_sync().await.unwrap();
    }

    #[tokio::test]
    async fn test_readonly_mode() {
        let storage = Box::new(MemoryStorage::new(Chain::Test));
        let mut options = ChaintracksOptions::default_testnet();
        options.readonly = true;
        let ct = Chaintracks::new(options, storage);

        ct.make_available().await.unwrap();

        // add_header should fail in readonly mode
        let header = BaseBlockHeader {
            version: 1,
            previous_hash: "0".repeat(64),
            merkle_root: "a".repeat(64),
            time: 1234567890,
            bits: 0x1d00ffff,
            nonce: 42,
        };
        let result = ct.add_header(header).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            WalletError::InvalidOperation(msg) => {
                assert!(msg.contains("readonly"));
            }
            other => panic!("Expected InvalidOperation, got: {other:?}"),
        }

        // start_listening should fail in readonly mode
        let result = ct.start_listening().await;
        assert!(result.is_err());

        // destroy must succeed even in readonly mode so tasks, subscribers, and pools can be released
        let result = ct.destroy().await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_readonly_default_is_false() {
        let options = ChaintracksOptions::default();
        assert!(!options.readonly);
        assert!(!options.require_ingestors);
    }

    #[tokio::test]
    async fn test_header_subscriber_notification() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let storage = Box::new(MemoryStorage::new(Chain::Test));
        let options = ChaintracksOptions::default_testnet();
        let ct = Chaintracks::new(options, storage);

        ct.make_available().await.unwrap();

        let call_count = Arc::new(AtomicUsize::new(0));
        let count_clone = call_count.clone();

        let _sub_id = ct
            .subscribe_headers(Box::new(move |header| {
                assert_eq!(header.height, 0);
                assert_eq!(
                    header.hash,
                    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
                );
                count_clone.fetch_add(1, Ordering::SeqCst);
            }))
            .await
            .unwrap();

        // Add a valid PoW genesis header — subscriber should fire only after canonical ingestion
        let header = BaseBlockHeader {
            version: 1,
            previous_hash: "0".repeat(64),
            merkle_root: "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
                .to_string(),
            time: 1231006505,
            bits: 0x1d00ffff,
            nonce: 2083236893,
        };
        ct.add_header(header).await.unwrap();
        assert_eq!(call_count.load(Ordering::SeqCst), 0);

        ct.process_pending_headers().await.unwrap();
        assert_eq!(call_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_add_and_process_headers() {
        let storage = Box::new(MemoryStorage::new(Chain::Test));
        let options = ChaintracksOptions::default_testnet();
        let ct = Chaintracks::new(options, storage);

        ct.make_available().await.unwrap();

        // Add a genesis-like header
        let header = BaseBlockHeader {
            version: 1,
            previous_hash: "0".repeat(64),
            merkle_root: "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
                .to_string(),
            time: 1231006505,
            bits: 0x1d00ffff,
            nonce: 2083236893,
        };
        ct.add_header(header).await.unwrap();

        // Process the pending header
        ct.process_pending_headers().await.unwrap();

        // Verify the header was stored
        let stored = ct.find_header_for_height(0).await.unwrap();
        assert!(stored.is_some());
        let stored = stored.unwrap();
        assert_eq!(stored.height, 0);
        assert_eq!(
            stored.hash,
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
    }
}

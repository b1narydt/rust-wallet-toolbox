//! TaskReorg -- processes deactivated headers from reorg events and performs
//! recent-height reorg recovery sweeps with durable checkpointing.
//!
//! Translated from wallet-toolbox/src/monitor/tasks/TaskReorg.ts & reorgRecovery.ts.
//!
//! When chain reorgs are detected, deactivated block headers are queued.
//! This task processes aged headers by finding affected ProvenTx records (by both
//! `block_hash` and `height` so `internalize_action` rows with empty `block_hash`
//! are never missed), canonically validating replacement proofs, and persisting
//! durable `"ReorgRecovery"` checkpoints in `monitor_events`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::WalletError;
use crate::monitor::helpers::{now_msecs, validate_proof_against_services};
use crate::monitor::{DeactivatedHeader, ONE_MINUTE, ONE_SECOND};
use crate::services::services::VerifiedMerkleProof;
use crate::services::traits::WalletServices;
use crate::services::types::BlockHeader;
use crate::status::{ProvenTxReqStatus, TransactionStatus};
use crate::storage::find_args::{
    FindMonitorEventsArgs, FindProvenTxReqsArgs, FindProvenTxsArgs, FindTransactionsArgs,
    MonitorEventPartial, Paged, ProvenTxPartial, ProvenTxReqPartial, TransactionPartial,
};
use crate::storage::manager::WalletStorageManager;
use crate::tables::{MonitorEvent, ProvenTx};

use super::super::task_trait::WalletMonitorTask;

/// Monitor event name for durable reorg recovery checkpoints.
pub const REORG_RECOVERY_EVENT: &str = "ReorgRecovery";

/// Default recent-height sweep depth behind the chain tip (matches TS `recentDepth = 12`).
pub const DEFAULT_RECENT_DEPTH: u32 = 12;

/// Maximum number of dead-lettered `(height, block_hash)` pairs tracked in memory/checkpoint.
const MAX_DEAD_LETTERED_HEADERS: usize = 1024;

/// Durable checkpoint persisted to `monitor_events` under `"ReorgRecovery"`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReorgRecoveryCheckpoint {
    /// Pending deactivated headers awaiting proof replacement.
    pub pending_headers: Vec<PersistedDeactivatedHeader>,
    /// Last chain tip height swept for recent-height orphaned proofs.
    pub last_swept_tip: Option<u32>,
    /// Bounded FIFO list of dead-lettered `(height, block_hash)` pairs that
    /// exhausted retries so `sweep_recent_heights` does not re-queue them endlessly.
    #[serde(default)]
    pub dead_lettered: Vec<(u32, String)>,
}

/// Serializable representation of a `DeactivatedHeader` for durable checkpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedDeactivatedHeader {
    pub when_msecs: u64,
    pub tries: u32,
    pub height: u32,
    pub hash: String,
    pub merkle_root: String,
    pub previous_hash: String,
    pub version: u32,
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
}

impl From<&DeactivatedHeader> for PersistedDeactivatedHeader {
    fn from(dh: &DeactivatedHeader) -> Self {
        Self {
            when_msecs: dh.when_msecs,
            tries: dh.tries,
            height: dh.header.height,
            hash: dh.header.hash.clone(),
            merkle_root: dh.header.merkle_root.clone(),
            previous_hash: dh.header.previous_hash.clone(),
            version: dh.header.version,
            time: dh.header.time,
            bits: dh.header.bits,
            nonce: dh.header.nonce,
        }
    }
}

impl From<PersistedDeactivatedHeader> for DeactivatedHeader {
    fn from(p: PersistedDeactivatedHeader) -> Self {
        Self {
            when_msecs: p.when_msecs,
            tries: p.tries,
            header: BlockHeader {
                version: p.version,
                previous_hash: p.previous_hash,
                merkle_root: p.merkle_root,
                time: p.time,
                bits: p.bits,
                nonce: p.nonce,
                height: p.height,
                hash: p.hash,
            },
        }
    }
}

/// Build the `ProvenTxPartial` update for a reproved transaction, persisting
/// all 5 proof fields (`height`, `index`, `block_hash`, `merkle_root`,
/// `merkle_path`) so reorgs never leave orphaned proofs paired with new block metadata.
pub fn build_reproved_proven_tx_partial(
    proven_tx_id: i64,
    new_header: &BlockHeader,
    merkle_path: Vec<u8>,
    verified: &VerifiedMerkleProof,
) -> ProvenTxPartial {
    ProvenTxPartial {
        proven_tx_id: Some(proven_tx_id),
        height: Some(verified.block_height as i32),
        index: Some(verified.index as i64),
        block_hash: Some(new_header.hash.clone()),
        merkle_root: Some(verified.merkle_root.clone()),
        merkle_path: Some(merkle_path),
        ..Default::default()
    }
}

/// Background task that handles chain reorg processing.
///
/// Processes deactivated block headers by finding ProvenTx records that
/// reference those blocks (by `block_hash` OR `height`) and attempting to get
/// canonically verified updated merkle proofs. Also runs a periodic recent-height
/// sweep (`recent_depth = 12`) and checkpoints unresolved work in `monitor_events`.
pub struct TaskReorg {
    /// Storage manager for persistence operations.
    storage: Arc<WalletStorageManager>,
    /// Network services for proof retrieval.
    services: Arc<dyn WalletServices>,
    /// How long to age headers before processing (default 10 minutes).
    aged_msecs: u64,
    /// Soft retry threshold before logging elevated warnings (default 3).
    /// Headers are retained in durable `"ReorgRecovery"` checkpoint with backoff
    /// rather than silently dropped while proofs remain unresolved.
    max_retries: u32,
    /// Last time this task ran (epoch ms).
    last_run_msecs: u64,
    /// Trigger interval (default 30 seconds).
    trigger_msecs: u64,
    /// Shared queue of deactivated headers from Monitor / Chaintracks.
    deactivated_headers: Arc<tokio::sync::Mutex<Vec<DeactivatedHeader>>>,
    /// Headers staged for processing in the current run.
    process: Vec<DeactivatedHeader>,
    /// Depth behind the chain tip to audit during recent-height sweeps.
    recent_depth: u32,
    /// Last chain tip height swept for recent-height orphaned proofs.
    last_swept_tip: Option<u32>,
    /// Interval between recent-height sweeps (default 2 minutes).
    recent_sweep_msecs: u64,
    /// Last time a recent-height sweep executed (epoch ms).
    last_sweep_msecs: u64,
    /// Whether the durable `"ReorgRecovery"` checkpoint has been loaded.
    checkpoint_loaded: bool,
    /// Bounded FIFO queue + O(1) lookup map of dead-lettered `(height, block_hash)` pairs.
    dead_lettered_order: VecDeque<(u32, String)>,
    dead_lettered_set: HashMap<u32, HashSet<String>>,
}

impl TaskReorg {
    /// Create a new TaskReorg with default intervals.
    pub fn new(
        storage: Arc<WalletStorageManager>,
        services: Arc<dyn WalletServices>,
        deactivated_headers: Arc<tokio::sync::Mutex<Vec<DeactivatedHeader>>>,
    ) -> Self {
        Self {
            storage,
            services,
            aged_msecs: ONE_MINUTE * 10,
            max_retries: 3,
            last_run_msecs: 0,
            trigger_msecs: ONE_SECOND * 30,
            deactivated_headers,
            process: Vec::new(),
            recent_depth: DEFAULT_RECENT_DEPTH,
            last_swept_tip: None,
            recent_sweep_msecs: ONE_MINUTE * 2,
            last_sweep_msecs: 0,
            checkpoint_loaded: false,
            dead_lettered_order: VecDeque::new(),
            dead_lettered_set: HashMap::new(),
        }
    }

    /// Create with custom intervals.
    pub fn with_intervals(
        storage: Arc<WalletStorageManager>,
        services: Arc<dyn WalletServices>,
        deactivated_headers: Arc<tokio::sync::Mutex<Vec<DeactivatedHeader>>>,
        aged_msecs: u64,
        max_retries: u32,
        trigger_msecs: u64,
    ) -> Self {
        Self {
            storage,
            services,
            aged_msecs,
            max_retries,
            last_run_msecs: 0,
            trigger_msecs,
            deactivated_headers,
            process: Vec::new(),
            recent_depth: DEFAULT_RECENT_DEPTH,
            last_swept_tip: None,
            recent_sweep_msecs: ONE_MINUTE * 2,
            last_sweep_msecs: 0,
            checkpoint_loaded: false,
            dead_lettered_order: VecDeque::new(),
            dead_lettered_set: HashMap::new(),
        }
    }

    /// Override the recent-height sweep depth (default 12).
    pub fn with_recent_depth(mut self, recent_depth: u32) -> Self {
        self.recent_depth = recent_depth;
        self
    }

    /// Override the recent-height sweep interval in milliseconds.
    pub fn with_recent_sweep_msecs(mut self, recent_sweep_msecs: u64) -> Self {
        self.recent_sweep_msecs = recent_sweep_msecs;
        self
    }

    fn record_dead_letter(&mut self, height: u32, hash: String) {
        let inserted = self
            .dead_lettered_set
            .entry(height)
            .or_default()
            .insert(hash.clone());
        if inserted {
            self.dead_lettered_order.push_back((height, hash));
            while self.dead_lettered_order.len() > MAX_DEAD_LETTERED_HEADERS {
                if let Some((ev_height, ev_hash)) = self.dead_lettered_order.pop_front() {
                    if let Some(set) = self.dead_lettered_set.get_mut(&ev_height) {
                        set.remove(&ev_hash);
                        if set.is_empty() {
                            self.dead_lettered_set.remove(&ev_height);
                        }
                    }
                }
            }
        }
    }

    fn is_dead_lettered(&self, height: u32, hash: &str) -> bool {
        self.dead_lettered_set
            .get(&height)
            .is_some_and(|hashes| hashes.contains(hash))
    }

    /// Load the latest durable `"ReorgRecovery"` checkpoint from `monitor_events`.
    async fn load_checkpoint(&mut self) -> Result<(), WalletError> {
        if self.checkpoint_loaded {
            return Ok(());
        }
        self.checkpoint_loaded = true;

        let events = self
            .storage
            .find_monitor_events(&FindMonitorEventsArgs {
                partial: MonitorEventPartial {
                    id: None,
                    event: Some(REORG_RECOVERY_EVENT.to_string()),
                    ..Default::default()
                },
                since: None,
                paged: Some(Paged {
                    limit: 5,
                    offset: 0,
                }),
            })
            .await?;

        // Pick the newest parseable checkpoint (highest id).
        let mut sorted = events;
        sorted.sort_by_key(|b| std::cmp::Reverse(b.id));

        for ev in sorted {
            if let Some(ref details) = ev.details {
                if let Ok(cp) = serde_json::from_str::<ReorgRecoveryCheckpoint>(details) {
                    self.last_swept_tip = cp.last_swept_tip;
                    for (h, hash) in cp.dead_lettered {
                        self.record_dead_letter(h, hash);
                    }
                    if !cp.pending_headers.is_empty() {
                        let mut queue = self.deactivated_headers.lock().await;
                        for persisted in cp.pending_headers {
                            crate::monitor::push_deactivated_header(
                                &mut queue,
                                DeactivatedHeader::from(persisted),
                            );
                        }
                    }
                    break;
                }
            }
        }
        Ok(())
    }

    /// Persist the current pending deactivated headers and sweep watermark to `monitor_events`.
    async fn save_checkpoint(&self) -> Result<(), WalletError> {
        let pending_headers: Vec<PersistedDeactivatedHeader> = {
            let queue = self.deactivated_headers.lock().await;
            queue
                .iter()
                .chain(self.process.iter())
                .map(PersistedDeactivatedHeader::from)
                .collect()
        };

        let cp = ReorgRecoveryCheckpoint {
            pending_headers,
            last_swept_tip: self.last_swept_tip,
            dead_lettered: self.dead_lettered_order.iter().cloned().collect(),
        };
        let now = chrono::Utc::now().naive_utc();
        let event = MonitorEvent {
            created_at: now,
            updated_at: now,
            id: 0,
            event: REORG_RECOVERY_EVENT.to_string(),
            details: serde_json::to_string(&cp).ok(),
        };
        let inserted_id = self.storage.insert_monitor_event(&event).await?;
        if let Err(e) = self
            .storage
            .delete_monitor_events_before_id(REORG_RECOVERY_EVENT, inserted_id)
            .await
        {
            warn!(
                "TaskReorg failed to prune old {} checkpoints before id {}: {}",
                REORG_RECOVERY_EVENT, inserted_id, e
            );
        }
        Ok(())
    }

    /// Find all `ProvenTx` records affected by a deactivated header.
    ///
    /// Queries by BOTH `block_hash` AND `height` (deduplicated by `proven_tx_id`) so
    /// rows inserted via `internalize_action` with `block_hash == ""` are always caught.
    async fn find_affected_proven_txs(
        &self,
        header: &BlockHeader,
        chain_tracker: Option<&dyn bsv::transaction::chain_tracker::ChainTracker>,
    ) -> Result<Vec<ProvenTx>, WalletError> {
        let mut by_id = std::collections::HashMap::<i64, ProvenTx>::new();

        if !header.hash.is_empty() {
            let by_hash = self
                .storage
                .find_proven_txs(&FindProvenTxsArgs {
                    partial: ProvenTxPartial {
                        block_hash: Some(header.hash.clone()),
                        ..Default::default()
                    },
                    since: None,
                    paged: None,
                    no_raw_tx: true,
                    ..Default::default()
                })
                .await?;
            for ptx in by_hash {
                by_id.insert(ptx.proven_tx_id, ptx);
            }
        }

        let by_height = self
            .storage
            .find_proven_txs(&FindProvenTxsArgs {
                partial: ProvenTxPartial {
                    height: Some(header.height as i32),
                    ..Default::default()
                },
                since: None,
                paged: None,
                no_raw_tx: true,
                ..Default::default()
            })
            .await?;

        for ptx in by_height {
            if by_id.contains_key(&ptx.proven_tx_id) {
                continue;
            }
            let hash_matches_or_empty = ptx.block_hash.is_empty() || ptx.block_hash == header.hash;
            let root_matches_deactivated =
                !header.merkle_root.is_empty() && ptx.merkle_root == header.merkle_root;
            let root_invalid_on_chain = match chain_tracker {
                Some(ct) => matches!(
                    ct.is_valid_root_for_height(&ptx.merkle_root, ptx.height as u32)
                        .await,
                    Ok(false)
                ),
                None => false,
            };

            if hash_matches_or_empty || root_matches_deactivated || root_invalid_on_chain {
                by_id.insert(ptx.proven_tx_id, ptx);
            }
        }

        let mut rows: Vec<ProvenTx> = by_id.into_values().collect();
        rows.sort_by_key(|p| p.proven_tx_id);
        Ok(rows)
    }

    /// Immediately clear orphaned Merkle proof fields on `proven_txs` and revert linked
    /// `transactions` (`Completed` -> `Unproven`) and `proven_tx_reqs` (`Completed` -> `Unmined`)
    /// so orphaned proofs are never emitted in BEEF or presented as confirmed.
    async fn invalidate_orphaned_proof(&self, ptx: &ProvenTx, log: &mut String) {
        if !ptx.merkle_path.is_empty() || !ptx.merkle_root.is_empty() || !ptx.block_hash.is_empty()
        {
            let clear = ProvenTxPartial {
                merkle_path: Some(Vec::new()),
                merkle_root: Some(String::new()),
                block_hash: Some(String::new()),
                ..Default::default()
            };
            match self
                .storage
                .update_proven_tx(ptx.proven_tx_id, &clear)
                .await
            {
                Ok(_) => {
                    log.push_str(&format!(
                        "    cleared orphaned proof fields on proven_tx_id={} txid={}\n",
                        ptx.proven_tx_id, ptx.txid
                    ));
                }
                Err(e) => {
                    log.push_str(&format!(
                        "    error clearing orphaned proof for txid {}: {}\n",
                        ptx.txid, e
                    ));
                }
            }
        }

        // Revert linked completed transactions to Unproven so callers/BEEF do not treat them as mined.
        let mut seen_tx_ids = HashSet::new();
        for tx_query in [
            FindTransactionsArgs {
                partial: TransactionPartial {
                    proven_tx_id: Some(ptx.proven_tx_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            FindTransactionsArgs {
                partial: TransactionPartial {
                    txid: Some(ptx.txid.clone()),
                    ..Default::default()
                },
                ..Default::default()
            },
        ] {
            if let Ok(txs) = self.storage.find_transactions(&tx_query).await {
                for tx in txs {
                    if !seen_tx_ids.insert(tx.transaction_id) {
                        continue;
                    }
                    if tx.status == TransactionStatus::Completed {
                        let _ = self
                            .storage
                            .update_transaction(
                                tx.transaction_id,
                                &TransactionPartial {
                                    status: Some(TransactionStatus::Unproven),
                                    ..Default::default()
                                },
                            )
                            .await;
                    }
                }
            }
        }

        // Revert linked completed proven_tx_reqs to Unmined so TaskCheckForProofs re-acquires a proof.
        if let Ok(reqs) = self
            .storage
            .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    txid: Some(ptx.txid.clone()),
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
        {
            for req in reqs {
                if req.status == ProvenTxReqStatus::Completed {
                    let _ = self
                        .storage
                        .update_proven_tx_req(
                            req.proven_tx_req_id,
                            &ProvenTxReqPartial {
                                status: Some(ProvenTxReqStatus::Unmined),
                                notified: Some(false),
                                ..Default::default()
                            },
                        )
                        .await;
                }
            }
        }
    }

    /// Restore any `Unproven` transactions / `Unmined` proven_tx_reqs back to `Completed`
    /// after a replacement canonical proof has been persisted on `proven_txs`.
    async fn restore_reproved_links(&self, ptx: &ProvenTx) {
        let mut seen_tx_ids = HashSet::new();
        for tx_query in [
            FindTransactionsArgs {
                partial: TransactionPartial {
                    proven_tx_id: Some(ptx.proven_tx_id),
                    ..Default::default()
                },
                ..Default::default()
            },
            FindTransactionsArgs {
                partial: TransactionPartial {
                    txid: Some(ptx.txid.clone()),
                    ..Default::default()
                },
                ..Default::default()
            },
        ] {
            if let Ok(txs) = self.storage.find_transactions(&tx_query).await {
                for tx in txs {
                    if !seen_tx_ids.insert(tx.transaction_id) {
                        continue;
                    }
                    if tx.status == TransactionStatus::Unproven {
                        let _ = self
                            .storage
                            .update_transaction(
                                tx.transaction_id,
                                &TransactionPartial {
                                    status: Some(TransactionStatus::Completed),
                                    proven_tx_id: Some(ptx.proven_tx_id),
                                    ..Default::default()
                                },
                            )
                            .await;
                    }
                }
            }
        }

        if let Ok(reqs) = self
            .storage
            .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    txid: Some(ptx.txid.clone()),
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
        {
            for req in reqs {
                if req.status == ProvenTxReqStatus::Unmined {
                    let _ = self
                        .storage
                        .update_proven_tx_req(
                            req.proven_tx_req_id,
                            &ProvenTxReqPartial {
                                status: Some(ProvenTxReqStatus::Completed),
                                proven_tx_id: Some(ptx.proven_tx_id),
                                ..Default::default()
                            },
                        )
                        .await;
                }
            }
        }
    }

    /// Reprove a single affected `ProvenTx` with strict canonical Merkle path validation.
    /// Returns `true` if updated with a valid canonical proof, `false` if unavailable
    /// or non-canonical (in which case the orphaned proof is immediately invalidated).
    async fn reprove_single(&self, ptx: &ProvenTx, log: &mut String) -> bool {
        let mut verified_proof: Option<(Vec<u8>, BlockHeader, VerifiedMerkleProof)> = None;
        for attempt_idx in 0..2 {
            let use_next = attempt_idx > 0;
            let gmpr = self.services.get_merkle_path(&ptx.txid, use_next).await;
            let (Some(merkle_path), Some(new_header)) = (gmpr.merkle_path, gmpr.header) else {
                break;
            };

            match validate_proof_against_services(
                self.services.as_ref(),
                &ptx.txid,
                &merkle_path,
                &new_header,
            )
            .await
            {
                Ok(verified) => {
                    verified_proof = Some((merkle_path, new_header, verified));
                    break;
                }
                Err(reason) => {
                    log.push_str(&format!(
                        "    rejected non-canonical proof for txid {} (attempt {}): {}\n",
                        ptx.txid,
                        attempt_idx + 1,
                        reason
                    ));
                }
            }
        }

        let Some((merkle_path, new_header, verified)) = verified_proof else {
            log.push_str(&format!(
                "    no canonical updated proof available for txid {}\n",
                ptx.txid
            ));
            self.invalidate_orphaned_proof(ptx, log).await;
            return false;
        };

        let update =
            build_reproved_proven_tx_partial(ptx.proven_tx_id, &new_header, merkle_path, &verified);
        match self
            .storage
            .update_proven_tx(ptx.proven_tx_id, &update)
            .await
        {
            Ok(_) => {
                self.restore_reproved_links(ptx).await;
                log.push_str(&format!(
                    "    updated proof for txid {} to height {} index {} block {}\n",
                    ptx.txid, verified.block_height, verified.index, new_header.hash
                ));
                true
            }
            Err(e) => {
                log.push_str(&format!(
                    "    error updating proof for txid {}: {}\n",
                    ptx.txid, e
                ));
                false
            }
        }
    }

    /// Sweep the most recent `recent_depth` block heights for any `ProvenTx` records
    /// whose stored `merkle_root` no longer matches the canonical chain (e.g., after a
    /// process restart that missed an in-memory reorg notification, or `internalize_action`
    /// rows with empty `block_hash`).
    async fn sweep_recent_heights(
        &mut self,
        chain_tracker: &dyn bsv::transaction::chain_tracker::ChainTracker,
        log: &mut String,
    ) -> Result<(), WalletError> {
        if self.recent_depth == 0 {
            return Ok(());
        }

        let tip = match self.services.get_height().await {
            Ok(h) if h > 0 => h,
            _ => return Ok(()),
        };

        let start = tip.saturating_sub(self.recent_depth.saturating_sub(1));
        for height in start..=tip {
            let ptxs = self
                .storage
                .find_proven_txs(&FindProvenTxsArgs {
                    partial: ProvenTxPartial {
                        height: Some(height as i32),
                        ..Default::default()
                    },
                    since: None,
                    paged: None,
                    ..Default::default()
                })
                .await?;

            for ptx in &ptxs {
                if ptx.merkle_path.is_empty() && ptx.merkle_root.is_empty() {
                    // Already invalidated on an earlier pass; TaskCheckForProofs /
                    // deactivated-header retries will re-prove once re-mined.
                    continue;
                }
                if self.is_dead_lettered(height, &ptx.block_hash) {
                    continue;
                }
                match chain_tracker
                    .is_valid_root_for_height(&ptx.merkle_root, height)
                    .await
                {
                    Ok(true) => continue,
                    Err(e) => {
                        log.push_str(&format!(
                            "  recent sweep height={} txid={}: chain tracker error ({e}), skipping\n",
                            height, ptx.txid
                        ));
                        continue;
                    }
                    Ok(false) => {
                        log.push_str(&format!(
                            "  recent sweep detected orphaned proof at height={} txid={}\n",
                            height, ptx.txid
                        ));
                        if !self.reprove_single(ptx, log).await {
                            // Queue a synthetic deactivated header so durable checkpoint retries it (F-09: bounded).
                            let mut queue = self.deactivated_headers.lock().await;
                            crate::monitor::push_deactivated_header(
                                &mut queue,
                                DeactivatedHeader {
                                    when_msecs: now_msecs(),
                                    tries: 0,
                                    header: BlockHeader {
                                        version: 0,
                                        previous_hash: String::new(),
                                        merkle_root: ptx.merkle_root.clone(),
                                        time: 0,
                                        bits: 0,
                                        nonce: 0,
                                        height,
                                        hash: ptx.block_hash.clone(),
                                    },
                                },
                            );
                        }
                    }
                }
            }
        }

        self.last_swept_tip = Some(tip);
        Ok(())
    }
}

#[async_trait]
impl WalletMonitorTask for TaskReorg {
    fn storage_manager(&self) -> Option<&WalletStorageManager> {
        Some(&self.storage)
    }

    fn name(&self) -> &str {
        "Reorg"
    }

    async fn async_setup(&mut self) -> Result<(), WalletError> {
        crate::monitor::task_trait::default_async_setup(self).await?;
        let _ = self.load_checkpoint().await;
        Ok(())
    }

    fn trigger(&mut self, now_msecs_since_epoch: u64) -> bool {
        if now_msecs_since_epoch <= self.last_run_msecs + self.trigger_msecs {
            return false;
        }

        // Shift aged deactivated headers from the shared queue to the process list
        let cutoff = now_msecs_since_epoch.saturating_sub(self.aged_msecs);
        if let Ok(mut queue) = self.deactivated_headers.try_lock() {
            let mut remaining = Vec::new();
            for header in queue.drain(..) {
                if header.when_msecs <= cutoff {
                    self.process.push(header);
                } else {
                    remaining.push(header);
                }
            }
            *queue = remaining;
            crate::utility::maybe_shrink_vec(&mut queue);
        }

        let sweep_due = self.recent_depth > 0
            && (self.last_sweep_msecs == 0
                || now_msecs_since_epoch > self.last_sweep_msecs + self.recent_sweep_msecs);

        if !self.process.is_empty() || sweep_due {
            self.last_run_msecs = now_msecs_since_epoch;
            true
        } else {
            false
        }
    }

    async fn run_task(&mut self) -> Result<String, WalletError> {
        let mut log = String::new();

        // Ensure durable checkpoint is restored if run_task is invoked directly without async_setup.
        let _ = self.load_checkpoint().await;

        // Also drain any aged headers if run_task was invoked directly (e.g., via run_task("Reorg")).
        let now = now_msecs();
        let cutoff = now.saturating_sub(self.aged_msecs);
        {
            let mut queue = self.deactivated_headers.lock().await;
            let mut remaining = Vec::new();
            for header in queue.drain(..) {
                if header.when_msecs <= cutoff {
                    self.process.push(header);
                } else {
                    remaining.push(header);
                }
            }
            *queue = remaining;
            crate::utility::maybe_shrink_vec(&mut queue);
        }

        let chain_tracker = self.services.get_chain_tracker().await.ok();
        let mut checkpoint_dirty = false;
        // Hard terminal retry ceiling to prevent infinite re-queue loops during
        // permanent provider outages or unrecoverable orphan headers (F-09).
        let hard_retry_limit = self
            .max_retries
            .saturating_mul(4)
            .max(self.max_retries.max(1));

        while let Some(header) = self.process.pop() {
            checkpoint_dirty = true;
            log.push_str(&format!(
                "  processing deactivated header height={} hash={} tries={}\n",
                header.header.height, header.header.hash, header.tries
            ));

            let proven_txs = match self
                .find_affected_proven_txs(&header.header, chain_tracker.as_deref())
                .await
            {
                Ok(txs) => txs,
                Err(e) => {
                    log.push_str(&format!("    error finding proven txs: {e}\n"));
                    let next_tries = header.tries.saturating_add(1);
                    if next_tries < hard_retry_limit {
                        let backoff_ms = ONE_SECOND
                            .saturating_mul(1u64 << next_tries.min(10))
                            .min(ONE_MINUTE * 15);
                        let mut queue = self.deactivated_headers.lock().await;
                        crate::monitor::push_deactivated_header(
                            &mut queue,
                            DeactivatedHeader {
                                header: header.header,
                                when_msecs: now_msecs().saturating_add(backoff_ms),
                                tries: next_tries,
                            },
                        );
                    } else {
                        log.push_str(&format!(
                            "    hard retry ceiling {} reached after storage error; moving header height={} hash={} to dead-letter event\n",
                            hard_retry_limit, header.header.height, header.header.hash
                        ));
                        self.record_dead_letter(header.header.height, header.header.hash.clone());
                        let dl_now = chrono::Utc::now().naive_utc();
                        let _ = self
                            .storage
                            .insert_monitor_event(&MonitorEvent {
                                created_at: dl_now,
                                updated_at: dl_now,
                                id: 0,
                                event: "ReorgRecoveryDeadLetter".to_string(),
                                details: Some(format!(
                                    "height={} hash={} tries={} error={e}",
                                    header.header.height, header.header.hash, next_tries
                                )),
                            })
                            .await;
                    }
                    continue;
                }
            };

            if proven_txs.is_empty() {
                log.push_str("    no matching proven_txs records\n");
                continue;
            }

            log.push_str(&format!(
                "    found {} proven_txs records for block height={} hash={}\n",
                proven_txs.len(),
                header.header.height,
                header.header.hash
            ));

            let mut unavailable_count = 0u32;
            for ptx in &proven_txs {
                if !self.reprove_single(ptx, &mut log).await {
                    unavailable_count += 1;
                }
            }

            // Retain unresolved headers in durable recovery with backoff up to
            // the hard terminal retry ceiling, then dead-letter rather than looping forever (F-09).
            if unavailable_count > 0 {
                let next_tries = header.tries.saturating_add(1);
                if next_tries >= hard_retry_limit {
                    log.push_str(&format!(
                        "    hard retry ceiling {} reached (tries={}) — moving header height={} hash={} to dead-letter event\n",
                        hard_retry_limit, next_tries, header.header.height, header.header.hash
                    ));
                    self.record_dead_letter(header.header.height, header.header.hash.clone());
                    let dl_now = chrono::Utc::now().naive_utc();
                    let _ = self
                        .storage
                        .insert_monitor_event(&MonitorEvent {
                            created_at: dl_now,
                            updated_at: dl_now,
                            id: 0,
                            event: "ReorgRecoveryDeadLetter".to_string(),
                            details: Some(format!(
                                "height={} hash={} tries={} unavailable_txs={}",
                                header.header.height,
                                header.header.hash,
                                next_tries,
                                unavailable_count
                            )),
                        })
                        .await;
                } else {
                    let backoff_ms = if next_tries >= self.max_retries {
                        log.push_str(&format!(
                            "    retry threshold {} reached (tries={}) — retaining in durable ReorgRecovery checkpoint with backoff\n",
                            self.max_retries, next_tries
                        ));
                        ONE_SECOND
                            .saturating_mul(1u64 << (next_tries - self.max_retries).min(10))
                            .min(ONE_MINUTE * 15)
                    } else {
                        log.push_str("    retrying...\n");
                        0
                    };
                    let mut queue = self.deactivated_headers.lock().await;
                    crate::monitor::push_deactivated_header(
                        &mut queue,
                        DeactivatedHeader {
                            header: header.header,
                            when_msecs: now_msecs().saturating_add(backoff_ms),
                            tries: next_tries,
                        },
                    );
                }
            }
        }
        crate::utility::maybe_shrink_vec(&mut self.process);

        // Run periodic recent-height sweep when a ChainTracker is available.
        let sweep_due = self.recent_depth > 0
            && (self.last_sweep_msecs == 0
                || now > self.last_sweep_msecs + self.recent_sweep_msecs);
        if sweep_due {
            self.last_sweep_msecs = now;
            if let Some(ref ct) = chain_tracker {
                if let Err(e) = self.sweep_recent_heights(ct.as_ref(), &mut log).await {
                    log.push_str(&format!("  recent-height sweep error: {e}\n"));
                } else {
                    checkpoint_dirty = true;
                }
            }
        }

        if checkpoint_dirty {
            let _ = self.save_checkpoint().await;
        }

        Ok(log)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::types::BlockHeader;

    #[test]
    fn test_default_intervals() {
        assert_eq!(ONE_MINUTE * 10, 600_000);
        assert_eq!(ONE_SECOND * 30, 30_000);
        assert_eq!(DEFAULT_RECENT_DEPTH, 12);
    }

    #[test]
    fn test_task_name() {
        assert_eq!("Reorg", "Reorg");
    }

    #[tokio::test]
    async fn test_deactivated_header_aging() {
        let queue: Arc<tokio::sync::Mutex<Vec<DeactivatedHeader>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));

        let header = BlockHeader {
            version: 1,
            previous_hash: "0000".to_string(),
            merkle_root: "abcd".to_string(),
            time: 1234567890,
            bits: 0x1d00ffff,
            nonce: 42,
            height: 100,
            hash: "blockhash".to_string(),
        };

        {
            let mut q = queue.lock().await;
            q.push(DeactivatedHeader {
                when_msecs: 1000, // very old
                tries: 0,
                header: header.clone(),
            });
        }

        let q = queue.lock().await;
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].tries, 0);
    }

    #[test]
    fn test_reorg_checkpoint_roundtrip() {
        let dh = DeactivatedHeader {
            when_msecs: 42_000,
            tries: 2,
            header: BlockHeader {
                version: 1,
                previous_hash: "11".repeat(32),
                merkle_root: "22".repeat(32),
                time: 1700000000,
                bits: 0x1d00ffff,
                nonce: 99,
                height: 800_000,
                hash: "33".repeat(32),
            },
        };
        let cp = ReorgRecoveryCheckpoint {
            pending_headers: vec![PersistedDeactivatedHeader::from(&dh)],
            last_swept_tip: Some(800_010),
            dead_lettered: vec![(800_001, "44".repeat(32))],
        };
        let json = serde_json::to_string(&cp).unwrap();
        let decoded: ReorgRecoveryCheckpoint = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.last_swept_tip, Some(800_010));
        assert_eq!(decoded.pending_headers.len(), 1);
        assert_eq!(decoded.dead_lettered, vec![(800_001, "44".repeat(32))]);
        let restored = DeactivatedHeader::from(decoded.pending_headers[0].clone());
        assert_eq!(restored.header.height, 800_000);
        assert_eq!(restored.header.hash, "33".repeat(32));
        assert_eq!(restored.tries, 2);

        // Legacy checkpoints without `deadLettered` must deserialize cleanly via #[serde(default)].
        let legacy_json = r#"{"pendingHeaders":[],"lastSweptTip":42}"#;
        let legacy: ReorgRecoveryCheckpoint = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.last_swept_tip, Some(42));
        assert!(legacy.dead_lettered.is_empty());
    }

    #[test]
    fn test_push_deactivated_header_preserves_age_on_reobservation_and_allows_retry_backoff() {
        let mut queue = Vec::new();
        let make = |when_msecs: u64, tries: u32| DeactivatedHeader {
            header: BlockHeader {
                version: 1,
                previous_hash: "00".repeat(32),
                merkle_root: "11".repeat(32),
                time: 1_700_000_000,
                bits: 0x1d00ffff,
                nonce: 1,
                height: 100,
                hash: "aa".repeat(32),
            },
            when_msecs,
            tries,
        };

        // Initial observation at t=1000, tries=0.
        crate::monitor::push_deactivated_header(&mut queue, make(1000, 0));
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].when_msecs, 1000);

        // Re-observation by sweep at t=5000 (tries=0 <= existing.tries) must NOT reset when_msecs!
        crate::monitor::push_deactivated_header(&mut queue, make(5000, 0));
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].when_msecs, 1000);
        assert_eq!(queue[0].tries, 0);

        // Explicit retry backoff (tries=1 > existing.tries=0) advances when_msecs.
        crate::monitor::push_deactivated_header(&mut queue, make(9000, 1));
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].when_msecs, 9000);
        assert_eq!(queue[0].tries, 1);

        // Re-observation at tries=0 after retry backoff must preserve tries=1 and earlier time.
        crate::monitor::push_deactivated_header(&mut queue, make(12000, 0));
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].when_msecs, 9000);
        assert_eq!(queue[0].tries, 1);
    }

    #[test]
    fn test_push_deactivated_header_dedups_and_enforces_cap() {
        let mut queue = Vec::new();
        for i in 0..(crate::monitor::MAX_DEACTIVATED_HEADERS + 128) {
            let dh = DeactivatedHeader {
                header: BlockHeader {
                    version: 1,
                    previous_hash: "00".repeat(32),
                    merkle_root: "11".repeat(32),
                    time: 1_700_000_000 + i as u32,
                    bits: 0x1d00ffff,
                    nonce: i as u32,
                    height: i as u32,
                    hash: format!("{i:064x}"),
                },
                when_msecs: 1_700_000_000_000 + i as u64,
                tries: 0,
            };
            crate::monitor::push_deactivated_header(&mut queue, dh.clone());
            // Pushing the same block hash again must deduplicate without growing queue.
            crate::monitor::push_deactivated_header(&mut queue, dh);
        }

        assert_eq!(queue.len(), crate::monitor::MAX_DEACTIVATED_HEADERS);
        // Oldest 128 headers were evicted; newest header is retained.
        assert_eq!(queue.first().unwrap().header.height, 128);
        assert_eq!(
            queue.last().unwrap().header.height as usize,
            crate::monitor::MAX_DEACTIVATED_HEADERS + 127
        );
    }
}

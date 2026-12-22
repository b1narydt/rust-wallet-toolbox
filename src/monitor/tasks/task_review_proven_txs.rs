//! TaskReviewProvenTxs -- audits proven_txs merkle roots against the canonical chain.
//!
//! Translated from wallet-toolbox/src/monitor/tasks/TaskReviewProvenTxs.ts &
//! reviewProvenTxHeights.ts.
//!
//! Walks block heights from a durably checkpointed `last_reviewed_height` (or
//! the database's minimum `proven_txs.height` on first run) up to
//! `tip - min_block_age`, finds proven txs at each height, and reproves any whose
//! merkle root doesn't match the canonical header via the chain tracker.
//! Never advances the cursor past heights that experienced transient ChainTracker
//! errors.

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::WalletError;
use crate::monitor::helpers::now_msecs;
use crate::monitor::task_trait::WalletMonitorTask;
use crate::monitor::ONE_MINUTE;
use crate::services::traits::WalletServices;
use crate::storage::find_args::{
    FindMonitorEventsArgs, FindProvenTxsArgs, MonitorEventPartial, Paged, ProvenTxPartial,
};
use crate::storage::manager::WalletStorageManager;
use crate::tables::MonitorEvent;

/// Monitor event name for durable `TaskReviewProvenTxs` height checkpoints.
pub const REVIEW_PROVEN_TXS_EVENT: &str = "ReviewProvenTxs";

/// Durable checkpoint persisted to `monitor_events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewProvenTxsCheckpoint {
    pub last_reviewed_height: u32,
}

/// Audits proven transaction merkle roots against the canonical chain.
///
/// Walks block heights in batches, comparing stored merkle roots to canonical
/// block headers via `ChainTracker::is_valid_root_for_height`. Mismatched
/// transactions are reproved via `reprove_proven`.
pub struct TaskReviewProvenTxs {
    storage: Arc<WalletStorageManager>,
    services: Arc<dyn WalletServices>,
    trigger_msecs: u64,
    trigger_quick_msecs: u64,
    last_run_msecs: u64,
    /// The last block height that was fully reviewed.
    last_reviewed_height: u32,
    /// Maximum number of heights to process per run.
    max_heights_per_run: u32,
    /// Minimum number of blocks behind the tip before a height is eligible.
    min_block_age: u32,
    /// When true, use the quick trigger interval.
    use_quick_trigger: bool,
    /// Whether the durable checkpoint / DB minimum height has been initialized.
    checkpoint_loaded: bool,
}

impl TaskReviewProvenTxs {
    /// Create a new proven-tx review task.
    pub fn new(storage: Arc<WalletStorageManager>, services: Arc<dyn WalletServices>) -> Self {
        Self {
            storage,
            services,
            trigger_msecs: 10 * ONE_MINUTE,
            trigger_quick_msecs: ONE_MINUTE,
            last_run_msecs: 0,
            last_reviewed_height: 0,
            max_heights_per_run: 100,
            min_block_age: 100,
            use_quick_trigger: false,
            checkpoint_loaded: false,
        }
    }

    /// Expose the current `last_reviewed_height` watermark.
    pub fn last_reviewed_height(&self) -> u32 {
        self.last_reviewed_height
    }

    /// Configure an explicit starting height (useful for tests/backfills).
    pub fn with_last_reviewed_height(mut self, height: u32) -> Self {
        self.last_reviewed_height = height;
        self
    }

    /// Configure the max heights scanned per run.
    pub fn with_max_heights_per_run(mut self, max_heights_per_run: u32) -> Self {
        self.max_heights_per_run = max_heights_per_run.max(1);
        self
    }

    /// Current effective trigger interval.
    fn effective_trigger(&self) -> u64 {
        if self.use_quick_trigger {
            self.trigger_quick_msecs
        } else {
            self.trigger_msecs
        }
    }

    /// Load durable height checkpoint from `monitor_events`, or jump directly to
    /// `MIN(proven_txs.height) - 1` when starting fresh so restarts never scan
    /// 900,000+ empty blocks from height 0 (P1-10).
    async fn init_cursor_if_needed(&mut self, max_eligible: u32) -> Result<(), WalletError> {
        if self.checkpoint_loaded {
            return Ok(());
        }
        self.checkpoint_loaded = true;

        // If caller explicitly seeded a non-zero starting height, respect it.
        if self.last_reviewed_height > 0 {
            return Ok(());
        }

        // 1. Check durable checkpoint in monitor_events.
        let events = self
            .storage
            .find_monitor_events(&FindMonitorEventsArgs {
                partial: MonitorEventPartial {
                    id: None,
                    event: Some(REVIEW_PROVEN_TXS_EVENT.to_string()),
                    ..Default::default()
                },
                since: None,
                paged: Some(Paged {
                    limit: 5,
                    offset: 0,
                }),
            })
            .await?;

        let mut sorted = events;
        sorted.sort_by_key(|b| std::cmp::Reverse(b.id));
        for ev in sorted {
            if let Some(ref details) = ev.details {
                if let Ok(cp) = serde_json::from_str::<ReviewProvenTxsCheckpoint>(details) {
                    self.last_reviewed_height = cp.last_reviewed_height;
                    return Ok(());
                }
            }
        }

        // 2. No checkpoint yet — scan stored proven_txs in pages to find MIN(height).
        let mut min_height: Option<u32> = None;
        let page_limit = 500i64;
        let mut offset = 0i64;
        loop {
            let rows = self
                .storage
                .find_proven_txs(&FindProvenTxsArgs {
                    partial: ProvenTxPartial::default(),
                    since: None,
                    paged: Some(Paged {
                        limit: page_limit,
                        offset,
                    }),
                    no_raw_tx: true,
                    ..Default::default()
                })
                .await?;
            let count = rows.len();
            for ptx in rows {
                if ptx.height > 0 {
                    let h = ptx.height as u32;
                    min_height = Some(min_height.map_or(h, |cur| cur.min(h)));
                }
            }
            if (count as i64) < page_limit {
                break;
            }
            offset += count as i64;
        }

        match min_height {
            Some(min_h) => {
                self.last_reviewed_height = min_h.saturating_sub(1);
            }
            None => {
                // No proven_txs in storage — advance directly to max_eligible.
                self.last_reviewed_height = max_eligible;
            }
        }

        Ok(())
    }

    /// Persist `last_reviewed_height` checkpoint to `monitor_events`.
    async fn save_checkpoint(&self) -> Result<(), WalletError> {
        let cp = ReviewProvenTxsCheckpoint {
            last_reviewed_height: self.last_reviewed_height,
        };
        let now = chrono::Utc::now().naive_utc();
        let event = MonitorEvent {
            created_at: now,
            updated_at: now,
            id: 0,
            event: REVIEW_PROVEN_TXS_EVENT.to_string(),
            details: serde_json::to_string(&cp).ok(),
        };
        let inserted_id = self.storage.insert_monitor_event(&event).await?;
        let _ = self
            .storage
            .delete_monitor_events_before_id(REVIEW_PROVEN_TXS_EVENT, inserted_id)
            .await;
        Ok(())
    }
}

#[async_trait]
impl WalletMonitorTask for TaskReviewProvenTxs {
    fn storage_manager(&self) -> Option<&WalletStorageManager> {
        Some(&self.storage)
    }

    fn name(&self) -> &str {
        "ReviewProvenTxs"
    }

    async fn async_setup(&mut self) -> Result<(), WalletError> {
        if self.checkpoint_loaded || self.last_reviewed_height > 0 {
            return Ok(());
        }
        let events = self
            .storage
            .find_monitor_events(&FindMonitorEventsArgs {
                partial: MonitorEventPartial {
                    id: None,
                    event: Some(REVIEW_PROVEN_TXS_EVENT.to_string()),
                    ..Default::default()
                },
                since: None,
                paged: Some(Paged {
                    limit: 5,
                    offset: 0,
                }),
            })
            .await?;

        let mut sorted = events;
        sorted.sort_by_key(|b| std::cmp::Reverse(b.id));
        for ev in sorted {
            if let Some(ref details) = ev.details {
                if let Ok(cp) = serde_json::from_str::<ReviewProvenTxsCheckpoint>(details) {
                    self.last_reviewed_height = cp.last_reviewed_height;
                    self.checkpoint_loaded = true;
                    break;
                }
            }
        }
        Ok(())
    }

    fn trigger(&mut self, now_msecs: u64) -> bool {
        let interval = self.effective_trigger();
        interval > 0 && now_msecs > self.last_run_msecs + interval
    }

    async fn run_task(&mut self) -> Result<String, WalletError> {
        self.last_run_msecs = now_msecs();

        let tip = self.services.get_height().await?;
        let max_eligible = tip.saturating_sub(self.min_block_age);

        if max_eligible == 0 {
            self.use_quick_trigger = false;
            return Ok(format!(
                "tip={tip}, max_eligible={max_eligible}, nothing to review"
            ));
        }

        self.init_cursor_if_needed(max_eligible).await?;

        if self.last_reviewed_height >= max_eligible {
            self.use_quick_trigger = false;
            let _ = self.save_checkpoint().await;
            return Ok(format!(
                "tip={tip}, max_eligible={max_eligible}, nothing to review"
            ));
        }

        let start = self.last_reviewed_height + 1;
        let end = max_eligible.min(start + self.max_heights_per_run - 1);

        // Obtain chain tracker for merkle root validation.
        let chain_tracker = self.services.get_chain_tracker().await?;

        let mut reviewed_heights = 0u32;
        let mut mismatched_heights = 0u32;
        let mut affected_txs = 0u32;
        let mut reproved_txs = 0u32;
        let mut first_error_height: Option<u32> = None;
        let mut log = String::new();

        for height in start..=end {
            reviewed_heights += 1;

            // Find all proven txs stored at this height.
            let ptxs = self
                .storage
                .find_proven_txs(&FindProvenTxsArgs {
                    partial: ProvenTxPartial {
                        height: Some(height as i32),
                        ..Default::default()
                    },
                    since: None,
                    paged: None,
                    no_raw_tx: true,
                    ..Default::default()
                })
                .await?;

            if ptxs.is_empty() {
                continue;
            }

            // Check each proven tx's merkle root against the canonical chain.
            let mut height_has_mismatch = false;

            for ptx in &ptxs {
                // Distinguish "chain tracker says this root is wrong" (Ok(false))
                // from "chain tracker is unavailable" (Err). On transient Err,
                // do NOT count as a mismatch AND record `first_error_height` so
                // the cursor does NOT advance past this height (P1-10).
                let is_valid = match chain_tracker
                    .is_valid_root_for_height(&ptx.merkle_root, height)
                    .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(
                            txid = %ptx.txid,
                            height,
                            error = %e,
                            "TaskReviewProvenTxs: chain tracker error - holding cursor at height (not mismatch)"
                        );
                        first_error_height.get_or_insert(height);
                        continue;
                    }
                };

                if is_valid {
                    continue;
                }

                // Merkle root doesn't match canonical — reprove this tx.
                affected_txs += 1;
                if !height_has_mismatch {
                    mismatched_heights += 1;
                    height_has_mismatch = true;
                }

                let result = self.storage.reprove_proven(ptx, false).await?;
                if result.updated.is_some() {
                    reproved_txs += 1;
                    log += &format!("  reproved txid={} at height {height}\n", ptx.txid);
                } else if result.unavailable {
                    log += &format!("  unavailable txid={} at height {height}\n", ptx.txid);
                }
            }
        }

        // P1-10: Never advance `last_reviewed_height` past any height that hit a
        // transient ChainTracker error — hold the cursor just before the first
        // failed height so the next run retries it.
        if let Some(err_h) = first_error_height {
            let safe_watermark = err_h.saturating_sub(1);
            if safe_watermark > self.last_reviewed_height {
                self.last_reviewed_height = safe_watermark;
            }
            self.use_quick_trigger = true;
            log += &format!(
                "  held cursor at height {} due to transient ChainTracker error at height {err_h}\n",
                self.last_reviewed_height
            );
        } else {
            self.last_reviewed_height = end;
            self.use_quick_trigger = end < max_eligible;
        }

        let _ = self.save_checkpoint().await;

        Ok(format!(
            "tip={tip}, reviewed heights {start}..={end}: \
             {reviewed_heights} checked, {mismatched_heights} mismatched, \
             {affected_txs} affected, {reproved_txs} reproved\n{log}"
        ))
    }
}

#[cfg(test)]
mod tests {
    //! Behavioral tests for `TaskReviewProvenTxs`.
    //!
    //! Exercises merkle-root auditing against a scripted mock chain tracker.
    //! Covers the `mismatched_heights` counter fix from commit f0b7c12,
    //! PR review IMPORTANT #7 (chain-tracker outages not treated as mismatches),
    //! and P1-10 (durable checkpoints, MIN(height) bootstrap, and cursor holding).

    use super::*;
    use crate::error::WalletResult;
    use crate::services::traits::WalletServices;
    use crate::services::types::{
        BlockHeader, BsvExchangeRate, FiatExchangeRates, GetMerklePathResult, GetRawTxResult,
        GetScriptHashHistoryResult, GetStatusForTxidsResult, GetUtxoStatusOutputFormat,
        GetUtxoStatusResult, NLockTimeInput, PostBeefResult, ServicesCallHistory,
    };
    use crate::storage::sqlx_impl::SqliteStorage;
    use crate::storage::traits::provider::StorageProvider;
    use crate::storage::traits::wallet_provider::WalletStorageProvider;
    use crate::storage::StorageConfig;
    use crate::tables::ProvenTx;
    use crate::types::Chain;
    use async_trait::async_trait;
    use bsv::transaction::chain_tracker::ChainTracker;
    use bsv::transaction::error::TransactionError;
    use bsv::transaction::Beef;
    use chrono::Utc;
    use std::sync::Mutex;

    struct ScriptedTracker {
        all_valid: bool,
        all_error: bool,
        valid_roots: std::collections::HashSet<String>,
        call_count: Mutex<u32>,
    }

    #[async_trait]
    impl ChainTracker for ScriptedTracker {
        async fn is_valid_root_for_height(
            &self,
            root: &str,
            _height: u32,
        ) -> Result<bool, TransactionError> {
            *self.call_count.lock().unwrap() += 1;
            if self.all_error {
                return Err(TransactionError::InvalidFormat("outage".to_string()));
            }
            if self.all_valid {
                return Ok(true);
            }
            Ok(self.valid_roots.contains(root))
        }
    }

    struct MockServices {
        height: u32,
        tracker: Mutex<Option<Box<dyn ChainTracker>>>,
    }

    #[async_trait]
    impl WalletServices for MockServices {
        fn chain(&self) -> Chain {
            Chain::Test
        }
        async fn get_chain_tracker(&self) -> WalletResult<Box<dyn ChainTracker>> {
            self.tracker.lock().unwrap().take().ok_or_else(|| {
                WalletError::NotImplemented(
                    "tracker already taken — test expected only one call".into(),
                )
            })
        }
        async fn get_merkle_path(&self, _txid: &str, _use_next: bool) -> GetMerklePathResult {
            GetMerklePathResult::default()
        }
        async fn get_raw_tx(&self, _txid: &str, _use_next: bool) -> GetRawTxResult {
            GetRawTxResult::default()
        }
        async fn post_beef(&self, _beef: &[u8], _txids: &[String]) -> Vec<PostBeefResult> {
            vec![]
        }
        async fn get_utxo_status(
            &self,
            _output: &str,
            _output_format: Option<GetUtxoStatusOutputFormat>,
            _outpoint: Option<&str>,
            _use_next: bool,
        ) -> GetUtxoStatusResult {
            GetUtxoStatusResult {
                name: "mock".into(),
                status: "error".into(),
                error: Some("mock".into()),
                is_utxo: None,
                details: vec![],
            }
        }
        async fn get_status_for_txids(
            &self,
            _txids: &[String],
            _use_next: bool,
        ) -> GetStatusForTxidsResult {
            GetStatusForTxidsResult {
                name: "mock".into(),
                status: "error".into(),
                error: Some("mock".into()),
                results: vec![],
            }
        }
        async fn get_script_hash_history(
            &self,
            _hash: &str,
            _use_next: bool,
        ) -> GetScriptHashHistoryResult {
            GetScriptHashHistoryResult {
                name: "mock".into(),
                status: "error".into(),
                error: Some("mock".into()),
                history: vec![],
            }
        }
        async fn hash_to_header(&self, _hash: &str) -> WalletResult<BlockHeader> {
            Err(WalletError::NotImplemented("mock".into()))
        }
        async fn get_header_for_height(&self, _height: u32) -> WalletResult<Vec<u8>> {
            Err(WalletError::NotImplemented("mock".into()))
        }
        async fn get_height(&self) -> WalletResult<u32> {
            Ok(self.height)
        }
        async fn n_lock_time_is_final(&self, _input: NLockTimeInput) -> WalletResult<bool> {
            Ok(true)
        }
        async fn get_bsv_exchange_rate(&self) -> WalletResult<BsvExchangeRate> {
            Err(WalletError::NotImplemented("mock".into()))
        }
        async fn get_fiat_exchange_rate(
            &self,
            _currency: &str,
            _base: Option<&str>,
        ) -> WalletResult<f64> {
            Ok(1.0)
        }
        async fn get_fiat_exchange_rates(
            &self,
            _target_currencies: &[String],
        ) -> WalletResult<FiatExchangeRates> {
            Err(WalletError::NotImplemented("mock".into()))
        }
        fn get_services_call_history(&self, _reset: bool) -> ServicesCallHistory {
            ServicesCallHistory { services: vec![] }
        }
        async fn get_beef_for_txid(&self, _txid: &str) -> WalletResult<Beef> {
            Err(WalletError::NotImplemented("mock".into()))
        }
        fn hash_output_script(&self, _script: &[u8]) -> String {
            String::new()
        }
        async fn is_utxo(
            &self,
            _locking_script: &[u8],
            _txid: &str,
            _vout: u32,
        ) -> WalletResult<bool> {
            Ok(false)
        }
    }

    async fn make_manager_and_storage() -> (Arc<WalletStorageManager>, Arc<SqliteStorage>) {
        let cfg = StorageConfig {
            url: "sqlite::memory:".to_string(),
            ..Default::default()
        };
        let storage = SqliteStorage::new_sqlite(cfg, Chain::Test).await.unwrap();
        StorageProvider::migrate_database(&storage).await.unwrap();
        let storage = Arc::new(storage);
        let provider: Arc<dyn WalletStorageProvider> = storage.clone();
        let mgr = Arc::new(WalletStorageManager::new(
            "02aabbcc".to_string(),
            Some(provider),
            vec![],
        ));
        mgr.make_available().await.unwrap();
        (mgr, storage)
    }

    async fn insert_proven_tx(
        storage: &SqliteStorage,
        txid: &str,
        height: i32,
        merkle_root: &str,
    ) -> i64 {
        use crate::storage::traits::reader_writer::StorageReaderWriter;
        let now = Utc::now().naive_utc();
        let ptx = ProvenTx {
            created_at: now,
            updated_at: now,
            proven_tx_id: 0,
            txid: txid.to_string(),
            height,
            index: 0,
            merkle_path: vec![1, 2, 3],
            raw_tx: vec![4, 5, 6],
            block_hash: format!("blockhash_{txid}"),
            merkle_root: merkle_root.to_string(),
        };
        storage.insert_proven_tx(&ptx, None).await.unwrap()
    }

    #[tokio::test]
    async fn test_mismatched_heights_counted_per_height_not_per_tx() {
        let (mgr, storage) = make_manager_and_storage().await;

        insert_proven_tx(&storage, "tx_101_a", 101, "root_valid_a").await;
        insert_proven_tx(&storage, "tx_101_b", 101, "root_bad_b").await;
        insert_proven_tx(&storage, "tx_102_a", 102, "root_bad_c").await;
        insert_proven_tx(&storage, "tx_102_b", 102, "root_bad_d").await;

        let mut valid = std::collections::HashSet::new();
        valid.insert("root_valid_a".to_string());
        let tracker = Box::new(ScriptedTracker {
            all_valid: false,
            all_error: false,
            valid_roots: valid,
            call_count: Mutex::new(0),
        });

        let services: Arc<dyn WalletServices> = Arc::new(MockServices {
            height: 300,
            tracker: Mutex::new(Some(tracker)),
        });
        mgr.set_services(services.clone()).await;

        let mut task = TaskReviewProvenTxs::new(mgr.clone(), services);
        task.last_reviewed_height = 100;
        task.max_heights_per_run = 2;

        let log = task.run_task().await.unwrap();

        assert!(
            log.contains("2 mismatched"),
            "mismatched_heights must be 2; log = {log}"
        );
        assert!(
            log.contains("3 affected"),
            "affected_txs must be 3; log = {log}"
        );
        assert!(
            !log.contains("4 mismatched") && !log.contains("0 mismatched"),
            "mismatched_heights must not equal total-tx-count or zero; log = {log}"
        );
    }

    #[tokio::test]
    async fn test_chain_tracker_outage_does_not_count_as_mismatch() {
        let (mgr, storage) = make_manager_and_storage().await;
        insert_proven_tx(&storage, "tx_a", 101, "some_root").await;
        insert_proven_tx(&storage, "tx_b", 101, "other_root").await;

        let tracker = Box::new(ScriptedTracker {
            all_valid: false,
            all_error: true,
            valid_roots: Default::default(),
            call_count: Mutex::new(0),
        });
        let services: Arc<dyn WalletServices> = Arc::new(MockServices {
            height: 300,
            tracker: Mutex::new(Some(tracker)),
        });
        mgr.set_services(services.clone()).await;

        let mut task = TaskReviewProvenTxs::new(mgr.clone(), services);
        task.last_reviewed_height = 100;
        task.max_heights_per_run = 1;

        let log = task.run_task().await.unwrap();
        assert!(
            log.contains("0 affected"),
            "chain-tracker outage must NOT mark any tx as affected; log = {log}"
        );
        assert_eq!(
            task.last_reviewed_height, 100,
            "P1-10: cursor must NOT advance past height 101 that errored"
        );
    }

    #[tokio::test]
    async fn test_all_roots_valid_produces_no_mismatches() {
        let (mgr, storage) = make_manager_and_storage().await;
        insert_proven_tx(&storage, "tx_a", 101, "root_a").await;
        insert_proven_tx(&storage, "tx_b", 101, "root_b").await;

        let tracker = Box::new(ScriptedTracker {
            all_valid: true,
            all_error: false,
            valid_roots: Default::default(),
            call_count: Mutex::new(0),
        });
        let services: Arc<dyn WalletServices> = Arc::new(MockServices {
            height: 300,
            tracker: Mutex::new(Some(tracker)),
        });
        mgr.set_services(services.clone()).await;

        let mut task = TaskReviewProvenTxs::new(mgr.clone(), services);
        task.last_reviewed_height = 100;
        task.max_heights_per_run = 1;

        let log = task.run_task().await.unwrap();
        assert!(log.contains("0 mismatched"), "log = {log}");
        assert!(log.contains("0 affected"), "log = {log}");
        assert_eq!(task.last_reviewed_height, 101);
    }

    #[tokio::test]
    async fn test_tip_below_min_block_age_is_noop() {
        let (mgr, _storage) = make_manager_and_storage().await;

        let tracker = Box::new(ScriptedTracker {
            all_valid: true,
            all_error: false,
            valid_roots: Default::default(),
            call_count: Mutex::new(0),
        });
        let services: Arc<dyn WalletServices> = Arc::new(MockServices {
            height: 50,
            tracker: Mutex::new(Some(tracker)),
        });
        mgr.set_services(services.clone()).await;

        let mut task = TaskReviewProvenTxs::new(mgr.clone(), services);
        let log = task.run_task().await.unwrap();
        assert!(
            log.contains("nothing to review"),
            "expected 'nothing to review' short-circuit; got: {log}"
        );
        assert_eq!(
            task.last_reviewed_height, 0,
            "must not advance when no heights are eligible"
        );
    }
}

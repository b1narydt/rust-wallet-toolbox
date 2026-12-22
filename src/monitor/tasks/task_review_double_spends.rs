//! TaskReviewDoubleSpends -- reviews double-spend flagged transactions and unfails false positives.
//!
//! Translated from wallet-toolbox/src/monitor/tasks/TaskReviewDoubleSpends.ts.
//!
//! Queries ProvenTxReqs with status "doubleSpend", batches status lookups into
//! 20-txid windows (PR #50), falls back to per-txid retries for missing rows,
//! marks on-chain txids as "unfail", holds the cursor on provider outages so
//! unverified rows are never skipped, and computes exact post-unfail offsets
//! even when young rows are skipped by `min_age_minutes` (P1-17).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use tracing::{error, warn};

use crate::error::WalletError;
use crate::monitor::helpers::now_msecs;
use crate::monitor::task_trait::WalletMonitorTask;
use crate::monitor::ONE_MINUTE;
use crate::services::traits::WalletServices;
use crate::services::types::StatusForTxidResult;
use crate::status::ProvenTxReqStatus;
use crate::storage::find_args::{
    FindMonitorEventsArgs, FindProvenTxReqsArgs, MonitorEventPartial, Paged, ProvenTxReqPartial,
};
use crate::storage::manager::WalletStorageManager;
use crate::tables::MonitorEvent;

/// Maximum txids per `get_status_for_txids` provider request (WhatsOnChain limit).
const STATUS_TXID_CHUNK_SIZE: usize = 20;

/// Absorb provider status rows into `status_by_txid`, strictly scoped to
/// `requested_txids` with first-wins semantics (PR #50).
fn absorb_status_rows(
    status_by_txid: &mut HashMap<String, StatusForTxidResult>,
    rows: Vec<StatusForTxidResult>,
    requested_txids: &HashSet<String>,
    provider_name: &str,
) {
    for row in rows {
        if !requested_txids.contains(&row.txid) {
            warn!(
                provider_name = %provider_name,
                txid = %row.txid,
                "ignoring unsolicited status row for unrequested txid"
            );
            continue;
        }
        status_by_txid.entry(row.txid.clone()).or_insert(row);
    }
}

/// Reviews ProvenTxReqs flagged as double-spends and unfails false positives.
///
/// For each eligible req with status `DoubleSpend`, calls `get_status_for_txids`
/// in 20-txid batches to re-verify. If the txid is found on-chain (status != "unknown"),
/// sets the req status to `Unfail` so the normal unfail pipeline retries proof acquisition.
///
/// Progress is checkpointed to the `monitor_events` table so that interrupted runs
/// resume from the last verified position. Provider outages freeze the cursor before
/// the first unverified row so no double-spend req is silently skipped.
pub struct TaskReviewDoubleSpends {
    storage: Arc<WalletStorageManager>,
    services: Arc<dyn WalletServices>,
    trigger_msecs: u64,
    trigger_quick_msecs: u64,
    last_run_msecs: u64,
    review_limit: i64,
    /// Minimum age in minutes before a doubleSpend req is eligible for review.
    /// Matches TS `minAgeMinutes` (default 60).
    min_age_minutes: u64,
    /// When true, use the quick trigger interval (last batch was full).
    use_quick_trigger: bool,
}

/// Checkpoint persisted to monitor_events for resume-on-restart.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewDoubleSpendCheckpoint {
    pub resume_offset: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_proven_tx_req_id: Option<i64>,
    pub review_limit: i64,
    pub min_age_minutes: u64,
    pub reviewed: u64,
    pub unfails: u64,
}

impl TaskReviewDoubleSpends {
    /// Create a new double-spend review task.
    pub fn new(storage: Arc<WalletStorageManager>, services: Arc<dyn WalletServices>) -> Self {
        Self {
            storage,
            services,
            trigger_msecs: 12 * ONE_MINUTE,
            trigger_quick_msecs: ONE_MINUTE,
            last_run_msecs: 0,
            review_limit: 100,
            min_age_minutes: 60,
            use_quick_trigger: false,
        }
    }

    /// Override `review_limit` (useful for tests).
    pub fn with_review_limit(mut self, review_limit: i64) -> Self {
        self.review_limit = review_limit.max(1);
        self
    }

    /// Current effective trigger interval based on whether the last batch was full.
    fn effective_trigger(&self) -> u64 {
        if self.use_quick_trigger {
            self.trigger_quick_msecs
        } else {
            self.trigger_msecs
        }
    }

    /// Retrieve the last checkpoint from monitor_events, if any.
    async fn get_last_checkpoint(&self) -> Result<Option<(i64, Option<i64>)>, WalletError> {
        let events = self
            .storage
            .find_monitor_events(&FindMonitorEventsArgs {
                partial: MonitorEventPartial {
                    id: None,
                    event: Some("ReviewDoubleSpends".to_string()),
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

        for event in &sorted {
            if let Some(ref details) = event.details {
                if let Ok(cp) = serde_json::from_str::<ReviewDoubleSpendCheckpoint>(details) {
                    return Ok(Some((cp.resume_offset, cp.expected_proven_tx_req_id)));
                }
            }
        }
        Ok(None)
    }

    /// Delete old checkpoint events, keeping only the most recent.
    async fn purge_old_checkpoints(&self) -> Result<(), WalletError> {
        let events = self
            .storage
            .find_monitor_events(&FindMonitorEventsArgs {
                partial: MonitorEventPartial {
                    id: None,
                    event: Some("ReviewDoubleSpends".to_string()),
                    ..Default::default()
                },
                since: None,
                paged: None,
            })
            .await?;

        if events.len() <= 1 {
            return Ok(());
        }

        let max_id = events.iter().map(|e| e.id).max().unwrap_or(0);
        self.storage
            .delete_monitor_events_before_id("ReviewDoubleSpends", max_id)
            .await?;
        Ok(())
    }

    /// Save a checkpoint to monitor_events.
    async fn save_checkpoint(&self, cp: &ReviewDoubleSpendCheckpoint) -> Result<(), WalletError> {
        let now = chrono::Utc::now().naive_utc();
        let details = serde_json::to_string(cp).ok();
        let event = MonitorEvent {
            created_at: now,
            updated_at: now,
            id: 0,
            event: "ReviewDoubleSpends".to_string(),
            details,
        };
        self.storage.insert_monitor_event(&event).await?;
        Ok(())
    }
}

#[async_trait]
impl WalletMonitorTask for TaskReviewDoubleSpends {
    fn storage_manager(&self) -> Option<&WalletStorageManager> {
        Some(&self.storage)
    }

    fn name(&self) -> &str {
        "ReviewDoubleSpends"
    }

    fn trigger(&mut self, now_msecs: u64) -> bool {
        let interval = self.effective_trigger();
        interval > 0 && now_msecs > self.last_run_msecs + interval
    }

    async fn run_task(&mut self) -> Result<String, WalletError> {
        self.last_run_msecs = now_msecs();

        // Age cutoff: only review reqs updated more than min_age_minutes ago.
        let age_cutoff =
            chrono::Utc::now().naive_utc() - chrono::Duration::minutes(self.min_age_minutes as i64);

        // Resume from last checkpoint if available.
        let checkpoint = self.get_last_checkpoint().await?;
        let mut offset: i64 = 0;

        if let Some((resume_offset, expected_id)) = checkpoint {
            if let Some(expected) = expected_id {
                let verify = self
                    .storage
                    .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                        partial: ProvenTxReqPartial::default(),
                        since: None,
                        paged: Some(Paged {
                            limit: 1,
                            offset: resume_offset,
                        }),
                        statuses: Some(vec![ProvenTxReqStatus::DoubleSpend]),
                    })
                    .await?;

                if verify
                    .first()
                    .is_none_or(|r| r.proven_tx_req_id != expected)
                {
                    // Dataset changed — restart from beginning.
                    offset = 0;
                } else {
                    offset = resume_offset + 1;
                }
            } else {
                offset = resume_offset;
            }
        }

        let all_reqs = self
            .storage
            .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial::default(),
                since: None,
                paged: Some(Paged {
                    limit: self.review_limit,
                    offset,
                }),
                statuses: Some(vec![ProvenTxReqStatus::DoubleSpend]),
            })
            .await?;

        // Track original positions of eligible rows inside `all_reqs` so that young rows
        // (which remain in the `DoubleSpend` status set!) are accurately accounted for in
        // `resume_offset` (P1-17 fix for PR #50 age-filtered cursor drift).
        let mut eligible_indices: Vec<usize> = Vec::new();
        for (idx, r) in all_reqs.iter().enumerate() {
            if r.updated_at <= age_cutoff {
                eligible_indices.push(idx);
            }
        }

        if eligible_indices.is_empty() {
            self.use_quick_trigger = false;
            // Clean up stale checkpoint events, keeping only the most recent.
            self.purge_old_checkpoints().await?;
            return Ok(String::new());
        }

        // Switch to quick trigger if the page was full (more work to do).
        self.use_quick_trigger = all_reqs.len() as i64 >= self.review_limit;

        let mut unfailed = 0u64;
        let mut still_unknown = 0u64;
        let mut lookup_failures = 0u64;

        // Track per-original-index outcome so we can compute exact post-unfail offset
        // AND interleave DB writes with chunk fetches (PR #50).
        // `all_idx` cursor walks `all_reqs` in exact DB order.
        let mut retained_total: i64 = 0;
        let mut next_all_idx: usize = 0;
        let mut hit_lookup_failure = false;
        let mut cursor_offset: Option<i64> = None;
        let mut cursor_id: Option<i64> = None;

        for window_indices in eligible_indices.chunks(STATUS_TXID_CHUNK_SIZE) {
            let mut txids = Vec::new();
            let mut requested_txids = HashSet::new();
            for &idx in window_indices {
                let req = &all_reqs[idx];
                if requested_txids.insert(req.txid.clone()) {
                    txids.push(req.txid.clone());
                }
            }

            let mut status_by_txid = HashMap::new();
            let result = self.services.get_status_for_txids(&txids, false).await;
            if result.status != "success" {
                warn!(
                    provider_name = %result.name,
                    error = ?result.error,
                    txid_count = txids.len(),
                    "batch status lookup failed; any returned rows were still consumed and per-txid retry follows"
                );
            }
            absorb_status_rows(
                &mut status_by_txid,
                result.results,
                &requested_txids,
                &result.name,
            );

            let retry_missing = txids.len() > 1;

            for &idx in window_indices {
                // Account for any young (skipped) rows preceding this eligible row:
                // they remain in the `DoubleSpend` table and occupy offset slots!
                while next_all_idx < idx {
                    retained_total += 1;
                    next_all_idx += 1;
                }
                next_all_idx = idx + 1;

                let req = &all_reqs[idx];

                if retry_missing && !status_by_txid.contains_key(&req.txid) {
                    let retry_res = self
                        .services
                        .get_status_for_txids(std::slice::from_ref(&req.txid), false)
                        .await;
                    let single_set = HashSet::from([req.txid.clone()]);
                    absorb_status_rows(
                        &mut status_by_txid,
                        retry_res.results,
                        &single_set,
                        &retry_res.name,
                    );
                }

                match status_by_txid.get(&req.txid) {
                    Some(row) if row.status != "unknown" => {
                        // Found on-chain -> mark for unfail (leaves DoubleSpend status set).
                        let update = ProvenTxReqPartial {
                            status: Some(ProvenTxReqStatus::Unfail),
                            ..Default::default()
                        };
                        self.storage
                            .update_proven_tx_req(req.proven_tx_req_id, &update)
                            .await?;
                        unfailed += 1;
                    }
                    Some(_) => {
                        // Verified unknown -> stays DoubleSpend.
                        still_unknown += 1;
                        retained_total += 1;
                        if !hit_lookup_failure {
                            cursor_offset = Some(offset + retained_total - 1);
                            cursor_id = Some(req.proven_tx_req_id);
                        }
                    }
                    None => {
                        // P1-17: Provider failed to answer -> stays DoubleSpend AND freeze
                        // cursor before this unverified row so the next run retries it!
                        lookup_failures += 1;
                        retained_total += 1;
                        hit_lookup_failure = true;
                        error!(
                            txid = %req.txid,
                            proven_tx_req_id = req.proven_tx_req_id,
                            "provider failed to answer for txid; holding review cursor so next run retries"
                        );
                    }
                }
            }
        }

        // Persist checkpoint ONLY when we have safe forward progress:
        // - If a lookup failure occurred before ANY verified unknown row, hold the
        //   previous checkpoint (do not advance past the unverified outage window).
        // - If all eligible rows were verified (no outage), save exact post-unfail offset
        //   or reset to 0 if all eligible rows were unfailed.
        if !hit_lookup_failure || cursor_id.is_some() {
            let cp = ReviewDoubleSpendCheckpoint {
                resume_offset: cursor_offset.unwrap_or(0),
                expected_proven_tx_req_id: cursor_id,
                review_limit: self.review_limit,
                min_age_minutes: self.min_age_minutes,
                reviewed: eligible_indices.len() as u64,
                unfails: unfailed,
            };
            self.save_checkpoint(&cp).await?;
        }

        if hit_lookup_failure {
            // Retry sooner after a transient provider outage.
            self.use_quick_trigger = true;
        }

        Ok(format!(
            "reviewed {} double-spend reqs (offset {}): {} unfailed, {} still unknown, {} lookup failures",
            eligible_indices.len(),
            offset,
            unfailed,
            still_unknown,
            lookup_failures
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::WalletResult;
    use crate::services::traits::WalletServices;
    use crate::services::types::{
        BlockHeader, BsvExchangeRate, FiatExchangeRates, GetMerklePathResult, GetRawTxResult,
        GetScriptHashHistoryResult, GetStatusForTxidsResult, GetUtxoStatusOutputFormat,
        GetUtxoStatusResult, NLockTimeInput, PostBeefResult, ServicesCallHistory,
        StatusForTxidResult,
    };
    use crate::status::ProvenTxReqStatus;
    use crate::storage::find_args::{FindMonitorEventsArgs, MonitorEventPartial};
    use crate::storage::sqlx_impl::SqliteStorage;
    use crate::storage::traits::provider::StorageProvider;
    use crate::storage::traits::wallet_provider::WalletStorageProvider;
    use crate::storage::StorageConfig;
    use crate::tables::ProvenTxReq;
    use crate::types::Chain;
    use async_trait::async_trait;
    use bsv::transaction::Beef;
    use chrono::{Duration, Utc};
    use std::sync::Mutex;

    struct ScriptedStatusServices {
        outage: bool,
        responses: std::collections::HashMap<String, String>,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl ScriptedStatusServices {
        fn success(
            responses: std::collections::HashMap<String, String>,
        ) -> Arc<dyn WalletServices> {
            Arc::new(Self {
                outage: false,
                responses,
                calls: Mutex::new(Vec::new()),
            })
        }

        fn outage() -> Arc<dyn WalletServices> {
            Arc::new(Self {
                outage: true,
                responses: Default::default(),
                calls: Mutex::new(Vec::new()),
            })
        }
    }

    #[async_trait]
    impl WalletServices for ScriptedStatusServices {
        fn chain(&self) -> Chain {
            Chain::Test
        }
        async fn get_chain_tracker(
            &self,
        ) -> WalletResult<Box<dyn bsv::transaction::chain_tracker::ChainTracker>> {
            Err(WalletError::NotImplemented("mock".into()))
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
            txids: &[String],
            _use_next: bool,
        ) -> GetStatusForTxidsResult {
            self.calls.lock().unwrap().push(txids.to_vec());
            if self.outage {
                return GetStatusForTxidsResult {
                    name: "mock".into(),
                    status: "error".into(),
                    error: Some("service outage".into()),
                    results: vec![],
                };
            }
            let results = txids
                .iter()
                .map(|t| {
                    let status = self
                        .responses
                        .get(t)
                        .cloned()
                        .unwrap_or_else(|| "unknown".to_string());
                    StatusForTxidResult {
                        txid: t.clone(),
                        depth: None,
                        status,
                    }
                })
                .collect();
            GetStatusForTxidsResult {
                name: "mock".into(),
                status: "success".into(),
                error: None,
                results,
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
            Ok(0)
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

    async fn insert_req(
        storage: &SqliteStorage,
        txid: &str,
        updated_at: chrono::NaiveDateTime,
        status: ProvenTxReqStatus,
    ) -> i64 {
        use crate::storage::traits::reader_writer::StorageReaderWriter;
        let req = ProvenTxReq {
            created_at: updated_at,
            updated_at,
            proven_tx_req_id: 0,
            proven_tx_id: None,
            status,
            attempts: 0,
            notified: false,
            txid: txid.to_string(),
            batch: None,
            history: "{}".to_string(),
            notify: "{}".to_string(),
            raw_tx: vec![],
            input_beef: None,
        };
        storage.insert_proven_tx_req(&req, None).await.unwrap()
    }

    #[tokio::test]
    async fn test_purge_old_checkpoints_keeps_only_most_recent() {
        let (mgr, _storage) = make_manager_and_storage().await;
        let now = Utc::now().naive_utc();
        for i in 0..3 {
            let ev = MonitorEvent {
                created_at: now,
                updated_at: now,
                id: 0,
                event: "ReviewDoubleSpends".to_string(),
                details: Some(format!("{{\"resumeOffset\":{i}}}")),
            };
            mgr.insert_monitor_event(&ev).await.unwrap();
        }
        let other = MonitorEvent {
            created_at: now,
            updated_at: now,
            id: 0,
            event: "OtherEvent".to_string(),
            details: None,
        };
        mgr.insert_monitor_event(&other).await.unwrap();

        let task = TaskReviewDoubleSpends::new(
            mgr.clone(),
            ScriptedStatusServices::success(Default::default()),
        );
        task.purge_old_checkpoints().await.unwrap();

        let remaining = mgr
            .find_monitor_events(&FindMonitorEventsArgs {
                partial: MonitorEventPartial {
                    id: None,
                    event: Some("ReviewDoubleSpends".to_string()),
                    ..Default::default()
                },
                since: None,
                paged: None,
            })
            .await
            .unwrap();
        assert_eq!(remaining.len(), 1);
    }

    #[tokio::test]
    async fn test_age_filter_only_processes_old_enough_reqs() {
        let (mgr, storage) = make_manager_and_storage().await;
        let now = Utc::now().naive_utc();
        let young_id = insert_req(
            &storage,
            "young_txid",
            now - Duration::minutes(10),
            ProvenTxReqStatus::DoubleSpend,
        )
        .await;
        let old_id = insert_req(
            &storage,
            "old_txid",
            now - Duration::minutes(120),
            ProvenTxReqStatus::DoubleSpend,
        )
        .await;

        let mut resp = std::collections::HashMap::new();
        resp.insert("young_txid".to_string(), "mined".to_string());
        resp.insert("old_txid".to_string(), "mined".to_string());

        let svc = ScriptedStatusServices::success(resp);
        let mut task = TaskReviewDoubleSpends::new(mgr.clone(), svc);
        task.run_task().await.unwrap();

        let young = mgr
            .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    proven_tx_req_id: Some(young_id),
                    ..Default::default()
                },
                since: None,
                paged: None,
                statuses: None,
            })
            .await
            .unwrap();
        let old = mgr
            .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    proven_tx_req_id: Some(old_id),
                    ..Default::default()
                },
                since: None,
                paged: None,
                statuses: None,
            })
            .await
            .unwrap();

        assert_eq!(young[0].status, ProvenTxReqStatus::DoubleSpend);
        assert_eq!(old[0].status, ProvenTxReqStatus::Unfail);
    }

    #[tokio::test]
    async fn test_service_outage_does_not_terminalize_and_holds_cursor() {
        let (mgr, storage) = make_manager_and_storage().await;
        let old = Utc::now().naive_utc() - Duration::minutes(120);
        let id = insert_req(&storage, "txid_outage", old, ProvenTxReqStatus::DoubleSpend).await;

        let mut task = TaskReviewDoubleSpends::new(mgr.clone(), ScriptedStatusServices::outage());
        let log = task.run_task().await.unwrap();
        assert!(log.contains("1 lookup failures"), "log={log}");

        let reqs = mgr
            .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    proven_tx_req_id: Some(id),
                    ..Default::default()
                },
                since: None,
                paged: None,
                statuses: None,
            })
            .await
            .unwrap();
        assert_eq!(reqs[0].status, ProvenTxReqStatus::DoubleSpend);

        // P1-17: No forward checkpoint should have been written on pure outage!
        let events = mgr
            .find_monitor_events(&FindMonitorEventsArgs {
                partial: MonitorEventPartial {
                    id: None,
                    event: Some("ReviewDoubleSpends".to_string()),
                    ..Default::default()
                },
                since: None,
                paged: None,
            })
            .await
            .unwrap();
        assert!(
            events.is_empty(),
            "cursor must not advance past unverified outage rows"
        );
    }

    #[tokio::test]
    async fn test_checkpoint_persisted_after_run() {
        let (mgr, storage) = make_manager_and_storage().await;
        let old = Utc::now().naive_utc() - Duration::minutes(120);
        insert_req(&storage, "a_tx", old, ProvenTxReqStatus::DoubleSpend).await;
        insert_req(&storage, "b_tx", old, ProvenTxReqStatus::DoubleSpend).await;

        let mut task = TaskReviewDoubleSpends::new(
            mgr.clone(),
            ScriptedStatusServices::success(Default::default()),
        );
        task.run_task().await.unwrap();

        let events = mgr
            .find_monitor_events(&FindMonitorEventsArgs {
                partial: MonitorEventPartial {
                    id: None,
                    event: Some("ReviewDoubleSpends".to_string()),
                    ..Default::default()
                },
                since: None,
                paged: None,
            })
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        let details = events[0].details.as_ref().expect("checkpoint has details");
        let cp: ReviewDoubleSpendCheckpoint = serde_json::from_str(details).unwrap();
        assert_eq!(cp.reviewed, 2);
        assert_eq!(cp.unfails, 0);
    }

    #[test]
    fn test_checkpoint_serialization() {
        let cp = ReviewDoubleSpendCheckpoint {
            resume_offset: 42,
            expected_proven_tx_req_id: Some(123),
            review_limit: 100,
            min_age_minutes: 60,
            reviewed: 10,
            unfails: 3,
        };
        let json = serde_json::to_string(&cp).unwrap();
        let parsed: ReviewDoubleSpendCheckpoint = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.resume_offset, 42);
        assert_eq!(parsed.expected_proven_tx_req_id, Some(123));
        assert_eq!(parsed.reviewed, 10);
        assert_eq!(parsed.unfails, 3);
    }
}

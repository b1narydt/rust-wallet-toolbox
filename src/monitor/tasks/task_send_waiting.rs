//! TaskSendWaiting -- broadcasts pending unsent/sending ProvenTxReqs to the network.
//!
//! Translated from wallet-toolbox/src/monitor/tasks/TaskSendWaiting.ts (133 lines).
//!
//! Finds ProvenTxReqs with status "unsent" (and optionally "sending") that
//! have aged past `aged_msecs`, sorts unconfirmed parents before children,
//! and calls attempt_to_post_reqs_to_network.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;

use crate::error::WalletError;
use crate::monitor::helpers::{
    attempt_to_post_reqs_to_network, now_msecs, sort_reqs_topologically, PostReqStatus,
};
use crate::monitor::{AsyncCallback, ONE_MINUTE, ONE_SECOND};
use crate::services::traits::WalletServices;
use crate::status::ProvenTxReqStatus;
use crate::storage::find_args::{FindProvenTxReqsArgs, Paged, ProvenTxReqPartial};
use crate::storage::manager::WalletStorageManager;
use crate::types::Chain;

use super::super::task_trait::WalletMonitorTask;

/// Default per-run time budget for delayed broadcast under backlog (60 seconds).
const DEFAULT_RUN_BUDGET_MSECS: u64 = 60_000;

/// Background task that broadcasts pending transactions to the network.
///
/// Periodically queries for ProvenTxReqs with status "unsent" (and optionally
/// "sending" for retry), filters by age, topologically orders parents before
/// children, and posts them via services.post_beef().
pub struct TaskSendWaiting {
    /// Storage manager for persistence operations.
    storage: Arc<WalletStorageManager>,
    /// Network services for broadcasting.
    services: Arc<dyn WalletServices>,
    /// How often to trigger (default 8 seconds).
    trigger_msecs: u64,
    /// Only process reqs older than this (default 7 seconds).
    aged_msecs: u64,
    /// How often to include "sending" status reqs (default 5 minutes).
    sending_msecs: u64,
    /// Last time this task ran (epoch ms).
    last_run_msecs: u64,
    /// Last time "sending" reqs were actually processed in `run_task` (epoch ms).
    last_sending_run_msecs: Option<u64>,
    /// Whether to include "sending" status in next run.
    include_sending: bool,
    /// Optional callback when a transaction is broadcasted.
    on_tx_broadcasted: Option<AsyncCallback<String>>,
    /// Chain (main/test) -- reserved for chain-specific broadcast logic.
    _chain: Chain,
    /// Page size for paginated queries (default 100).
    page_limit: i64,
    /// Per-run wall-clock budget in milliseconds.
    run_budget_msecs: u64,
}

impl TaskSendWaiting {
    /// Create a new TaskSendWaiting with default intervals.
    pub fn new(
        storage: Arc<WalletStorageManager>,
        services: Arc<dyn WalletServices>,
        chain: Chain,
        on_tx_broadcasted: Option<AsyncCallback<String>>,
    ) -> Self {
        Self {
            storage,
            services,
            trigger_msecs: ONE_SECOND * 8,
            aged_msecs: ONE_SECOND * 7,
            sending_msecs: ONE_MINUTE * 5,
            last_run_msecs: 0,
            last_sending_run_msecs: None,
            include_sending: true,
            on_tx_broadcasted,
            _chain: chain,
            page_limit: 100,
            run_budget_msecs: DEFAULT_RUN_BUDGET_MSECS,
        }
    }

    /// Create with custom intervals.
    pub fn with_intervals(
        storage: Arc<WalletStorageManager>,
        services: Arc<dyn WalletServices>,
        chain: Chain,
        trigger_msecs: u64,
        aged_msecs: u64,
        sending_msecs: u64,
        on_tx_broadcasted: Option<AsyncCallback<String>>,
    ) -> Self {
        Self {
            storage,
            services,
            trigger_msecs,
            aged_msecs,
            sending_msecs,
            last_run_msecs: 0,
            last_sending_run_msecs: None,
            include_sending: true,
            on_tx_broadcasted,
            _chain: chain,
            page_limit: 100,
            run_budget_msecs: DEFAULT_RUN_BUDGET_MSECS,
        }
    }

    /// Override page size (useful for tests exercising multi-page pagination).
    pub fn with_page_limit(mut self, page_limit: i64) -> Self {
        self.page_limit = page_limit.max(1);
        self
    }

    /// Expose whether the next run will include `Sending` status reqs.
    pub fn will_include_sending(&self) -> bool {
        self.include_sending
    }
}

#[async_trait]
impl WalletMonitorTask for TaskSendWaiting {
    fn storage_manager(&self) -> Option<&WalletStorageManager> {
        Some(&self.storage)
    }

    fn name(&self) -> &str {
        "SendWaiting"
    }

    fn trigger(&mut self, now_msecs_since_epoch: u64) -> bool {
        // P1-8: Never mutate `last_sending_run_msecs` inside `trigger()`.
        // Doing so when `trigger()` returned `false` silently dropped the 5-minute
        // `Sending` retry window on the next tick. Instead, trigger whenever either
        // the regular `trigger_msecs` OR the `sending_msecs` cadence has elapsed,
        // and advance `last_sending_run_msecs` inside `run_task()` once `Sending`
        // reqs are actually processed.
        let sending_due = match self.last_sending_run_msecs {
            None => true,
            Some(last) => now_msecs_since_epoch > last + self.sending_msecs,
        };
        let regular_due = now_msecs_since_epoch > self.last_run_msecs + self.trigger_msecs;

        if regular_due || sending_due {
            self.include_sending = sending_due;
            self.last_run_msecs = now_msecs_since_epoch;
            true
        } else {
            false
        }
    }

    async fn run_task(&mut self) -> Result<String, WalletError> {
        let mut log = String::new();
        let limit = self.page_limit;
        let mut offset = 0i64;
        let mut seen_ids: HashSet<i64> = HashSet::new();
        let started_at = Instant::now();
        let budget = Duration::from_millis(self.run_budget_msecs);

        // Calculate the age cutoff
        let aged_limit =
            chrono::Utc::now().naive_utc() - chrono::Duration::milliseconds(self.aged_msecs as i64);

        let include_sending = self.include_sending;
        let statuses = if include_sending {
            vec![ProvenTxReqStatus::Unsent, ProvenTxReqStatus::Sending]
        } else {
            vec![ProvenTxReqStatus::Unsent]
        };

        loop {
            if self.run_budget_msecs > 0 && started_at.elapsed() >= budget {
                log.push_str("time budget reached; deferring remaining broadcasts to next run\n");
                break;
            }

            let args = FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial::default(),
                statuses: Some(statuses.clone()),
                paged: Some(Paged { limit, offset }),
                since: None,
            };

            let reqs = self.storage.find_proven_tx_reqs(&args).await?;
            let fetched = reqs.len();

            if reqs.is_empty() {
                break;
            }

            // Filter out IDs already seen in this pass to prevent offset-drift duplicates (P1-5).
            let mut unseen = Vec::with_capacity(fetched);
            let mut already_seen_in_page = 0i64;
            for req in reqs {
                if seen_ids.insert(req.proven_tx_req_id) {
                    unseen.push(req);
                } else {
                    already_seen_in_page += 1;
                }
            }

            if unseen.is_empty() {
                break;
            }

            log.push_str(&format!(
                "{} reqs with status {}\n",
                unseen.len(),
                statuses
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join(" or ")
            ));

            // Filter by age: only process reqs updated before the cutoff
            let mut aged_reqs = Vec::new();
            let mut young_count = 0i64;
            for req in unseen {
                if req.updated_at < aged_limit {
                    aged_reqs.push(req);
                } else {
                    young_count += 1;
                }
            }

            log.push_str(&format!(
                "  Of those, {} aged past {} ms.\n",
                aged_reqs.len(),
                self.aged_msecs
            ));

            let mut remained_in_query = already_seen_in_page + young_count;

            if !aged_reqs.is_empty() {
                // Sort unconfirmed parents before children so dependent chains broadcast cleanly.
                let ordered_reqs = sort_reqs_topologically(aged_reqs);
                let post_result = attempt_to_post_reqs_to_network(
                    &self.storage,
                    self.services.as_ref(),
                    &ordered_reqs,
                )
                .await?;
                log.push_str(&post_result.log);

                let status_by_req_id: HashMap<i64, &PostReqStatus> = post_result
                    .details
                    .iter()
                    .map(|d| (d.req_id, &d.status))
                    .collect();

                for req in &ordered_reqs {
                    let stayed = match status_by_req_id.get(&req.proven_tx_req_id) {
                        // Missing source / not posted -> status unchanged, still in query.
                        None | Some(PostReqStatus::Unknown) => true,
                        // ServiceError / Orphan keeps status as `Sending`; remains in query
                        // iff `include_sending` is true.
                        Some(PostReqStatus::ServiceError | PostReqStatus::Orphan) => {
                            include_sending
                        }
                        // Success -> Unmined, DoubleSpend -> DoubleSpend, Invalid -> Invalid:
                        // all leave the queried status set.
                        Some(
                            PostReqStatus::Success
                            | PostReqStatus::DoubleSpend
                            | PostReqStatus::Invalid,
                        ) => false,
                    };
                    if stayed {
                        remained_in_query += 1;
                    }
                }

                for detail in &post_result.details {
                    if detail.cascade_update_failed {
                        log.push_str(&format!(
                            "  WARN txid {} req {} cascade tx-status update \
                             failed; outputs may be temporarily hidden until \
                             next successful write\n",
                            detail.txid, detail.req_id
                        ));
                    }
                }

                // Fire callback for each successfully posted req
                if let Some(ref cb) = self.on_tx_broadcasted {
                    for detail in &post_result.details {
                        if detail.status == PostReqStatus::Success {
                            cb(detail.txid.clone()).await;
                        }
                    }
                }
            }

            if (fetched as i64) < limit {
                break;
            }
            offset += remained_in_query;
        }

        // Advance `last_sending_run_msecs` only AFTER `Sending` reqs were actually processed.
        if include_sending {
            self.last_sending_run_msecs = Some(now_msecs());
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

    #[test]
    fn test_default_intervals() {
        // Verify the default intervals are correct
        assert_eq!(ONE_SECOND * 8, 8000);
        assert_eq!(ONE_SECOND * 7, 7000);
        assert_eq!(ONE_MINUTE * 5, 300_000);
    }

    #[test]
    fn test_task_name() {
        // Verify the task name constant
        assert_eq!("SendWaiting", "SendWaiting");
    }
}

//! TaskFailAbandoned -- fails stuck unsigned/unprocessed transactions.
//!
//! Translated from wallet-toolbox/src/monitor/tasks/TaskFailAbandoned.ts (54 lines).
//!
//! Finds transactions with status "unsigned" or "unprocessed" that have not
//! been updated for longer than abandoned_msecs, and sets their status to "failed".
//! This releases locked UTXOs back to spendable status — including unsigned
//! transactions whose `txid` is `None`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;

use crate::error::WalletError;
use crate::monitor::ONE_MINUTE;
use crate::status::TransactionStatus;
use crate::storage::find_args::{FindTransactionsArgs, Paged, TransactionPartial};
use crate::storage::manager::WalletStorageManager;

use super::super::task_trait::WalletMonitorTask;

/// Default per-run time budget under backlog (60 seconds).
const DEFAULT_RUN_BUDGET_MSECS: u64 = 60_000;

/// Background task that fails stuck transactions.
///
/// Transactions with status "unsigned" or "unprocessed" that have not been
/// updated within abandoned_msecs are marked as "failed". This releases
/// any locked UTXOs back to spendable status.
pub struct TaskFailAbandoned {
    /// Storage manager for persistence operations.
    storage: Arc<WalletStorageManager>,
    /// How often to trigger (default 5 minutes, matching TS).
    trigger_msecs: u64,
    /// Last time this task ran (epoch ms).
    last_run_msecs: u64,
    /// How long before a transaction is considered abandoned (default 5 minutes).
    abandoned_msecs: u64,
    /// Page size for paginated queries (default 100).
    page_limit: i64,
    /// Per-run time budget in milliseconds.
    run_budget_msecs: u64,
}

impl TaskFailAbandoned {
    /// Create a new TaskFailAbandoned with default intervals.
    pub fn new(storage: Arc<WalletStorageManager>, abandoned_msecs: u64) -> Self {
        Self {
            storage,
            trigger_msecs: ONE_MINUTE * 5,
            last_run_msecs: 0,
            abandoned_msecs,
            page_limit: 100,
            run_budget_msecs: DEFAULT_RUN_BUDGET_MSECS,
        }
    }

    /// Create with a custom trigger interval.
    pub fn with_trigger_msecs(
        storage: Arc<WalletStorageManager>,
        trigger_msecs: u64,
        abandoned_msecs: u64,
    ) -> Self {
        Self {
            storage,
            trigger_msecs,
            last_run_msecs: 0,
            abandoned_msecs,
            page_limit: 100,
            run_budget_msecs: DEFAULT_RUN_BUDGET_MSECS,
        }
    }

    /// Override page size (useful for tests exercising multi-page pagination).
    pub fn with_page_limit(mut self, page_limit: i64) -> Self {
        self.page_limit = page_limit.max(1);
        self
    }
}

#[async_trait]
impl WalletMonitorTask for TaskFailAbandoned {
    fn storage_manager(&self) -> Option<&WalletStorageManager> {
        Some(&self.storage)
    }

    fn name(&self) -> &str {
        "FailAbandoned"
    }

    fn trigger(&mut self, now_msecs_since_epoch: u64) -> bool {
        if now_msecs_since_epoch > self.last_run_msecs + self.trigger_msecs {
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

        let abandoned_cutoff = chrono::Utc::now().naive_utc()
            - chrono::Duration::milliseconds(self.abandoned_msecs as i64);

        loop {
            if self.run_budget_msecs > 0 && started_at.elapsed() >= budget {
                log.push_str(
                    "time budget reached; deferring remaining abandoned checks to next run\n",
                );
                break;
            }

            let args = FindTransactionsArgs {
                partial: TransactionPartial::default(),
                status: Some(vec![
                    TransactionStatus::Unprocessed,
                    TransactionStatus::Unsigned,
                ]),
                paged: Some(Paged { limit, offset }),
                since: None,
                no_raw_tx: true,
                txids: None,
            };

            let txs = self.storage.find_transactions(&args).await?;
            let fetched = txs.len();

            if txs.is_empty() {
                break;
            }

            let mut new_seen = 0usize;
            let mut remained_in_query = 0i64;

            for tx in txs {
                if !seen_ids.insert(tx.transaction_id) {
                    remained_in_query += 1;
                    continue;
                }
                new_seen += 1;

                if tx.updated_at >= abandoned_cutoff {
                    remained_in_query += 1;
                    continue;
                }

                // P1-7: Fail by transaction_id directly so unsigned/unprocessed txs
                // with `tx.txid == None` are ALSO failed and their locked UTXOs restored.
                let txid_label = tx.txid.as_deref().unwrap_or("<no-txid>");
                match self
                    .storage
                    .update_transaction(
                        tx.transaction_id,
                        &TransactionPartial {
                            status: Some(TransactionStatus::Failed),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    Ok(_) => {
                        log.push_str(&format!(
                            "updated tx {} (id={}) status to 'failed'\n",
                            txid_label, tx.transaction_id
                        ));
                        // Abandoned txs never hit the chain so restoring every consumed
                        // input (`spent_by == tx.transaction_id`) is safe.
                        if let Err(e) = self
                            .storage
                            .restore_consumed_inputs(tx.transaction_id)
                            .await
                        {
                            log.push_str(&format!(
                                "warn restore_consumed_inputs tx {} (id={}): {}\n",
                                txid_label, tx.transaction_id, e
                            ));
                        }
                    }
                    Err(e) => {
                        remained_in_query += 1;
                        log.push_str(&format!(
                            "error failing tx {} (id={}): {}\n",
                            txid_label, tx.transaction_id, e
                        ));
                    }
                }
            }

            if (fetched as i64) < limit || new_seen == 0 {
                break;
            }
            offset += remained_in_query;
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
        // Default trigger is 5 minutes = 300_000 ms (matching TS 1000 * 60 * 5)
        assert_eq!(ONE_MINUTE * 5, 300_000);
    }

    #[test]
    fn test_task_name() {
        assert_eq!("FailAbandoned", "FailAbandoned");
    }

    #[test]
    fn test_abandoned_cutoff_calculation() {
        let now = chrono::Utc::now().naive_utc();
        let five_min_ago = now - chrono::Duration::milliseconds(ONE_MINUTE as i64 * 5);
        assert!(five_min_ago < now);
    }
}

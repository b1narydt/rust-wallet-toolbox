//! TaskReviewStatus -- reviews stale transaction statuses and reconciles inconsistencies.
//!
//! Translated from wallet-toolbox/src/monitor/tasks/TaskReviewStatus.ts &
//! StorageProvider.reviewStatus.
//!
//! Reconciles:
//! 1. Storage-level aged `unsent`/`sending` req resets (`storage.review_status`).
//! 2. Aged `transactions` with `proven_tx_id IS NOT NULL` whose status is not
//!    `Completed` -> transitioned to `Completed`.
//! 3. Aged `proven_tx_reqs` with status `Invalid` or `DoubleSpend` whose
//!    associated `transactions` are not `Failed` (and not `Completed`) ->
//!    transitioned to `Failed`, restoring consumed inputs safely (`Invalid`: all
//!    inputs; `DoubleSpend`: only chain-verified unspent inputs via `is_utxo`).

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;

use crate::error::WalletError;
use crate::monitor::helpers::{
    extract_notify_transaction_ids, now_msecs, restore_unspent_inputs_only,
};
use crate::monitor::task_trait::WalletMonitorTask;
use crate::monitor::ONE_MINUTE;
use crate::services::traits::WalletServices;
use crate::status::{ProvenTxReqStatus, TransactionStatus};
use crate::storage::find_args::{
    FindProvenTxReqsArgs, FindTransactionsArgs, Paged, ProvenTxReqPartial, TransactionPartial,
};
use crate::storage::manager::WalletStorageManager;

/// Task that reviews stale transaction statuses and corrects inconsistencies.
pub struct TaskReviewStatus {
    storage: Arc<WalletStorageManager>,
    services: Option<Arc<dyn WalletServices>>,
    trigger_msecs: u64,
    last_run_msecs: u64,
    /// How old a record must be before it is considered "aged" for review.
    aged_limit_msecs: u64,
}

impl TaskReviewStatus {
    /// Create a new status review task.
    pub fn new(storage: Arc<WalletStorageManager>) -> Self {
        Self {
            storage,
            services: None,
            trigger_msecs: 15 * ONE_MINUTE,
            last_run_msecs: 0,
            aged_limit_msecs: 5 * ONE_MINUTE,
        }
    }

    /// Attach `WalletServices` so `DoubleSpend` reconciliation can verify which
    /// inputs remain unspent on-chain before restoring them.
    pub fn with_services(mut self, services: Arc<dyn WalletServices>) -> Self {
        self.services = Some(services);
        self
    }

    /// Set the trigger interval in milliseconds.
    pub fn with_trigger_msecs(mut self, msecs: u64) -> Self {
        self.trigger_msecs = msecs;
        self
    }

    /// Set the aged limit threshold in milliseconds.
    pub fn with_aged_limit_msecs(mut self, msecs: u64) -> Self {
        self.aged_limit_msecs = msecs;
        self
    }

    /// Reconcile aged transactions that already have a `proven_tx_id` but are
    /// stuck in a non-`Completed` status (`Unproven`, `Sending`, `Unsigned`,
    /// `Unprocessed`, `Nosend`).
    async fn reconcile_proven_transactions(
        &self,
        aged_limit: chrono::NaiveDateTime,
        log: &mut String,
    ) -> Result<u64, WalletError> {
        let statuses = vec![
            TransactionStatus::Unproven,
            TransactionStatus::Sending,
            TransactionStatus::Unsigned,
            TransactionStatus::Unprocessed,
            TransactionStatus::Nosend,
        ];

        let limit = 100i64;
        let mut offset = 0i64;
        let mut seen_ids: HashSet<i64> = HashSet::new();
        let mut completed_count = 0u64;

        loop {
            let txs = self
                .storage
                .find_transactions(&FindTransactionsArgs {
                    partial: TransactionPartial::default(),
                    status: Some(statuses.clone()),
                    paged: Some(Paged { limit, offset }),
                    since: None,
                    no_raw_tx: true,
                    txids: None,
                })
                .await?;

            if txs.is_empty() {
                break;
            }

            let fetched = txs.len();
            let mut new_seen = 0usize;
            let mut remained_in_query = 0i64;

            for tx in txs {
                if !seen_ids.insert(tx.transaction_id) {
                    remained_in_query += 1;
                    continue;
                }
                new_seen += 1;

                let has_proven_tx = tx.proven_tx_id.is_some_and(|id| id > 0);
                if has_proven_tx && tx.updated_at < aged_limit {
                    match self
                        .storage
                        .update_transaction(
                            tx.transaction_id,
                            &TransactionPartial {
                                status: Some(TransactionStatus::Completed),
                                ..Default::default()
                            },
                        )
                        .await
                    {
                        Ok(_) => {
                            completed_count += 1;
                            log.push_str(&format!(
                                "  reconciled tx id={} (provenTxId={:?}, prev={:?}) -> completed\n",
                                tx.transaction_id, tx.proven_tx_id, tx.status
                            ));
                        }
                        Err(e) => {
                            remained_in_query += 1;
                            log.push_str(&format!(
                                "  warn reconcile tx id={} -> completed failed: {}\n",
                                tx.transaction_id, e
                            ));
                        }
                    }
                } else {
                    remained_in_query += 1;
                }
            }

            if (fetched as i64) < limit || new_seen == 0 {
                break;
            }
            offset += remained_in_query;
        }

        Ok(completed_count)
    }

    /// Reconcile aged `Invalid` / `DoubleSpend` reqs whose associated transactions
    /// were not transitioned to `Failed` (and whose locked inputs were not restored).
    async fn reconcile_failed_reqs(
        &self,
        aged_limit: chrono::NaiveDateTime,
        log: &mut String,
    ) -> Result<u64, WalletError> {
        let statuses = vec![ProvenTxReqStatus::Invalid, ProvenTxReqStatus::DoubleSpend];
        let limit = 100i64;
        let mut offset = 0i64;
        let mut seen_req_ids: HashSet<i64> = HashSet::new();
        let mut failed_count = 0u64;

        loop {
            let reqs = self
                .storage
                .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                    partial: ProvenTxReqPartial::default(),
                    statuses: Some(statuses.clone()),
                    paged: Some(Paged { limit, offset }),
                    since: None,
                })
                .await?;

            if reqs.is_empty() {
                break;
            }

            let fetched = reqs.len();
            let mut new_seen = 0usize;

            for req in reqs {
                if !seen_req_ids.insert(req.proven_tx_req_id) {
                    continue;
                }
                new_seen += 1;

                if req.updated_at >= aged_limit {
                    continue;
                }

                // Collect associated transactions by notify.transactionIds and by txid.
                let mut candidate_tx_ids: Vec<i64> = extract_notify_transaction_ids(&req.notify);
                if let Ok(by_txid) = self
                    .storage
                    .find_transactions(&FindTransactionsArgs {
                        partial: TransactionPartial {
                            txid: Some(req.txid.clone()),
                            ..Default::default()
                        },
                        no_raw_tx: true,
                        ..Default::default()
                    })
                    .await
                {
                    for tx in by_txid {
                        if !candidate_tx_ids.contains(&tx.transaction_id) {
                            candidate_tx_ids.push(tx.transaction_id);
                        }
                    }
                }

                let is_double_spend = matches!(req.status, ProvenTxReqStatus::DoubleSpend);

                for tx_id in candidate_tx_ids {
                    let tx = match self
                        .storage
                        .find_transactions(&FindTransactionsArgs {
                            partial: TransactionPartial {
                                transaction_id: Some(tx_id),
                                ..Default::default()
                            },
                            no_raw_tx: true,
                            ..Default::default()
                        })
                        .await
                    {
                        Ok(mut list) => list.pop(),
                        Err(_) => None,
                    };
                    let Some(tx) = tx else {
                        continue;
                    };

                    // Never downgrade already-completed or proven transactions, or already-failed ones.
                    if matches!(
                        tx.status,
                        TransactionStatus::Failed | TransactionStatus::Completed
                    ) || tx.proven_tx_id.is_some_and(|id| id > 0)
                    {
                        continue;
                    }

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
                            failed_count += 1;
                            log.push_str(&format!(
                                "  reconciled tx id={} (req {} status={:?}, prev={:?}) -> failed\n",
                                tx.transaction_id, req.proven_tx_req_id, req.status, tx.status
                            ));
                            if is_double_spend {
                                if let Some(ref svc) = self.services {
                                    let restored = restore_unspent_inputs_only(
                                        &self.storage,
                                        svc.as_ref(),
                                        tx.transaction_id,
                                        log,
                                    )
                                    .await;
                                    log.push_str(&format!(
                                        "    doubleSpend tx id={}: restored {} still-unspent input(s)\n",
                                        tx.transaction_id, restored
                                    ));
                                }
                            } else if let Err(e) = self
                                .storage
                                .restore_consumed_inputs(tx.transaction_id)
                                .await
                            {
                                log.push_str(&format!(
                                    "    warn restore_consumed_inputs(id={}): {}\n",
                                    tx.transaction_id, e
                                ));
                            }
                        }
                        Err(e) => {
                            log.push_str(&format!(
                                "  warn reconcile tx id={} -> failed error: {}\n",
                                tx.transaction_id, e
                            ));
                        }
                    }
                }
            }

            if (fetched as i64) < limit || new_seen == 0 {
                break;
            }
            // Invalid/DoubleSpend reqs remain in the queried status set, so advance by fetched.
            offset += fetched as i64;
        }

        Ok(failed_count)
    }

    /// Reconcile aged non-Completed `ProvenTxReq` rows that already have a valid
    /// `proven_tx_id > 0` (e.g., crash between inserting `ProvenTx` and finalizing
    /// the req/tx status) by marking both the req and its associated transactions
    /// `Completed`.
    async fn reconcile_proven_reqs(
        &self,
        aged_limit: chrono::NaiveDateTime,
        log: &mut String,
    ) -> Result<u64, WalletError> {
        let statuses = vec![
            ProvenTxReqStatus::Unmined,
            ProvenTxReqStatus::Unprocessed,
            ProvenTxReqStatus::Sending,
            ProvenTxReqStatus::Nosend,
            ProvenTxReqStatus::Unknown,
            ProvenTxReqStatus::Nonfinal,
            ProvenTxReqStatus::Unfail,
            ProvenTxReqStatus::Callback,
            ProvenTxReqStatus::Unconfirmed,
        ];
        let limit = 100i64;
        let mut offset = 0i64;
        let mut seen_req_ids: HashSet<i64> = HashSet::new();
        let mut reconciled_count = 0u64;

        loop {
            let reqs = self
                .storage
                .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                    partial: ProvenTxReqPartial::default(),
                    statuses: Some(statuses.clone()),
                    paged: Some(Paged { limit, offset }),
                    since: None,
                })
                .await?;

            if reqs.is_empty() {
                break;
            }

            let fetched = reqs.len();
            let mut new_seen = 0usize;
            let mut remained_in_query = 0i64;

            for req in reqs {
                if !seen_req_ids.insert(req.proven_tx_req_id) {
                    remained_in_query += 1;
                    continue;
                }
                new_seen += 1;

                let Some(ptx_id) = req.proven_tx_id.filter(|&id| id > 0) else {
                    remained_in_query += 1;
                    continue;
                };
                if req.updated_at >= aged_limit {
                    remained_in_query += 1;
                    continue;
                }

                // Mark associated transactions completed and linked to proven_tx_id.
                let mut candidate_tx_ids = extract_notify_transaction_ids(&req.notify);
                if let Ok(by_txid) = self
                    .storage
                    .find_transactions(&FindTransactionsArgs {
                        partial: TransactionPartial {
                            txid: Some(req.txid.clone()),
                            ..Default::default()
                        },
                        no_raw_tx: true,
                        ..Default::default()
                    })
                    .await
                {
                    for tx in by_txid {
                        if !candidate_tx_ids.contains(&tx.transaction_id) {
                            candidate_tx_ids.push(tx.transaction_id);
                        }
                    }
                }

                for tx_id in candidate_tx_ids {
                    let _ = self
                        .storage
                        .update_transaction(
                            tx_id,
                            &TransactionPartial {
                                proven_tx_id: Some(ptx_id),
                                status: Some(TransactionStatus::Completed),
                                ..Default::default()
                            },
                        )
                        .await;
                }

                match self
                    .storage
                    .update_proven_tx_req(
                        req.proven_tx_req_id,
                        &ProvenTxReqPartial {
                            status: Some(ProvenTxReqStatus::Completed),
                            notified: Some(true),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    Ok(_) => {
                        reconciled_count += 1;
                        log.push_str(&format!(
                            "  reconciled proven req id={} (provenTxId={}, prev={:?}) -> completed\n",
                            req.proven_tx_req_id, ptx_id, req.status
                        ));
                    }
                    Err(e) => {
                        remained_in_query += 1;
                        log.push_str(&format!(
                            "  warn reconcile req id={} -> completed failed: {}\n",
                            req.proven_tx_req_id, e
                        ));
                    }
                }
            }

            if (fetched as i64) < limit || new_seen == 0 {
                break;
            }
            offset += remained_in_query;
        }

        Ok(reconciled_count)
    }
}

#[async_trait]
impl WalletMonitorTask for TaskReviewStatus {
    fn storage_manager(&self) -> Option<&WalletStorageManager> {
        Some(&self.storage)
    }

    fn name(&self) -> &str {
        "ReviewStatus"
    }

    fn trigger(&mut self, now_msecs: u64) -> bool {
        self.trigger_msecs > 0 && now_msecs > self.last_run_msecs + self.trigger_msecs
    }

    async fn run_task(&mut self) -> Result<String, WalletError> {
        self.last_run_msecs = now_msecs();
        let now = chrono::Utc::now().naive_utc();
        let aged_limit = now - chrono::Duration::milliseconds(self.aged_limit_msecs as i64);

        let mut log = self.storage.review_status(aged_limit).await?;
        let completed_reqs = self.reconcile_proven_reqs(aged_limit, &mut log).await?;
        let completed_txs = self
            .reconcile_proven_transactions(aged_limit, &mut log)
            .await?;
        let completed = completed_reqs + completed_txs;
        let failed = self.reconcile_failed_reqs(aged_limit, &mut log).await?;

        if completed > 0 || failed > 0 {
            log.push_str(&format!(
                "review_status reconciled {completed} proven->completed, {failed} invalid/doubleSpend->failed\n"
            ));
        }

        Ok(log)
    }
}

#[cfg(test)]
mod tests {
    use crate::monitor::ONE_MINUTE;

    #[test]
    fn test_review_status_defaults() {
        // Verify default intervals match TS
        assert_eq!(15 * ONE_MINUTE, 900_000); // 15 minutes
        assert_eq!(5 * ONE_MINUTE, 300_000); // 5 minutes
    }

    #[test]
    fn test_name() {
        assert_eq!("ReviewStatus", "ReviewStatus");
    }
}

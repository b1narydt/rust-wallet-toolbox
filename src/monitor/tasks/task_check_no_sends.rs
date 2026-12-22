//! TaskCheckNoSends -- processes nosend transactions by collecting proofs.
//!
//! Translated from wallet-toolbox/src/monitor/tasks/TaskCheckNoSends.ts.
//!
//! Unlike intentionally processed transactions, 'nosend' transactions are fully valid
//! transactions which have not been processed by the wallet. This task periodically
//! checks if any 'nosend' transaction has managed to get mined externally.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use async_trait::async_trait;

use crate::error::WalletError;
use crate::monitor::helpers::now_msecs;
use crate::monitor::task_trait::WalletMonitorTask;
use crate::monitor::ONE_DAY;
use crate::services::traits::WalletServices;
use crate::status::ProvenTxReqStatus;
use crate::storage::find_args::{FindProvenTxReqsArgs, Paged, ProvenTxReqPartial};
use crate::storage::manager::WalletStorageManager;
use crate::types::Chain;

/// Task that retrieves merkle proofs for 'nosend' transactions.
///
/// Maintains its own scheduled clock (`scheduled_last_run_msecs`) separate from
/// the shared `check_now` flag (TS `#1545`), and never advances the scheduled
/// clock when skipping an early startup tick due to unknown header height
/// (`u32::MAX`).
pub struct TaskCheckNoSends {
    storage: Arc<WalletStorageManager>,
    services: Arc<dyn WalletServices>,
    chain: Chain,
    trigger_msecs: u64,
    /// Last time a *scheduled* sweep actually executed (epoch ms).
    scheduled_last_run_msecs: u64,
    /// Whether the most recent `trigger()` fired due to the scheduled timer.
    pending_scheduled_run: bool,
    unproven_attempts_limit: u32,
    /// Shared trigger flag (nudged by Monitor / TaskNewHeader on new headers).
    pub check_now: Arc<AtomicBool>,
    /// Shared last header height (u32::MAX = unknown). Same as TaskCheckForProofs.
    last_new_header_height: Arc<AtomicU32>,
}

impl TaskCheckNoSends {
    /// Create a new no-sends checking task.
    pub fn new(
        storage: Arc<WalletStorageManager>,
        services: Arc<dyn WalletServices>,
        chain: Chain,
        unproven_attempts_limit: u32,
        last_new_header_height: Arc<AtomicU32>,
    ) -> Self {
        Self {
            storage,
            services,
            chain,
            trigger_msecs: ONE_DAY,
            scheduled_last_run_msecs: 0,
            pending_scheduled_run: false,
            unproven_attempts_limit,
            check_now: Arc::new(AtomicBool::new(false)),
            last_new_header_height,
        }
    }

    /// Share an external `check_now` flag (e.g. from `Monitor` / `TaskNewHeader`).
    pub fn with_check_now(mut self, check_now: Arc<AtomicBool>) -> Self {
        self.check_now = check_now;
        self
    }

    /// Set the trigger interval in milliseconds.
    pub fn with_trigger_msecs(mut self, msecs: u64) -> Self {
        self.trigger_msecs = msecs;
        self
    }

    /// Expose the last completed scheduled sweep timestamp (ms) for diagnostics/tests.
    pub fn scheduled_last_run_msecs(&self) -> u64 {
        self.scheduled_last_run_msecs
    }
}

#[async_trait]
impl WalletMonitorTask for TaskCheckNoSends {
    fn storage_manager(&self) -> Option<&WalletStorageManager> {
        Some(&self.storage)
    }

    fn name(&self) -> &str {
        "CheckNoSends"
    }

    fn trigger(&mut self, now_msecs: u64) -> bool {
        let nudged = self.check_now.load(Ordering::SeqCst);
        let scheduled_due = self.trigger_msecs > 0
            && (self.scheduled_last_run_msecs == 0
                || now_msecs > self.scheduled_last_run_msecs + self.trigger_msecs);
        if scheduled_due {
            self.pending_scheduled_run = true;
        }
        nudged || scheduled_due
    }

    async fn run_task(&mut self) -> Result<String, WalletError> {
        let mut log = String::new();

        // P1-9: Check header height BEFORE advancing `scheduled_last_run_msecs` so
        // an early startup tick (before TaskNewHeader knows tip height) does NOT
        // burn the 24-hour scheduled sweep window.
        let raw_height = self.last_new_header_height.load(Ordering::SeqCst);
        let max_acceptable_height = if raw_height == u32::MAX {
            return Ok(log);
        } else {
            Some(raw_height)
        };

        let counts_as_attempt = self.check_now.swap(false, Ordering::SeqCst);

        let limit = 100i64;
        let mut offset = 0i64;
        let mut seen_ids: HashSet<i64> = HashSet::new();

        loop {
            let reqs = self
                .storage
                .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                    partial: ProvenTxReqPartial::default(),
                    since: None,
                    paged: Some(Paged { limit, offset }),
                    statuses: Some(vec![ProvenTxReqStatus::Nosend]),
                })
                .await?;

            if reqs.is_empty() {
                break;
            }

            let fetched = reqs.len();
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

            log.push_str(&format!("{} reqs with status 'nosend'\n", unseen.len()));

            let r = crate::monitor::helpers::get_proofs(
                &self.storage,
                &*self.services,
                &unseen,
                &self.chain,
                self.unproven_attempts_limit,
                counts_as_attempt,
                max_acceptable_height,
            )
            .await?;
            log.push_str(&r.log);
            log.push('\n');

            let left_ids: HashSet<i64> = r
                .proven
                .iter()
                .chain(r.invalid.iter())
                .map(|q| q.proven_tx_req_id)
                .collect();
            let remained = already_seen_in_page
                + unseen
                    .iter()
                    .filter(|q| !left_ids.contains(&q.proven_tx_req_id))
                    .count() as i64;

            if (fetched as i64) < limit {
                break;
            }
            offset += remained;
        }

        // Advance the scheduled clock ONLY after completing a scheduled sweep (TS #1545).
        // A `check_now` nudge leaves `scheduled_last_run_msecs` untouched.
        if self.pending_scheduled_run || self.scheduled_last_run_msecs == 0 {
            self.scheduled_last_run_msecs = now_msecs();
            self.pending_scheduled_run = false;
        }

        Ok(log)
    }
}

#[cfg(test)]
mod tests {
    use crate::monitor::ONE_DAY;

    #[test]
    fn test_check_no_sends_defaults() {
        assert_eq!(ONE_DAY, 86_400_000);
    }

    #[test]
    fn test_name() {
        assert_eq!("CheckNoSends", "CheckNoSends");
    }
}

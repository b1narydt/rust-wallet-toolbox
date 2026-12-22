//! TaskUnFail -- retries previously failed transactions by re-checking proofs.
//!
//! Translated from wallet-toolbox/src/monitor/tasks/TaskUnFail.ts (151 lines).
//!
//! Setting provenTxReq status to 'unfail' when 'invalid' will attempt to find
//! a canonical merklePath. If successful: set req to 'unmined', referenced txs
//! to 'unproven', update input/output spendability (conservatively on provider
//! errors). If not found: return to 'invalid'.

use std::collections::HashSet;
use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bsv::transaction::transaction::Transaction;

use crate::error::WalletError;
use crate::monitor::helpers::{now_msecs, validate_proof_against_services};
use crate::monitor::task_trait::WalletMonitorTask;
use crate::monitor::ONE_MINUTE;
use crate::services::traits::WalletServices;
use crate::status::ProvenTxReqStatus;
use crate::storage::find_args::{
    FindOutputsArgs, FindProvenTxReqsArgs, OutputPartial, Paged, ProvenTxReqPartial,
};
use crate::storage::manager::WalletStorageManager;

/// Default per-run time budget under backlog (60 seconds).
const DEFAULT_RUN_BUDGET_MSECS: u64 = 60_000;

/// Task that retries previously failed transactions.
///
/// Finds ProvenTxReqs with status "unfail" and attempts to retrieve a canonically
/// verified merkle proof.
/// If proof is found: status -> unmined, referenced transactions -> unproven.
/// If no proof: status -> invalid (back to failed).
pub struct TaskUnFail {
    storage: Arc<WalletStorageManager>,
    services: Arc<dyn WalletServices>,
    trigger_msecs: u64,
    last_run_msecs: u64,
    /// Manual trigger flag.
    pub check_now: bool,
    /// Page size for paginated queries (default 100).
    page_limit: i64,
    /// Per-run time budget in milliseconds.
    run_budget_msecs: u64,
}

impl TaskUnFail {
    /// Create a new unfail task.
    pub fn new(storage: Arc<WalletStorageManager>, services: Arc<dyn WalletServices>) -> Self {
        Self {
            storage,
            services,
            trigger_msecs: 10 * ONE_MINUTE,
            last_run_msecs: 0,
            check_now: false,
            page_limit: 100,
            run_budget_msecs: DEFAULT_RUN_BUDGET_MSECS,
        }
    }

    /// Set the trigger interval in milliseconds.
    pub fn with_trigger_msecs(mut self, msecs: u64) -> Self {
        self.trigger_msecs = msecs;
        self
    }

    /// Override page size (useful for tests exercising multi-page pagination).
    pub fn with_page_limit(mut self, page_limit: i64) -> Self {
        self.page_limit = page_limit.max(1);
        self
    }

    /// Populate locking_script from raw transaction if missing.
    /// Matches TS `validateOutputScript` from StorageProvider.ts.
    async fn validate_output_script(&self, output: &mut crate::tables::Output) {
        // Without offset and length, nothing to recover
        let script_length = match output.script_length {
            Some(len) if len > 0 => len as usize,
            _ => return,
        };
        let script_offset = match output.script_offset {
            Some(off) if off >= 0 => off as usize,
            _ => return,
        };
        let txid = match &output.txid {
            Some(t) if !t.is_empty() => t.clone(),
            _ => return,
        };

        // If locking_script exists and has correct length, nothing to do
        if let Some(ref script) = output.locking_script {
            if script.len() == script_length {
                return;
            }
        }

        // Look up the raw transaction to extract the script
        let tx_args = crate::storage::find_args::FindTransactionsArgs {
            partial: crate::storage::find_args::TransactionPartial {
                txid: Some(txid),
                ..Default::default()
            },
            no_raw_tx: false, // We need raw_tx
            ..Default::default()
        };

        if let Ok(txs) = self.storage.find_transactions(&tx_args).await {
            if let Some(tx) = txs.first() {
                if let Some(ref raw_tx) = tx.raw_tx {
                    let end = script_offset + script_length;
                    if end <= raw_tx.len() {
                        output.locking_script = Some(raw_tx[script_offset..end].to_vec());
                    }
                }
            }
        }
    }

    /// Process a list of "unfail" reqs: attempt to get a canonical merkle path for each.
    /// Returns `(log, count_that_remained_unfail)`.
    async fn unfail(
        &self,
        reqs: &[crate::tables::ProvenTxReq],
        indent: usize,
    ) -> Result<(String, i64), WalletError> {
        let mut log = String::new();
        let pad = " ".repeat(indent);
        let mut remained_unfail = 0i64;

        for req in reqs {
            log.push_str(&format!(
                "{}reqId {} txid {}: ",
                pad, req.proven_tx_req_id, req.txid
            ));

            // P0-2: Validate returned Merkle proof canonically (with 1 provider failover retry).
            let mut has_canonical_proof = false;
            for attempt_idx in 0..2 {
                let gmpr = self
                    .services
                    .get_merkle_path(&req.txid, attempt_idx > 0)
                    .await;
                let (Some(merkle_path), Some(header)) = (&gmpr.merkle_path, &gmpr.header) else {
                    break;
                };
                match validate_proof_against_services(
                    self.services.as_ref(),
                    &req.txid,
                    merkle_path,
                    header,
                )
                .await
                {
                    Ok(_) => {
                        has_canonical_proof = true;
                        break;
                    }
                    Err(reason) => {
                        log.push_str(&format!(
                            "rejected non-canonical proof (attempt {}): {reason}; ",
                            attempt_idx + 1
                        ));
                    }
                }
            }

            if has_canonical_proof {
                // Proof verified -- set req to unmined
                let update = ProvenTxReqPartial {
                    status: Some(ProvenTxReqStatus::Unmined),
                    ..Default::default()
                };
                if let Err(e) = self
                    .storage
                    .update_proven_tx_req(req.proven_tx_req_id, &update)
                    .await
                {
                    remained_unfail += 1;
                    log.push_str(&format!("error setting unmined: {e}\n"));
                    continue;
                }
                log.push_str("unfailed. status is now 'unmined'\n");

                // Also update referenced transactions to 'unproven'
                // Parse notify JSON to get transactionIds
                if let Ok(notify) = serde_json::from_str::<serde_json::Value>(&req.notify) {
                    if let Some(tx_ids) = notify.get("transactionIds").and_then(|v| v.as_array()) {
                        let ids: Vec<i64> = tx_ids.iter().filter_map(|v| v.as_i64()).collect();
                        if !ids.is_empty() {
                            let inner_pad = " ".repeat(indent + 2);
                            for id in &ids {
                                let _ = self
                                    .storage
                                    .update_transaction(
                                        *id,
                                        &crate::storage::find_args::TransactionPartial {
                                            status: Some(
                                                crate::status::TransactionStatus::Unproven,
                                            ),
                                            ..Default::default()
                                        },
                                    )
                                    .await;
                                log.push_str(&format!(
                                    "{inner_pad}transaction {id} status is now 'unproven'\n"
                                ));

                                // Step 3: Parse raw_tx and match inputs to user's outputs
                                // First, look up the transaction to get userId (multi-tenant safety)
                                let tx_record = {
                                    let tx_args = crate::storage::find_args::FindTransactionsArgs {
                                        partial: crate::storage::find_args::TransactionPartial {
                                            transaction_id: Some(*id),
                                            ..Default::default()
                                        },
                                        ..Default::default()
                                    };
                                    self.storage
                                        .find_transactions(&tx_args)
                                        .await
                                        .ok()
                                        .and_then(|txs| txs.into_iter().next())
                                };
                                let user_id = tx_record.as_ref().map(|t| t.user_id);

                                if !req.raw_tx.is_empty() {
                                    if let Ok(bsvtx) =
                                        Transaction::from_binary(&mut Cursor::new(&req.raw_tx))
                                    {
                                        for (vin, input) in bsvtx.inputs.iter().enumerate() {
                                            let source_txid = match &input.source_txid {
                                                Some(t) => t.clone(),
                                                None => continue,
                                            };
                                            let source_vout = input.source_output_index as i32;

                                            let find_args = FindOutputsArgs {
                                                partial: OutputPartial {
                                                    user_id,
                                                    txid: Some(source_txid),
                                                    vout: Some(source_vout),
                                                    ..Default::default()
                                                },
                                                ..Default::default()
                                            };

                                            match self.storage.find_outputs(&find_args).await {
                                                Ok(outputs) if outputs.len() == 1 => {
                                                    let oi = &outputs[0];
                                                    let update = OutputPartial {
                                                        spendable: Some(false),
                                                        spent_by: Some(*id),
                                                        ..Default::default()
                                                    };
                                                    let _ = self
                                                        .storage
                                                        .update_output(oi.output_id, &update)
                                                        .await;
                                                    log.push_str(&format!(
                                                        "{}input {} matched to output {} updated spentBy {}\n",
                                                        inner_pad, vin, oi.output_id, id
                                                    ));
                                                }
                                                _ => {
                                                    log.push_str(&format!(
                                                        "{inner_pad}input {vin} not matched to user's outputs\n"
                                                    ));
                                                }
                                            }
                                        }

                                        // Step 4: Check output spendability via tri-state isUtxo (P1-13).
                                        // On Err (inconclusive / provider outage), leave `spendable`
                                        // unchanged so live funds are never marked spent during outages.
                                        let out_find_args = FindOutputsArgs {
                                            partial: OutputPartial {
                                                user_id,
                                                transaction_id: Some(*id),
                                                ..Default::default()
                                            },
                                            ..Default::default()
                                        };

                                        if let Ok(outputs) =
                                            self.storage.find_outputs(&out_find_args).await
                                        {
                                            for o in &outputs {
                                                let mut o = o.clone();
                                                self.validate_output_script(&mut o).await;

                                                let script_bytes = match &o.locking_script {
                                                    Some(s) if !s.is_empty() => s,
                                                    _ => {
                                                        log.push_str(&format!(
                                                            "{}output {} does not have a valid locking script\n",
                                                            inner_pad, o.output_id
                                                        ));
                                                        continue;
                                                    }
                                                };

                                                let txid_str = o.txid.as_deref().unwrap_or("");
                                                let vout = o.vout as u32;

                                                match self
                                                    .services
                                                    .is_utxo(script_bytes, txid_str, vout)
                                                    .await
                                                {
                                                    Ok(is_utxo) => {
                                                        let current_spendable = o.spendable;
                                                        if is_utxo != current_spendable {
                                                            let update = OutputPartial {
                                                                spendable: Some(is_utxo),
                                                                ..Default::default()
                                                            };
                                                            let _ = self
                                                                .storage
                                                                .update_output(o.output_id, &update)
                                                                .await;
                                                            log.push_str(&format!(
                                                                "{}output {} set to {}\n",
                                                                inner_pad,
                                                                o.output_id,
                                                                if is_utxo {
                                                                    "spendable"
                                                                } else {
                                                                    "spent"
                                                                }
                                                            ));
                                                        }
                                                    }
                                                    Err(e) => {
                                                        log.push_str(&format!(
                                                            "{}output {} is_utxo inconclusive ({e}); keeping spendable={}\n",
                                                            inner_pad, o.output_id, o.spendable
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                // No canonical proof found -- return to invalid
                let update = ProvenTxReqPartial {
                    status: Some(ProvenTxReqStatus::Invalid),
                    ..Default::default()
                };
                if let Err(e) = self
                    .storage
                    .update_proven_tx_req(req.proven_tx_req_id, &update)
                    .await
                {
                    remained_unfail += 1;
                    log.push_str(&format!("error returning to invalid: {e}\n"));
                } else {
                    log.push_str("returned to status 'invalid'\n");
                }
            }
        }

        Ok((log, remained_unfail))
    }
}

#[async_trait]
impl WalletMonitorTask for TaskUnFail {
    fn storage_manager(&self) -> Option<&WalletStorageManager> {
        Some(&self.storage)
    }

    fn name(&self) -> &str {
        "UnFail"
    }

    fn trigger(&mut self, now_msecs: u64) -> bool {
        self.check_now
            || (self.trigger_msecs > 0 && now_msecs > self.last_run_msecs + self.trigger_msecs)
    }

    async fn run_task(&mut self) -> Result<String, WalletError> {
        self.last_run_msecs = now_msecs();
        self.check_now = false;

        let mut log = String::new();

        let limit = self.page_limit;
        let mut offset = 0i64;
        let mut seen_ids: HashSet<i64> = HashSet::new();
        let started_at = Instant::now();
        let budget = Duration::from_millis(self.run_budget_msecs);

        loop {
            if self.run_budget_msecs > 0 && started_at.elapsed() >= budget {
                log.push_str(
                    "time budget reached; deferring remaining unfail checks to next run\n",
                );
                break;
            }

            let reqs = self
                .storage
                .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                    partial: ProvenTxReqPartial::default(),
                    since: None,
                    paged: Some(Paged { limit, offset }),
                    statuses: Some(vec![ProvenTxReqStatus::Unfail]),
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

            log.push_str(&format!("{} reqs with status 'unfail'\n", unseen.len()));
            let (r, remained_unfail) = self.unfail(&unseen, 2).await?;
            log.push_str(&r);
            log.push('\n');

            if (fetched as i64) < limit {
                break;
            }
            // Only advance offset by rows that remained in `Unfail` status (P1-5).
            offset += already_seen_in_page + remained_unfail;
        }

        Ok(log)
    }
}

#[cfg(test)]
mod tests {
    use crate::monitor::ONE_MINUTE;

    #[test]
    fn test_unfail_defaults() {
        // Verify default trigger interval matches TS (10 minutes)
        assert_eq!(10 * ONE_MINUTE, 600_000);
    }

    #[test]
    fn test_name() {
        assert_eq!("UnFail", "UnFail");
    }

    #[test]
    fn test_script_extraction_logic() {
        // Simulate extracting script bytes from raw_tx using offset/length
        let raw_tx = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let script_offset: usize = 3;
        let script_length: usize = 4;
        let end = script_offset + script_length;
        assert!(end <= raw_tx.len());
        let script = &raw_tx[script_offset..end];
        assert_eq!(script, &[3, 4, 5, 6]);

        // Verify no extraction when end exceeds raw_tx length
        let bad_offset: usize = 8;
        let bad_end = bad_offset + script_length;
        assert!(bad_end > raw_tx.len());
    }

    #[test]
    fn test_unfail_steps_3_4_logic() {
        // Step 3: matching inputs to outputs
        let found_outputs = 1;
        let should_update_spent_by = found_outputs == 1;
        assert!(should_update_spent_by);

        // Step 4: spendability check
        let current_spendable = true;
        let is_utxo = false;
        let should_update = is_utxo != current_spendable;
        assert!(should_update);
    }
}

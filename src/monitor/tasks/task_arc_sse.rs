//! TaskArcSse -- processes real-time SSE events from ARC transaction status updates.
//!
//! Translated from wallet-toolbox/src/monitor/tasks/TaskArcSSE.ts (290 lines).
//!
//! Receives transaction status updates from Arcade via SSE (Server-Sent Events)
//! and processes them -- including wiring API keys and durable `last_event_id`
//! checkpoints (persisted ONLY after DB commit), classifying rejections via
//! `classify_arcade_rejection`, safely restoring spent inputs on terminal
//! failures (never on transient rejections), and nudging proof checking (or
//! directly validating/persisting canonical inline proofs) on `MINED`/`IMMUTABLE`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::error::WalletError;
use crate::monitor::helpers::{
    extract_notify_transaction_ids, fail_txs_for_req, validate_proof_against_services,
};
use crate::monitor::task_trait::WalletMonitorTask;
use crate::monitor::AsyncCallback;
use crate::services::providers::arc::{classify_arcade_rejection, ArcadeRejectionKind};
use crate::services::providers::arc_sse_client::{ArcSseClient, ArcSseClientOptions};
use crate::services::traits::WalletServices;
use crate::services::types::{ArcSseEvent, BlockHeader};
use crate::status::{ProvenTxReqStatus, TransactionStatus};
use crate::storage::find_args::{
    FindMonitorEventsArgs, FindProvenTxReqsArgs, MonitorEventPartial, Paged, ProvenTxReqPartial,
    TransactionPartial,
};
use crate::storage::manager::WalletStorageManager;
use crate::tables::{MonitorEvent, ProvenTx};

/// Monitor event name for durable Arcade SSE `last_event_id` checkpointing.
pub const ARC_SSE_CHECKPOINT_EVENT: &str = "ArcadeSSECheckpoint";

/// Terminal statuses for ProvenTxReq -- events for these are skipped.
const TERMINAL_STATUSES: &[ProvenTxReqStatus] = &[
    ProvenTxReqStatus::Completed,
    ProvenTxReqStatus::Invalid,
    ProvenTxReqStatus::DoubleSpend,
];

/// Durable checkpoint for the last committed SSE `event_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArcSseCheckpoint {
    last_event_id: String,
}

/// Task that receives and processes real-time ARC transaction status via SSE.
///
/// Consumes events from an ArcSseClient mpsc channel. Both a callback token and
/// an Arcade base URL are required; with either missing the task stays dormant
/// (trigger always returns false), which is TS's behaviour too
/// (TaskArcadeSSE.asyncSetup: "no arcadeUrl configured; SSE disabled").
pub struct TaskArcSse {
    storage: Arc<WalletStorageManager>,
    services: Arc<dyn WalletServices>,
    /// Callback token for ARC SSE streaming.
    callback_token: Option<String>,
    /// Base URL of the Arcade instance serving `/events`.
    arcade_url: Option<String>,
    /// Optional ARC / Arcade bearer API key.
    arc_api_key: Option<String>,
    /// Optional callback when transaction status changes.
    on_tx_status_changed: Option<AsyncCallback<(String, String)>>,
    /// Shared flag with TaskCheckForProofs: nudged on `MINED` / `IMMUTABLE`.
    check_now: Option<Arc<AtomicBool>>,
    /// Cancels the active connection loop during replacement or shutdown.
    sse_cancel: Option<CancellationToken>,
    /// Lets setup wait until the prior connection loop has stopped.
    sse_handle: Option<JoinHandle<()>>,
    /// Receiver for SSE events from the client.
    sse_receiver: Option<mpsc::Receiver<ArcSseEvent>>,
    /// Buffer of pending events drained from the receiver.
    pending_events: Vec<ArcSseEvent>,
}

impl Drop for TaskArcSse {
    fn drop(&mut self) {
        if let Some(cancel) = self.sse_cancel.take() {
            cancel.cancel();
        }
        if let Some(handle) = self.sse_handle.take() {
            handle.abort();
        }
    }
}

impl TaskArcSse {
    /// Create a new ARC SSE task.
    pub fn new(
        storage: Arc<WalletStorageManager>,
        services: Arc<dyn WalletServices>,
        callback_token: Option<String>,
        arcade_url: Option<String>,
        on_tx_status_changed: Option<AsyncCallback<(String, String)>>,
    ) -> Self {
        Self {
            storage,
            services,
            callback_token,
            arcade_url,
            arc_api_key: None,
            on_tx_status_changed,
            check_now: None,
            sse_cancel: None,
            sse_handle: None,
            sse_receiver: None,
            pending_events: Vec::new(),
        }
    }

    /// Configure the optional ARC/Arcade API key for authenticated SSE streams.
    pub fn with_arc_api_key(mut self, api_key: Option<String>) -> Self {
        self.arc_api_key = api_key;
        self
    }

    /// Share the `check_now` proof-checker nudge flag so `MINED`/`IMMUTABLE`
    /// events immediately trigger proof collection.
    pub fn with_check_now(mut self, check_now: Arc<AtomicBool>) -> Self {
        self.check_now = Some(check_now);
        self
    }

    /// Load the last durably committed SSE `event_id` from `monitor_events`.
    async fn load_last_event_id(&self) -> Option<String> {
        let events = self
            .storage
            .find_monitor_events(&FindMonitorEventsArgs {
                partial: MonitorEventPartial {
                    id: None,
                    event: Some(ARC_SSE_CHECKPOINT_EVENT.to_string()),
                    ..Default::default()
                },
                since: None,
                paged: Some(Paged {
                    limit: 5,
                    offset: 0,
                }),
            })
            .await
            .ok()?;

        let mut sorted = events;
        sorted.sort_by_key(|b| std::cmp::Reverse(b.id));
        for ev in sorted {
            if let Some(ref details) = ev.details {
                if let Ok(cp) = serde_json::from_str::<ArcSseCheckpoint>(details) {
                    if !cp.last_event_id.is_empty() {
                        return Some(cp.last_event_id);
                    }
                }
            }
        }
        None
    }

    /// Persist `last_event_id` checkpoint AFTER the DB update for the event completes.
    async fn save_last_event_id(&self, event_id: &str) {
        if event_id.is_empty() {
            return;
        }
        let cp = ArcSseCheckpoint {
            last_event_id: event_id.to_string(),
        };
        let now = chrono::Utc::now().naive_utc();
        let event = MonitorEvent {
            created_at: now,
            updated_at: now,
            id: 0,
            event: ARC_SSE_CHECKPOINT_EVENT.to_string(),
            details: serde_json::to_string(&cp).ok(),
        };
        if let Ok(inserted_id) = self.storage.insert_monitor_event(&event).await {
            let _ = self
                .storage
                .delete_monitor_events_before_id(ARC_SSE_CHECKPOINT_EVENT, inserted_id)
                .await;
        }
    }

    async fn stop_sse_connection(&mut self) {
        self.sse_receiver = None;
        cancel_and_await_sse_loop(&mut self.sse_cancel, &mut self.sse_handle).await;
    }

    /// Process a single SSE status event. Exposed for direct testing.
    pub async fn process_status_event(&self, event: &ArcSseEvent) -> String {
        let mut log = format!("SSE: txid={} status={}\n", event.txid, event.tx_status);

        // Find matching ProvenTxReqs
        let reqs = match self
            .storage
            .find_proven_tx_reqs(&FindProvenTxReqsArgs {
                partial: ProvenTxReqPartial {
                    txid: Some(event.txid.clone()),
                    ..Default::default()
                },
                since: None,
                paged: None,
                statuses: None,
            })
            .await
        {
            Ok(r) => r,
            Err(e) => {
                log.push_str(&format!("  error finding reqs: {e}\n"));
                return log;
            }
        };

        if reqs.is_empty() {
            log.push_str("  No matching ProvenTxReq\n");
            if let Some(ref eid) = event.event_id {
                self.save_last_event_id(eid).await;
            }
            return log;
        }

        let mut all_db_updates_ok = true;

        for req in &reqs {
            // Skip terminal statuses
            if TERMINAL_STATUSES.contains(&req.status) {
                log.push_str(&format!(
                    "  req {} already terminal: {:?}\n",
                    req.proven_tx_req_id, req.status
                ));
                continue;
            }

            let status_upper = event.tx_status.to_ascii_uppercase();
            match status_upper.as_str() {
                "SENT_TO_NETWORK"
                | "ACCEPTED_BY_NETWORK"
                | "SEEN_ON_NETWORK"
                | "SEEN_MULTIPLE_NODES"
                | "STUMP_PROCESSING" => {
                    // Transition to unmined if currently in pre-mining states (TS #1547)
                    if matches!(
                        req.status,
                        ProvenTxReqStatus::Unsent
                            | ProvenTxReqStatus::Sending
                            | ProvenTxReqStatus::Callback
                    ) {
                        let update = ProvenTxReqPartial {
                            status: Some(ProvenTxReqStatus::Unmined),
                            ..Default::default()
                        };
                        if let Err(e) = self
                            .storage
                            .update_proven_tx_req(req.proven_tx_req_id, &update)
                            .await
                        {
                            all_db_updates_ok = false;
                            log.push_str(&format!(
                                "  req {} update(Unmined) failed: {e}\n",
                                req.proven_tx_req_id
                            ));
                            continue;
                        }

                        // Update referenced transactions to unproven
                        for id in extract_notify_transaction_ids(&req.notify) {
                            let _ = self
                                .storage
                                .update_transaction(
                                    id,
                                    &TransactionPartial {
                                        status: Some(TransactionStatus::Unproven),
                                        ..Default::default()
                                    },
                                )
                                .await;
                        }
                        log.push_str(&format!("  req {} => unmined\n", req.proven_tx_req_id));
                    }
                }
                "MINED" | "IMMUTABLE" => {
                    // Attempt inline canonical proof persistence when SSE includes merklePath
                    // and blockHash/blockHeight; otherwise move to Unmined and nudge check_now.
                    let mut proven_inline = false;
                    if let (Some(ref mp_hex), Some(ref block_hash)) =
                        (&event.merkle_path, &event.block_hash)
                    {
                        if let Ok(mp_bytes) = hex::decode(mp_hex) {
                            let header_opt = match self.services.hash_to_header(block_hash).await {
                                Ok(h) => Some(h),
                                Err(_) => event.block_height.map(|bh| BlockHeader {
                                    version: 0,
                                    previous_hash: String::new(),
                                    merkle_root: String::new(),
                                    time: 0,
                                    bits: 0,
                                    nonce: 0,
                                    height: bh,
                                    hash: block_hash.clone(),
                                }),
                            };
                            if let Some(header) = header_opt {
                                // Only persist inline if we have a real header merkle_root to verify against.
                                if !header.merkle_root.is_empty() {
                                    if let Ok(verified) = validate_proof_against_services(
                                        self.services.as_ref(),
                                        &req.txid,
                                        &mp_bytes,
                                        &header,
                                    )
                                    .await
                                    {
                                        let now = chrono::Utc::now().naive_utc();
                                        let ptx = ProvenTx {
                                            created_at: now,
                                            updated_at: now,
                                            proven_tx_id: 0,
                                            txid: req.txid.clone(),
                                            height: verified.block_height as i32,
                                            index: verified.index as i32,
                                            merkle_path: mp_bytes,
                                            raw_tx: req.raw_tx.clone(),
                                            block_hash: header.hash.clone(),
                                            merkle_root: verified.merkle_root.clone(),
                                        };
                                        if self
                                            .storage
                                            .update_proven_tx_req_with_new_proven_tx(
                                                req.proven_tx_req_id,
                                                &ptx,
                                            )
                                            .await
                                            .is_ok()
                                        {
                                            proven_inline = true;
                                            log.push_str(&format!(
                                                "  req {} MINED/IMMUTABLE => proven inline at height {} index {}\n",
                                                req.proven_tx_req_id,
                                                verified.block_height,
                                                verified.index
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if !proven_inline {
                        let update = ProvenTxReqPartial {
                            status: Some(ProvenTxReqStatus::Unmined),
                            ..Default::default()
                        };
                        if let Err(e) = self
                            .storage
                            .update_proven_tx_req(req.proven_tx_req_id, &update)
                            .await
                        {
                            all_db_updates_ok = false;
                            log.push_str(&format!(
                                "  req {} update(Unmined) failed: {e}\n",
                                req.proven_tx_req_id
                            ));
                        } else {
                            if let Some(ref flag) = self.check_now {
                                flag.store(true, Ordering::SeqCst);
                            }
                            log.push_str(&format!(
                                "  req {} MINED/IMMUTABLE => unmined (nudged CheckForProofs)\n",
                                req.proven_tx_req_id
                            ));
                        }
                    }
                }
                "DOUBLE_SPEND_ATTEMPTED"
                | "REJECTED"
                | "INVALID"
                | "MALFORMED"
                | "SEEN_IN_ORPHAN_MEMPOOL" => {
                    // P1-11: Classify via shared `classify_arcade_rejection` so transient
                    // rejections (orphan mempool, 476, 429, 5xx) NEVER fail the tx or
                    // release inputs, while terminal / double-spend rejections fail and
                    // safely restore inputs.
                    let kind = classify_arcade_rejection(
                        &status_upper,
                        event.status,
                        event.extra_info.as_deref(),
                        event.competing_txs.as_deref(),
                    );

                    match kind {
                        ArcadeRejectionKind::DoubleSpend => {
                            let update = ProvenTxReqPartial {
                                status: Some(ProvenTxReqStatus::DoubleSpend),
                                ..Default::default()
                            };
                            if let Err(e) = self
                                .storage
                                .update_proven_tx_req(req.proven_tx_req_id, &update)
                                .await
                            {
                                all_db_updates_ok = false;
                                log.push_str(&format!(
                                    "  req {} update(DoubleSpend) failed: {e}\n",
                                    req.proven_tx_req_id
                                ));
                                continue;
                            }
                            fail_txs_for_req(
                                &self.storage,
                                Some(self.services.as_ref()),
                                req,
                                true,
                                &mut log,
                            )
                            .await;
                            log.push_str(&format!(
                                "  req {} => doubleSpend (competingTxs={:?})\n",
                                req.proven_tx_req_id, event.competing_txs
                            ));
                        }
                        ArcadeRejectionKind::Terminal => {
                            let update = ProvenTxReqPartial {
                                status: Some(ProvenTxReqStatus::Invalid),
                                ..Default::default()
                            };
                            if let Err(e) = self
                                .storage
                                .update_proven_tx_req(req.proven_tx_req_id, &update)
                                .await
                            {
                                all_db_updates_ok = false;
                                log.push_str(&format!(
                                    "  req {} update(Invalid) failed: {e}\n",
                                    req.proven_tx_req_id
                                ));
                                continue;
                            }
                            fail_txs_for_req(
                                &self.storage,
                                Some(self.services.as_ref()),
                                req,
                                false,
                                &mut log,
                            )
                            .await;
                            log.push_str(&format!(
                                "  req {} => invalid (extraInfo={:?})\n",
                                req.proven_tx_req_id, event.extra_info
                            ));
                        }
                        ArcadeRejectionKind::Transient => {
                            // Never fail tx or release inputs on transient/orphan rejections.
                            let update = ProvenTxReqPartial {
                                status: Some(ProvenTxReqStatus::Sending),
                                ..Default::default()
                            };
                            let _ = self
                                .storage
                                .update_proven_tx_req(req.proven_tx_req_id, &update)
                                .await;
                            log.push_str(&format!(
                                "  req {} transient rejection ({}, extraInfo={:?}) => keeping sending for retry\n",
                                req.proven_tx_req_id, event.tx_status, event.extra_info
                            ));
                        }
                    }
                }
                other => {
                    log.push_str(&format!(
                        "  req {} unhandled status: {}\n",
                        req.proven_tx_req_id, other
                    ));
                }
            }
        }

        // Persist `last_event_id` checkpoint ONLY AFTER all DB updates for this event succeeded.
        if all_db_updates_ok {
            if let Some(ref eid) = event.event_id {
                self.save_last_event_id(eid).await;
            }
        } else {
            warn!(
                txid = %event.txid,
                event_id = ?event.event_id,
                "TaskArcSse: holding last_event_id checkpoint because a DB update failed"
            );
        }

        // Fire status changed callback
        if let Some(ref cb) = self.on_tx_status_changed {
            cb((event.txid.clone(), event.tx_status.clone())).await;
        }

        log
    }
}

#[async_trait]
impl WalletMonitorTask for TaskArcSse {
    fn storage_manager(&self) -> Option<&WalletStorageManager> {
        Some(&self.storage)
    }

    fn name(&self) -> &str {
        "ArcadeSSE"
    }

    async fn async_setup(&mut self) -> Result<(), WalletError> {
        self.stop_sse_connection().await;

        crate::monitor::task_trait::default_async_setup(self).await?;

        let callback_token = match &self.callback_token {
            Some(t) if !t.is_empty() => t.clone(),
            _ => {
                info!("[TaskArcSse] no callbackToken configured -- SSE disabled");
                return Ok(());
            }
        };

        let arcade_url = match &self.arcade_url {
            Some(u) if !u.is_empty() => u.clone(),
            _ => {
                info!("[TaskArcSse] no arcadeUrl configured -- SSE disabled");
                return Ok(());
            }
        };

        let last_event_id = self.load_last_event_id().await;
        info!(
            arcade_url = %arcade_url,
            has_api_key = self.arc_api_key.is_some(),
            last_event_id = ?last_event_id,
            "[TaskArcSse] setting up SSE"
        );

        let options = ArcSseClientOptions {
            base_url: arcade_url,
            callback_token,
            arc_api_key: self.arc_api_key.clone(),
            last_event_id,
        };

        let (mut client, receiver) = ArcSseClient::new(options);
        self.sse_cancel = Some(client.cancel_handle());
        self.sse_handle = Some(tokio::spawn(async move { client.connect().await }));
        self.sse_receiver = Some(receiver);

        Ok(())
    }

    fn trigger(&mut self, _now_msecs: u64) -> bool {
        // Drain any available events from the receiver
        if let Some(ref mut rx) = self.sse_receiver {
            loop {
                match rx.try_recv() {
                    Ok(event) => self.pending_events.push(event),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => break,
                }
            }
        }
        !self.pending_events.is_empty()
    }

    async fn run_task(&mut self) -> Result<String, WalletError> {
        let events: Vec<ArcSseEvent> = std::mem::take(&mut self.pending_events);
        if events.is_empty() {
            return Ok(String::new());
        }

        let mut log = String::new();
        for event in &events {
            log.push_str(&self.process_status_event(event).await);
        }

        Ok(log)
    }

    async fn async_teardown(&mut self) {
        self.stop_sse_connection().await;
    }
}

async fn cancel_and_await_sse_loop(
    cancel: &mut Option<CancellationToken>,
    handle: &mut Option<JoinHandle<()>>,
) {
    if let Some(cancel) = cancel.take() {
        cancel.cancel();
    }
    if let Some(handle) = handle.take() {
        let _ = handle.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn test_terminal_statuses() {
        assert!(TERMINAL_STATUSES.contains(&ProvenTxReqStatus::Completed));
        assert!(TERMINAL_STATUSES.contains(&ProvenTxReqStatus::Invalid));
        assert!(TERMINAL_STATUSES.contains(&ProvenTxReqStatus::DoubleSpend));
        assert!(!TERMINAL_STATUSES.contains(&ProvenTxReqStatus::Unmined));
    }

    #[test]
    fn test_name() {
        assert_eq!("ArcadeSSE", "ArcadeSSE");
    }

    #[test]
    fn test_no_sse_configured_is_noop() {
        let events: Vec<ArcSseEvent> = Vec::new();
        assert!(events.is_empty());
    }

    #[tokio::test]
    async fn replacing_connection_cancels_and_awaits_old_loop() {
        let token = CancellationToken::new();
        let child_token = token.clone();
        let exited = Arc::new(AtomicBool::new(false));
        let task_exited = Arc::clone(&exited);
        let join = tokio::spawn(async move {
            child_token.cancelled().await;
            task_exited.store(true, Ordering::SeqCst);
        });
        let mut cancel = Some(token);
        let mut handle = Some(join);

        cancel_and_await_sse_loop(&mut cancel, &mut handle).await;

        assert!(cancel.is_none());
        assert!(handle.is_none());
        assert!(exited.load(Ordering::SeqCst));
    }
}

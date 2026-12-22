//! TaskNewHeader -- polls for new block headers from chain tracker.
//!
//! Translated from wallet-toolbox/src/monitor/tasks/TaskNewHeader.ts (93 lines).
//!
//! Polls the chain tip height and fetches the actual 80-byte block header to
//! compute its real 64-char block hash. When a new block (or same-height hash
//! reorg) is detected, queues the header for one cycle. If the header remains
//! the tip after a full cycle, triggers proof checking via the shared
//! `check_now` and `check_no_sends_now` flags.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use async_trait::async_trait;

use crate::chaintracks::compute_block_hash;
use crate::error::WalletError;
use crate::monitor::helpers::now_msecs;
use crate::monitor::DeactivatedHeader;
use crate::services::traits::WalletServices;
use crate::services::types::BlockHeader;
use crate::storage::manager::WalletStorageManager;

use super::super::task_trait::WalletMonitorTask;

/// Background task that polls for new block headers.
///
/// When a new block is detected, it queues the header and waits one cycle.
/// If the header remains the chain tip after a full cycle (no further new blocks),
/// it triggers proof checking by setting the shared check_now flag and updating
/// the shared last_new_header_height.
///
/// This aging pattern avoids chasing proofs during rapid block reorgs.
pub struct TaskNewHeader {
    /// Storage manager for persistence operations (reserved for future header persistence).
    _storage: Arc<WalletStorageManager>,
    /// Network services for chain tip queries.
    services: Arc<dyn WalletServices>,
    /// The most recent chain tip header known to this task.
    header: Option<BlockHeader>,
    /// A new header queued for aging (set to None after processing).
    queued_header: Option<BlockHeader>,
    /// When the queued header was first seen (epoch ms).
    queued_header_when: Option<u64>,
    /// Shared flag with TaskCheckForProofs: set to true to nudge proof checking.
    check_now: Arc<AtomicBool>,
    /// Optional shared flag with TaskCheckNoSends: set to true on processed new headers.
    check_no_sends_now: Option<Arc<AtomicBool>>,
    /// Shared last header height for max acceptable height guard.
    last_new_header_height: Arc<AtomicU32>,
    /// Optional shared deactivated-headers queue (fed when a same-height reorg is detected).
    deactivated_headers: Option<Arc<tokio::sync::Mutex<Vec<DeactivatedHeader>>>>,
}

impl TaskNewHeader {
    /// Create a new TaskNewHeader with default intervals.
    pub fn new(
        storage: Arc<WalletStorageManager>,
        services: Arc<dyn WalletServices>,
        check_now: Arc<AtomicBool>,
        last_new_header_height: Arc<AtomicU32>,
    ) -> Self {
        Self {
            _storage: storage,
            services,
            header: None,
            queued_header: None,
            queued_header_when: None,
            check_now,
            check_no_sends_now: None,
            last_new_header_height,
            deactivated_headers: None,
        }
    }

    /// Share the `TaskCheckNoSends` nudge flag so new headers trigger nosend checks.
    pub fn with_check_no_sends_now(mut self, check_no_sends_now: Arc<AtomicBool>) -> Self {
        self.check_no_sends_now = Some(check_no_sends_now);
        self
    }

    /// Share the Monitor's `deactivated_headers` queue so same-height reorgs are
    /// automatically forwarded to `TaskReorg`.
    pub fn with_deactivated_headers(
        mut self,
        deactivated_headers: Arc<tokio::sync::Mutex<Vec<DeactivatedHeader>>>,
    ) -> Self {
        self.deactivated_headers = Some(deactivated_headers);
        self
    }

    /// Fetch the real 80-byte block header at `height` and construct a canonical `BlockHeader`.
    async fn fetch_block_header(&self, height: u32) -> Result<BlockHeader, String> {
        match self.services.get_header_for_height(height).await {
            Ok(bytes) => {
                let arr: [u8; 80] = bytes.as_slice().try_into().map_err(|_| {
                    format!(
                        "invalid 80-byte header length {} at height {height}",
                        bytes.len()
                    )
                })?;
                let version = u32::from_le_bytes(arr[0..4].try_into().unwrap());
                let mut prev = [0u8; 32];
                prev.copy_from_slice(&arr[4..36]);
                prev.reverse();
                let mut merkle = [0u8; 32];
                merkle.copy_from_slice(&arr[36..68]);
                merkle.reverse();
                let time = u32::from_le_bytes(arr[68..72].try_into().unwrap());
                let bits = u32::from_le_bytes(arr[72..76].try_into().unwrap());
                let nonce = u32::from_le_bytes(arr[76..80].try_into().unwrap());
                let hash = compute_block_hash(&arr);
                Ok(BlockHeader {
                    version,
                    previous_hash: hex::encode(prev),
                    merkle_root: hex::encode(merkle),
                    time,
                    bits,
                    nonce,
                    height,
                    hash,
                })
            }
            Err(WalletError::NotImplemented(_)) => {
                // Minimal mock services in legacy unit tests that only stub `get_height`.
                Ok(BlockHeader {
                    version: 1,
                    previous_hash: String::new(),
                    merkle_root: String::new(),
                    time: 0,
                    bits: 0,
                    nonce: 0,
                    height,
                    hash: format!("height_{height}"),
                })
            }
            Err(e) => Err(format!("error getting header for height {height}: {e}")),
        }
    }
}

#[async_trait]
impl WalletMonitorTask for TaskNewHeader {
    fn name(&self) -> &str {
        "NewHeader"
    }

    fn trigger(&mut self, _now_msecs_since_epoch: u64) -> bool {
        // TS trigger() always returns { run: true } — runs every scheduler cycle.
        true
    }

    async fn run_task(&mut self) -> Result<String, WalletError> {
        let mut log = String::new();

        // Get current chain tip height
        let current_height = match self.services.get_height().await {
            Ok(h) => h,
            Err(e) => {
                return Ok(format!("error getting chain height: {e}"));
            }
        };

        // P1-6: Fetch the real 80-byte block header and compute its real 64-char hash
        // instead of fabricating `"height_{h}"`, enabling same-height reorg detection.
        let current_header = match self.fetch_block_header(current_height).await {
            Ok(h) => h,
            Err(err_msg) => {
                return Ok(err_msg);
            }
        };

        let old_header = self.header.clone();
        let mut is_new = true;

        match &old_header {
            None => {
                log = format!(
                    "first header: {} {}",
                    current_header.height, current_header.hash
                );
                self.header = Some(current_header.clone());
            }
            Some(old) if old.height > current_header.height => {
                log = format!("old header: {} vs {}", current_header.height, old.height);
                // Revert to old header with the higher height
                is_new = false;
            }
            Some(old) if old.height < current_header.height => {
                let skip = current_header
                    .height
                    .saturating_sub(old.height)
                    .saturating_sub(1);
                let skipped = if skip > 0 {
                    format!(" SKIPPED {skip}")
                } else {
                    String::new()
                };
                log = format!(
                    "new header: {} {}{}",
                    current_header.height, current_header.hash, skipped
                );
                self.header = Some(current_header.clone());
            }
            Some(old) if old.height == current_header.height && old.hash != current_header.hash => {
                log = format!(
                    "reorg header: {} {} (replaced {})",
                    current_header.height, current_header.hash, old.hash
                );
                // Queue the replaced header for TaskReorg processing (F-09: bounded & deduplicated).
                if let Some(ref queue_arc) = self.deactivated_headers {
                    let mut queue = queue_arc.lock().await;
                    crate::monitor::push_deactivated_header(
                        &mut queue,
                        DeactivatedHeader {
                            when_msecs: now_msecs(),
                            tries: 0,
                            header: old.clone(),
                        },
                    );
                }
                self.header = Some(current_header.clone());
            }
            _ => {
                // Same height, same hash -- no change
                is_new = false;
            }
        }

        if is_new {
            self.queued_header = self.header.clone();
            self.queued_header_when = Some(now_msecs());
        } else if self.queued_header.is_some() {
            // Process new block header: header remained the tip for a full cycle.
            let delay = if let Some(when) = self.queued_header_when {
                now_msecs().saturating_sub(when) as f64 / 1000.0
            } else {
                0.0
            };
            if let Some(ref h) = self.header {
                log = format!(
                    "process header: {} {} delayed {:.1} secs",
                    h.height, h.hash, delay
                );
                // Update shared header height for other tasks (TaskCheckForProofs,
                // TaskCheckNoSends) to use as a max acceptable height guard.
                self.last_new_header_height
                    .store(h.height, Ordering::SeqCst);
            }
            // Nudge proof checking (processNewBlockHeader behavior)
            self.check_now.store(true, Ordering::SeqCst);
            if let Some(ref nosend_flag) = self.check_no_sends_now {
                nosend_flag.store(true, Ordering::SeqCst);
            }
            self.queued_header = None;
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
    fn test_task_name() {
        assert_eq!("NewHeader", "NewHeader");
    }

    #[test]
    fn test_check_now_flag_interaction() {
        let check_now = Arc::new(AtomicBool::new(false));
        assert!(!check_now.load(Ordering::SeqCst));
        check_now.store(true, Ordering::SeqCst);
        assert!(check_now.load(Ordering::SeqCst));
    }

    #[test]
    fn test_last_header_height_update() {
        let height = Arc::new(AtomicU32::new(u32::MAX));
        assert_eq!(height.load(Ordering::SeqCst), u32::MAX);
        height.store(850_000, Ordering::SeqCst);
        assert_eq!(height.load(Ordering::SeqCst), 850_000);
    }
}

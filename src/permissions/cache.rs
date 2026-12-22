//! Permission caching with panic/cancellation-safe concurrent request deduplication.
//!
//! Provides a `PermissionCache` that maintains:
//! - **Manifest cache**: Per-key permission grants with a bounded TTL (default 5 min,
//!   capped to token expiry).
//! - **Recent grants**: Short-lived window (15 sec) tracking recently-granted
//!   non-spending permissions to avoid re-prompting during rapid sequences of
//!   related calls.
//! - **Active requests**: Deduplication of concurrent permission checks for the same
//!   key — only the first caller resolves the permission; subsequent callers wait
//!   for its result. `ActiveRequestHandle` implements `Drop` so cancelled or
//!   panicking leaders always clean up and wake all waiters.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, Notify};

use crate::WalletError;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Default manifest cache TTL: 5 minutes.
pub const MANIFEST_CACHE_TTL: Duration = Duration::from_secs(300);

/// Recent grant window: 15 seconds.
pub const RECENT_GRANT_WINDOW: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------
// CacheEntry
// ---------------------------------------------------------------------------

/// A single entry in the manifest cache.
#[derive(Debug, Clone)]
pub struct CacheEntry {
    /// Whether the permission was granted (`true`) or denied (`false`).
    pub granted: bool,
    /// When this entry expires.
    pub expires_at: Instant,
}

// ---------------------------------------------------------------------------
// ActiveRequest and deduplication
// ---------------------------------------------------------------------------

/// Shared result cell for an in-flight deduplicated permission check.
pub type SharedResultCell = Arc<StdMutex<Option<Result<bool, String>>>>;

/// Shared state for an in-flight permission request.
struct ActiveRequest {
    /// Notifies waiters when the result is available or cancelled.
    notify: Arc<Notify>,
    /// The eventual result, set by the first caller (or on Drop cancellation).
    result: SharedResultCell,
}

/// Result of attempting to deduplicate a permission request.
pub enum DeduplicateResult {
    /// This caller should perform the check. The handle must be completed
    /// via `PermissionCache::complete_request` (or `ActiveRequestHandle::complete`)
    /// when done; dropping it early cancels the request and wakes waiters.
    Proceed(ActiveRequestHandle),
    /// Another caller is already checking. Use `wait_for_deduplicated_result`
    /// to await its outcome without lost-wakeup races.
    Wait(Arc<Notify>, SharedResultCell),
}

/// Race-free helper to await a deduplicated `Wait(notify, result)` outcome.
pub async fn wait_for_deduplicated_result(
    notify: Arc<Notify>,
    result_holder: SharedResultCell,
) -> Option<Result<bool, String>> {
    loop {
        // Register the notification future BEFORE checking the result cell so
        // a concurrent `complete_request` / `Drop` cannot be missed.
        let notified = notify.notified();
        {
            let guard = result_holder.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(res) = guard.clone() {
                return Some(res);
            }
        }
        notified.await;
    }
}

/// Handle returned to the "proceed" caller for RAII cleanup.
///
/// If dropped without calling `complete_request` (for example on future
/// cancellation, early `?` error return, or panic), `Drop` removes the entry
/// from `active_requests`, populates a cancellation error, and notifies all
/// waiting callers so they never deadlock.
pub struct ActiveRequestHandle {
    key: String,
    active_requests: Arc<StdMutex<HashMap<String, ActiveRequest>>>,
    completed: bool,
}

impl ActiveRequestHandle {
    /// Get the cache key this handle corresponds to.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Mark the handle as explicitly completed so `Drop` is a no-op.
    pub fn mark_completed(&mut self) {
        self.completed = true;
    }
}

impl Drop for ActiveRequestHandle {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let removed = {
            let mut active = self
                .active_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.remove(&self.key)
        };
        if let Some(req) = removed {
            {
                let mut res = req.result.lock().unwrap_or_else(|e| e.into_inner());
                if res.is_none() {
                    *res = Some(Err("Permission request cancelled".to_string()));
                }
            }
            req.notify.notify_waiters();
        }
    }
}

// ---------------------------------------------------------------------------
// PermissionCache
// ---------------------------------------------------------------------------

/// Thread-safe permission cache with panic/cancellation-safe deduplication.
pub struct PermissionCache {
    /// Manifest cache: permission grant with TTL.
    manifest_cache: Mutex<HashMap<String, CacheEntry>>,
    /// Recent grants: keys that were granted within the last 15 seconds.
    recent_grants: Mutex<HashMap<String, Instant>>,
    /// Active permission requests being resolved (for deduplication).
    /// Uses `std::sync::Mutex` so `ActiveRequestHandle::drop` can clean up
    /// synchronously without awaiting.
    active_requests: Arc<StdMutex<HashMap<String, ActiveRequest>>>,
}

impl PermissionCache {
    /// Create a new empty permission cache.
    pub fn new() -> Self {
        Self {
            manifest_cache: Mutex::new(HashMap::new()),
            recent_grants: Mutex::new(HashMap::new()),
            active_requests: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    /// Check the manifest cache for a non-expired entry.
    ///
    /// Returns `Some(true)` if granted, `Some(false)` if denied,
    /// `None` if not found or expired.
    pub async fn check_cache(&self, key: &str) -> Option<bool> {
        let mut cache = self.manifest_cache.lock().await;
        if let Some(entry) = cache.get(key) {
            if Instant::now() < entry.expires_at {
                return Some(entry.granted);
            }
            // Expired -- clean up
            cache.remove(key);
        }
        None
    }

    /// Insert a permission result into the manifest cache.
    pub async fn insert_cache(&self, key: &str, granted: bool, ttl: Duration) {
        let entry = CacheEntry {
            granted,
            expires_at: Instant::now() + ttl,
        };
        self.manifest_cache
            .lock()
            .await
            .insert(key.to_string(), entry);
    }

    /// Check if a key has a recent grant within the 15-second window.
    pub async fn is_recent_grant(&self, key: &str) -> bool {
        let mut grants = self.recent_grants.lock().await;
        if let Some(when) = grants.get(key) {
            if Instant::now().duration_since(*when) < RECENT_GRANT_WINDOW {
                return true;
            }
            grants.remove(key);
        }
        false
    }

    /// Record a recent grant for the given key.
    pub async fn record_recent_grant(&self, key: &str) {
        self.recent_grants
            .lock()
            .await
            .insert(key.to_string(), Instant::now());
    }

    /// Invalidate all cached grants and recent grants for a specific originator.
    pub async fn invalidate_originator(&self, originator: &str) {
        let needle = format!(":{originator}:");
        self.manifest_cache
            .lock()
            .await
            .retain(|k, _| !k.contains(&needle));
        self.recent_grants
            .lock()
            .await
            .retain(|k, _| !k.contains(&needle));
    }

    /// Invalidate all cached grants and recent grants without disrupting active
    /// in-flight requests.
    pub async fn invalidate_all_grants(&self) {
        self.manifest_cache.lock().await.clear();
        self.recent_grants.lock().await.clear();
    }

    /// Attempt to deduplicate a permission request.
    ///
    /// If no other caller is checking this key, returns `Proceed` with an RAII
    /// handle. If another caller is already checking, returns `Wait` with shared
    /// notify/result.
    pub async fn try_deduplicate(&self, key: &str) -> DeduplicateResult {
        let mut active = self
            .active_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = active.get(key) {
            return DeduplicateResult::Wait(
                Arc::clone(&existing.notify),
                Arc::clone(&existing.result),
            );
        }

        let notify = Arc::new(Notify::new());
        let result = Arc::new(StdMutex::new(None));
        active.insert(
            key.to_string(),
            ActiveRequest {
                notify: Arc::clone(&notify),
                result: Arc::clone(&result),
            },
        );

        DeduplicateResult::Proceed(ActiveRequestHandle {
            key: key.to_string(),
            active_requests: Arc::clone(&self.active_requests),
            completed: false,
        })
    }

    /// Complete an active request, notifying all waiters.
    pub async fn complete_request(&self, key: &str, result: Result<bool, WalletError>) {
        let removed = {
            let mut active = self
                .active_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.remove(key)
        };
        if let Some(req) = removed {
            let stored = result.map_err(|e| format!("{e}"));
            *req.result.lock().unwrap_or_else(|e| e.into_inner()) = Some(stored);
            req.notify.notify_waiters();
        }
    }

    /// Complete an active request consuming its RAII handle.
    pub async fn complete_handle(
        &self,
        mut handle: ActiveRequestHandle,
        result: Result<bool, WalletError>,
    ) {
        handle.mark_completed();
        self.complete_request(&handle.key, result).await;
    }

    /// Clear all caches and active requests.
    pub async fn clear(&self) {
        self.manifest_cache.lock().await.clear();
        self.recent_grants.lock().await.clear();
        // Notify any waiters before clearing
        let drained: Vec<ActiveRequest> = {
            let mut active = self
                .active_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.drain().map(|(_, req)| req).collect()
        };
        for req in drained {
            *req.result.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(Err("Cache cleared".to_string()));
            req.notify.notify_waiters();
        }
    }

    /// Build a deterministic cache key from permission parameters.
    pub fn build_cache_key(
        permission_type: &super::types::PermissionType,
        originator: &str,
        details: &str,
    ) -> String {
        format!("{permission_type:?}:{originator}:{details}")
    }
}

impl Default for PermissionCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::types::PermissionType;

    #[tokio::test]
    async fn test_cache_insert_and_check() {
        let cache = PermissionCache::new();
        cache
            .insert_cache("proto:test", true, Duration::from_secs(60))
            .await;
        assert_eq!(cache.check_cache("proto:test").await, Some(true));
    }

    #[tokio::test]
    async fn test_cache_expiry() {
        let cache = PermissionCache::new();
        // Insert with zero TTL -- should expire immediately
        cache
            .insert_cache("proto:expired", true, Duration::from_secs(0))
            .await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(cache.check_cache("proto:expired").await, None);
    }

    #[tokio::test]
    async fn test_recent_grant_within_window() {
        let cache = PermissionCache::new();
        cache.record_recent_grant("proto:recent").await;
        assert!(cache.is_recent_grant("proto:recent").await);
    }

    #[tokio::test]
    async fn test_recent_grant_not_present() {
        let cache = PermissionCache::new();
        assert!(!cache.is_recent_grant("proto:missing").await);
    }

    #[tokio::test]
    async fn test_deduplication_proceed_first() {
        let cache = PermissionCache::new();
        let result = cache.try_deduplicate("proto:dedup").await;
        assert!(matches!(result, DeduplicateResult::Proceed(_)));
    }

    #[tokio::test]
    async fn test_deduplication_wait_second() {
        let cache = PermissionCache::new();
        let handle = match cache.try_deduplicate("proto:dedup2").await {
            DeduplicateResult::Proceed(h) => h,
            _ => panic!("Expected Proceed for first caller"),
        };
        let result = cache.try_deduplicate("proto:dedup2").await;
        assert!(matches!(result, DeduplicateResult::Wait(..)));

        cache.complete_handle(handle, Ok(true)).await;
    }

    #[tokio::test]
    async fn test_deduplication_drop_wakes_waiters_without_deadlock() {
        let cache = Arc::new(PermissionCache::new());
        let handle = match cache.try_deduplicate("proto:drop").await {
            DeduplicateResult::Proceed(h) => h,
            _ => panic!("Expected Proceed"),
        };
        let (notify, holder) = match cache.try_deduplicate("proto:drop").await {
            DeduplicateResult::Wait(n, h) => (n, h),
            _ => panic!("Expected Wait"),
        };

        let waiter =
            tokio::spawn(async move { wait_for_deduplicated_result(notify, holder).await });

        // Drop the leader handle without completing (simulating cancellation/panic)
        drop(handle);

        let waited = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("waiter must wake up and not deadlock")
            .expect("waiter task should not panic");
        assert!(matches!(waited, Some(Err(_))));

        // Subsequent callers must be able to proceed again
        assert!(matches!(
            cache.try_deduplicate("proto:drop").await,
            DeduplicateResult::Proceed(_)
        ));
    }

    #[tokio::test]
    async fn test_build_cache_key_deterministic() {
        let key1 = PermissionCache::build_cache_key(
            &PermissionType::ProtocolPermission,
            "example.com",
            "proto:1:self",
        );
        let key2 = PermissionCache::build_cache_key(
            &PermissionType::ProtocolPermission,
            "example.com",
            "proto:1:self",
        );
        assert_eq!(key1, key2);

        let key3 = PermissionCache::build_cache_key(
            &PermissionType::BasketAccess,
            "example.com",
            "my-basket",
        );
        assert_ne!(key1, key3);
    }

    #[tokio::test]
    async fn test_clear_clears_all() {
        let cache = PermissionCache::new();
        cache
            .insert_cache("k1", true, Duration::from_secs(300))
            .await;
        cache.record_recent_grant("k2").await;
        cache.clear().await;
        assert_eq!(cache.check_cache("k1").await, None);
        assert!(!cache.is_recent_grant("k2").await);
    }
}

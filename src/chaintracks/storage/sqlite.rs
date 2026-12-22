//! SQLite-based Chaintracks storage
//!
//! Provides persistent storage for blockchain headers using SQLite.
//! Based on Go implementation: `pkg/services/chaintracks/gormstorage/`

use async_trait::async_trait;
use chrono::Utc;
use sqlx::{Pool, Row, Sqlite};
use std::sync::RwLock;
use tracing::{debug, info, warn};

use crate::chaintracks::{
    add_work, calculate_work, is_more_work, BaseBlockHeader, BlockHeader, ChaintracksStorage,
    ChaintracksStorageIngest, ChaintracksStorageQuery, HeightRange, InsertHeaderResult,
    LiveBlockHeader,
};
use crate::error::{WalletError, WalletResult};
use crate::types::Chain;

/// SQLite storage for Chaintracks
///
/// Provides persistent storage for blockchain headers with the following features:
/// - Live headers with fork tracking
/// - Efficient lookups by hash, height, and merkle root
/// - Reorg handling with deactivation tracking
pub struct SqliteStorage {
    pool: Pool<Sqlite>,
    chain: Chain,
    live_height_threshold: u32,
    reorg_height_threshold: u32,
    available: RwLock<bool>,
}

impl SqliteStorage {
    /// Create a new SQLite storage
    ///
    /// # Arguments
    /// * `database_url` - SQLite database URL (e.g., "sqlite:chaintracks.db" or "sqlite::memory:")
    /// * `chain` - The blockchain network to track
    pub async fn new(database_url: &str, chain: Chain) -> WalletResult<Self> {
        let pool = Self::connect_pool(database_url).await?;

        Ok(Self {
            pool,
            chain,
            live_height_threshold: 2000,
            reorg_height_threshold: 400,
            available: RwLock::new(false),
        })
    }

    /// Create with custom thresholds
    pub async fn with_thresholds(
        database_url: &str,
        chain: Chain,
        live_height_threshold: u32,
        reorg_height_threshold: u32,
    ) -> WalletResult<Self> {
        let pool = Self::connect_pool(database_url).await?;

        Ok(Self {
            pool,
            chain,
            live_height_threshold,
            reorg_height_threshold,
            available: RwLock::new(false),
        })
    }

    /// Connect with WAL journal mode, bounded SQLite page/statement caches,
    /// and a busy timeout so concurrent header reads and writes queue cleanly
    /// without unbounded SQLite memory growth.
    async fn connect_pool(database_url: &str) -> WalletResult<Pool<Sqlite>> {
        use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
        use std::str::FromStr;

        let is_memory = database_url.contains(":memory:");
        let mut opts = SqliteConnectOptions::from_str(database_url)?
            .busy_timeout(std::time::Duration::from_secs(30))
            .create_if_missing(true)
            .pragma("cache_size", "-2048")
            .pragma("journal_size_limit", "8388608")
            .pragma("temp_store", "MEMORY")
            .statement_cache_capacity(64);
        if !is_memory {
            opts = opts.journal_mode(SqliteJournalMode::Wal);
        }
        let pool = if is_memory {
            SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(opts)
                .await?
        } else {
            SqlitePoolOptions::new()
                .max_connections(2)
                .min_connections(0)
                .idle_timeout(Some(std::time::Duration::from_secs(60)))
                .connect_with(opts)
                .await?
        };
        Ok(pool)
    }

    /// Open in-memory database (for testing)
    pub async fn in_memory(chain: Chain) -> WalletResult<Self> {
        Self::new("sqlite::memory:", chain).await
    }

    /// Get the database pool
    pub fn pool(&self) -> &Pool<Sqlite> {
        &self.pool
    }

    /// Create the database schema
    async fn create_tables(&self) -> WalletResult<()> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS chaintracks_live_headers (
                header_id INTEGER PRIMARY KEY AUTOINCREMENT,
                previous_header_id INTEGER,
                previous_hash TEXT NOT NULL,
                height INTEGER NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 0,
                is_chain_tip INTEGER NOT NULL DEFAULT 0,
                hash TEXT NOT NULL UNIQUE,
                chain_work TEXT NOT NULL,
                version INTEGER NOT NULL,
                merkle_root TEXT NOT NULL,
                time INTEGER NOT NULL,
                bits INTEGER NOT NULL,
                nonce INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (previous_header_id) REFERENCES chaintracks_live_headers(header_id)
            )
            "#,
        )
        .execute(&self.pool)
        .await?;

        // Create indexes for efficient lookups
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_live_headers_height ON chaintracks_live_headers(height)",
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_live_headers_active ON chaintracks_live_headers(is_active)",
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_live_headers_tip ON chaintracks_live_headers(is_chain_tip)",
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_live_headers_merkle ON chaintracks_live_headers(merkle_root) WHERE is_active = 1",
        )
        .execute(&self.pool)
        .await?;

        // Archived (bulk) headers: confirmed, buried headers migrated out of the
        // live window by `migrate_live_to_bulk`. Keyed by height (one canonical
        // header per height — only active headers are ever archived), so old
        // heights stay reachable and live storage stays bounded. This is the
        // local-store analogue of the TS `BulkFileDataManager`; the CDN file
        // layout and remote ingest are intentionally out of scope here.
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS chaintracks_bulk_headers (
                height INTEGER PRIMARY KEY,
                hash TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                merkle_root TEXT NOT NULL,
                chain_work TEXT NOT NULL,
                version INTEGER NOT NULL,
                time INTEGER NOT NULL,
                bits INTEGER NOT NULL,
                nonce INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_bulk_headers_merkle ON chaintracks_bulk_headers(merkle_root)",
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_bulk_headers_hash ON chaintracks_bulk_headers(hash)",
        )
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Serialize the six raw header fields into the canonical 80-byte Bitcoin wire layout
    /// (with `previous_hash` and `merkle_root` reversed to internal little-endian order).
    fn header_fields_to_bytes(
        version: u32,
        previous_hash: &str,
        merkle_root: &str,
        time: u32,
        bits: u32,
        nonce: u32,
    ) -> [u8; 80] {
        BaseBlockHeader {
            version,
            previous_hash: previous_hash.to_string(),
            merkle_root: merkle_root.to_string(),
            time,
            bits,
            nonce,
        }
        .to_bytes()
    }

    /// Map a database row to LiveBlockHeader
    fn row_to_header(row: &sqlx::sqlite::SqliteRow) -> LiveBlockHeader {
        let header_id: i64 = row.get("header_id");
        let previous_header_id: Option<i64> = row.get("previous_header_id");
        LiveBlockHeader {
            header_id: Some(header_id as u64),
            previous_header_id: previous_header_id.map(|v| v as u64),
            previous_hash: row.get("previous_hash"),
            height: row.get::<i64, _>("height") as u32,
            is_active: row.get::<i32, _>("is_active") != 0,
            is_chain_tip: row.get::<i32, _>("is_chain_tip") != 0,
            hash: row.get("hash"),
            chain_work: row.get("chain_work"),
            version: row.get::<i64, _>("version") as u32,
            merkle_root: row.get("merkle_root"),
            time: row.get::<i64, _>("time") as u32,
            bits: row.get::<i64, _>("bits") as u32,
            nonce: row.get::<i64, _>("nonce") as u32,
        }
    }

    /// Map a `chaintracks_bulk_headers` row to a plain `BlockHeader`.
    fn bulk_row_to_header(row: &sqlx::sqlite::SqliteRow) -> BlockHeader {
        BlockHeader {
            version: row.get::<i64, _>("version") as u32,
            previous_hash: row.get("previous_hash"),
            merkle_root: row.get("merkle_root"),
            time: row.get::<i64, _>("time") as u32,
            bits: row.get::<i64, _>("bits") as u32,
            nonce: row.get::<i64, _>("nonce") as u32,
            height: row.get::<i64, _>("height") as u32,
            hash: row.get("hash"),
        }
    }

    /// Get the current chain tip
    async fn get_tip(&self) -> WalletResult<Option<LiveBlockHeader>> {
        let row = sqlx::query(
            r#"
            SELECT * FROM chaintracks_live_headers
            WHERE is_chain_tip = 1
            LIMIT 1
            "#,
        )
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| Self::row_to_header(&r)))
    }

    /// Fetch the parent header of `header` inside an active SQLite transaction.
    async fn fetch_parent_tx(
        tx: &mut sqlx::Transaction<'_, Sqlite>,
        header: &LiveBlockHeader,
    ) -> WalletResult<Option<LiveBlockHeader>> {
        if let Some(prev_id) = header.previous_header_id {
            let row = sqlx::query("SELECT * FROM chaintracks_live_headers WHERE header_id = ?")
                .bind(prev_id as i64)
                .fetch_optional(&mut **tx)
                .await?;
            if let Some(r) = row {
                return Ok(Some(Self::row_to_header(&r)));
            }
        }
        if header.previous_hash != "0".repeat(64) && !header.previous_hash.is_empty() {
            let row = sqlx::query("SELECT * FROM chaintracks_live_headers WHERE hash = ?")
                .bind(&header.previous_hash)
                .fetch_optional(&mut **tx)
                .await?;
            return Ok(row.map(|r| Self::row_to_header(&r)));
        }
        Ok(None)
    }

    /// Find the common ancestor of two live headers inside an active SQLite transaction.
    async fn find_common_ancestor_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, Sqlite>,
        header1: &LiveBlockHeader,
        header2: &LiveBlockHeader,
    ) -> WalletResult<Option<LiveBlockHeader>> {
        let mut h1 = Some(header1.clone());
        let mut h2 = Some(header2.clone());

        let mut steps: u32 = 0;
        let max_steps = self.reorg_height_threshold.saturating_mul(2).max(1);

        while let (Some(ref a), Some(ref b)) = (&h1, &h2) {
            if a.hash == b.hash {
                return Ok(h1);
            }
            steps += 1;
            if steps > max_steps {
                return Ok(None);
            }

            match a.height.cmp(&b.height) {
                std::cmp::Ordering::Greater => {
                    h1 = Self::fetch_parent_tx(tx, a).await?;
                }
                std::cmp::Ordering::Less => {
                    h2 = Self::fetch_parent_tx(tx, b).await?;
                }
                std::cmp::Ordering::Equal => {
                    h1 = Self::fetch_parent_tx(tx, a).await?;
                    h2 = Self::fetch_parent_tx(tx, b).await?;
                }
            }
        }

        Ok(None)
    }

    /// Set the chain tip inside an active SQLite transaction (clears old tip, sets new tip active).
    async fn set_tip_tx(
        tx: &mut sqlx::Transaction<'_, Sqlite>,
        header_id: i64,
    ) -> WalletResult<()> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "UPDATE chaintracks_live_headers SET is_chain_tip = 0, updated_at = ? WHERE is_chain_tip = 1",
        )
        .bind(&now)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            "UPDATE chaintracks_live_headers SET is_chain_tip = 1, is_active = 1, updated_at = ? WHERE header_id = ?",
        )
        .bind(&now)
        .bind(header_id)
        .execute(&mut **tx)
        .await?;

        Ok(())
    }

    /// Handle a chain reorganization atomically inside `tx`.
    ///
    /// Precondition: `new_tip` has already been inserted with `is_active = 0` so it
    /// is never selected or deactivated as part of the old active chain.
    ///
    /// Returns `Ok(None)` if no common ancestor is found (caller must abort tip switch
    /// without deactivating the active chain). Returns `Ok(Some(deactivated))` on success.
    async fn handle_reorg_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, Sqlite>,
        new_tip: &LiveBlockHeader,
        old_tip: &LiveBlockHeader,
    ) -> WalletResult<Option<Vec<LiveBlockHeader>>> {
        let ancestor = match self.find_common_ancestor_tx(tx, new_tip, old_tip).await? {
            Some(a) => a,
            None => {
                warn!(
                    "Reorg aborted: no common ancestor found between old tip {} (h={}) and candidate {} (h={})",
                    old_tip.hash, old_tip.height, new_tip.hash, new_tip.height
                );
                return Ok(None);
            }
        };
        let ancestor_height = ancestor.height;
        let now = Utc::now().to_rfc3339();
        let mut deactivated = Vec::new();

        // Deactivate old active chain strictly above ancestor_height.
        // Because new_tip was inserted with is_active = 0, it will never appear here.
        let old_chain_rows = sqlx::query(
            r#"
            SELECT * FROM chaintracks_live_headers
            WHERE is_active = 1 AND height > ?
            ORDER BY height DESC
            "#,
        )
        .bind(ancestor_height as i64)
        .fetch_all(&mut **tx)
        .await?;

        for row in old_chain_rows {
            let header = Self::row_to_header(&row);
            if header.header_id == new_tip.header_id {
                continue;
            }
            deactivated.push(header.clone());

            sqlx::query(
                "UPDATE chaintracks_live_headers SET is_active = 0, is_chain_tip = 0, updated_at = ? WHERE header_id = ?",
            )
            .bind(&now)
            .bind(header.header_id.map(|v| v as i64))
            .execute(&mut **tx)
            .await?;
        }

        // Activate new chain from new_tip down to ancestor (exclusive).
        let mut current = Some(new_tip.clone());
        while let Some(header) = current {
            if header.height <= ancestor_height || header.hash == ancestor.hash {
                break;
            }

            sqlx::query(
                "UPDATE chaintracks_live_headers SET is_active = 1, updated_at = ? WHERE header_id = ?",
            )
            .bind(&now)
            .bind(header.header_id.map(|v| v as i64))
            .execute(&mut **tx)
            .await?;

            current = Self::fetch_parent_tx(tx, &header).await?;
        }

        info!(
            "Reorg handled: deactivated {} headers, new tip at height {}",
            deactivated.len(),
            new_tip.height
        );

        Ok(Some(deactivated))
    }

    /// Get live header count
    pub async fn header_count(&self) -> WalletResult<usize> {
        let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM chaintracks_live_headers")
            .fetch_one(&self.pool)
            .await?;

        Ok(row.0 as usize)
    }

    /// Get archived (bulk) header count.
    pub async fn bulk_header_count(&self) -> WalletResult<usize> {
        let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM chaintracks_bulk_headers")
            .fetch_one(&self.pool)
            .await?;

        Ok(row.0 as usize)
    }

    /// Check if a header exists by hash (optimized for existence check only)
    ///
    /// More efficient than `find_live_header_for_block_hash` when you only need
    /// to know if a header exists, not its full data.
    pub async fn live_header_exists(&self, hash: &str) -> WalletResult<bool> {
        let row: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM chaintracks_live_headers WHERE hash = ? LIMIT 1")
                .bind(hash)
                .fetch_one(&self.pool)
                .await?;

        Ok(row.0 > 0)
    }

    /// Find headers at or below a given height, sorted by height ascending
    ///
    /// Used for bulk operations and migrations.
    pub async fn find_headers_for_height_less_than_or_equal_sorted(
        &self,
        height: u32,
        limit: u32,
    ) -> WalletResult<Vec<LiveBlockHeader>> {
        let rows = sqlx::query(
            r#"
            SELECT * FROM chaintracks_live_headers
            WHERE height <= ?
            ORDER BY height ASC
            LIMIT ?
            "#,
        )
        .bind(height as i64)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(Self::row_to_header).collect())
    }

    /// Delete headers by their IDs
    ///
    /// Handles foreign key constraints by first clearing references.
    pub async fn delete_live_headers_by_ids(&self, ids: &[u64]) -> WalletResult<u32> {
        if ids.is_empty() {
            return Ok(0);
        }

        // Build placeholders for IN clause
        let placeholders: String = ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");

        // First, clear previous_header_id references to prevent FK constraint violations
        let clear_refs_sql = format!(
            "UPDATE chaintracks_live_headers SET previous_header_id = NULL WHERE previous_header_id IN ({placeholders})"
        );
        let mut clear_query = sqlx::query(&clear_refs_sql);
        for id in ids {
            clear_query = clear_query.bind(*id as i64);
        }
        clear_query.execute(&self.pool).await?;

        // Now delete the headers
        let delete_sql =
            format!("DELETE FROM chaintracks_live_headers WHERE header_id IN ({placeholders})");
        let mut delete_query = sqlx::query(&delete_sql);
        for id in ids {
            delete_query = delete_query.bind(*id as i64);
        }
        let result = delete_query.execute(&self.pool).await?;

        let count = result.rows_affected() as u32;
        if count > 0 {
            debug!("Deleted {} headers by IDs", count);
        }

        Ok(count)
    }

    /// Set the is_chain_tip flag for a header by ID
    pub async fn set_chain_tip_by_id(
        &self,
        header_id: u64,
        is_chain_tip: bool,
    ) -> WalletResult<()> {
        sqlx::query(
            "UPDATE chaintracks_live_headers SET is_chain_tip = ?, updated_at = ? WHERE header_id = ?",
        )
        .bind(if is_chain_tip { 1 } else { 0 })
        .bind(Utc::now().to_rfc3339())
        .bind(header_id as i64)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Set the is_active flag for a header by ID
    pub async fn set_active_by_id(&self, header_id: u64, is_active: bool) -> WalletResult<()> {
        sqlx::query(
            "UPDATE chaintracks_live_headers SET is_active = ?, updated_at = ? WHERE header_id = ?",
        )
        .bind(if is_active { 1 } else { 0 })
        .bind(Utc::now().to_rfc3339())
        .bind(header_id as i64)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Batch insert headers for efficient bulk ingestion
    ///
    /// This method is optimized for the bulk ingestor which needs to insert
    /// 10k+ headers at a time. It uses a transaction and batch inserts for
    /// performance.
    ///
    /// Note: This method does NOT update the chain tip or handle reorgs.
    /// It's designed for initial sync where headers are inserted in order.
    /// The caller should call `update_chain_tip_to_highest()` after batch insert.
    ///
    /// # Arguments
    /// * `headers` - Headers to insert (should be in height order for efficiency)
    ///
    /// # Returns
    /// * Number of headers actually inserted (excludes duplicates)
    pub async fn insert_headers_batch(&self, headers: &[LiveBlockHeader]) -> WalletResult<u32> {
        if headers.is_empty() {
            return Ok(0);
        }

        let mut inserted = 0u32;
        let now = Utc::now().to_rfc3339();

        // Use a transaction for atomicity and performance
        let mut tx = self.pool.begin().await?;

        // Build a set of existing hashes for duplicate detection
        // For very large batches, we check in chunks
        let chunk_size = 500;
        let mut existing_hashes = std::collections::HashSet::new();

        for chunk in headers.chunks(chunk_size) {
            let placeholders: String = chunk.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            let sql =
                format!("SELECT hash FROM chaintracks_live_headers WHERE hash IN ({placeholders})");
            let mut query = sqlx::query_scalar::<_, String>(&sql);
            for h in chunk {
                query = query.bind(&h.hash);
            }
            let existing: Vec<String> = query.fetch_all(&mut *tx).await?;
            existing_hashes.extend(existing);
        }

        // Insert headers in batches
        for header in headers {
            // Skip duplicates
            if existing_hashes.contains(&header.hash) {
                continue;
            }

            // Find previous header (id + cumulative work) if we have the prev hash.
            let previous: Option<(i64, String)> = if header.previous_hash != "0".repeat(64) {
                sqlx::query_as(
                    "SELECT header_id, chain_work FROM chaintracks_live_headers WHERE hash = ?",
                )
                .bind(&header.previous_hash)
                .fetch_optional(&mut *tx)
                .await?
            } else {
                None
            };
            let previous_header_id: Option<i64> = previous.as_ref().map(|(id, _)| *id);

            // Accumulate cumulative chain work from the parent (storage is
            // authoritative: TS `addWork(parent.chainWork, work(bits))`); the
            // first header in a chain carries its own work.
            let block_work = calculate_work(header.bits);
            let chain_work = match &previous {
                Some((_, parent_work)) => add_work(parent_work, &block_work),
                None => block_work,
            };

            // Insert the header (not as chain tip - we'll update that separately)
            sqlx::query(
                r#"
                INSERT INTO chaintracks_live_headers (
                    previous_header_id, previous_hash, height, is_active, is_chain_tip,
                    hash, chain_work, version, merkle_root, time, bits, nonce,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                "#,
            )
            .bind(previous_header_id)
            .bind(&header.previous_hash)
            .bind(header.height as i64)
            .bind(1i32) // is_active = true for bulk insert
            .bind(0i32) // is_chain_tip = false (will update after)
            .bind(&header.hash)
            .bind(&chain_work)
            .bind(header.version as i64)
            .bind(&header.merkle_root)
            .bind(header.time as i64)
            .bind(header.bits as i64)
            .bind(header.nonce as i64)
            .bind(&now)
            .bind(&now)
            .execute(&mut *tx)
            .await?;

            inserted += 1;
        }

        // Commit the transaction
        tx.commit().await?;

        if inserted > 0 {
            info!("Batch inserted {} headers", inserted);
        }

        Ok(inserted)
    }

    /// Update the chain tip to the header with the highest height
    ///
    /// Call this after `insert_headers_batch` to set the correct chain tip.
    pub async fn update_chain_tip_to_highest(&self) -> WalletResult<Option<LiveBlockHeader>> {
        // First, clear any existing chain tip
        sqlx::query("UPDATE chaintracks_live_headers SET is_chain_tip = 0 WHERE is_chain_tip = 1")
            .execute(&self.pool)
            .await?;

        // Find the header with the highest height among active headers
        let row = sqlx::query(
            r#"
            SELECT * FROM chaintracks_live_headers
            WHERE is_active = 1
            ORDER BY height DESC
            LIMIT 1
            "#,
        )
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => {
                let header = Self::row_to_header(&r);

                // Set it as the chain tip
                sqlx::query(
                    "UPDATE chaintracks_live_headers SET is_chain_tip = 1, updated_at = ? WHERE header_id = ?",
                )
                .bind(Utc::now().to_rfc3339())
                .bind(header.header_id.map(|v| v as i64))
                .execute(&self.pool)
                .await?;

                debug!(
                    "Updated chain tip to height {} hash {}",
                    header.height,
                    &header.hash[..header.hash.len().min(16)]
                );

                Ok(Some(header))
            }
            None => Ok(None),
        }
    }

    /// Get headers in a height range (inclusive), active chain only
    ///
    /// Returns headers ordered by height ascending.
    pub async fn get_headers_by_height_range(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> WalletResult<Vec<LiveBlockHeader>> {
        let rows = sqlx::query(
            r#"
            SELECT * FROM chaintracks_live_headers
            WHERE height >= ? AND height <= ? AND is_active = 1
            ORDER BY height ASC
            "#,
        )
        .bind(start_height as i64)
        .bind(end_height as i64)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(Self::row_to_header).collect())
    }

    /// Look up cumulative `chain_work` for `parent_height` inside an active SQLite
    /// transaction, checking bulk headers first and then active live headers.
    async fn fetch_parent_chain_work_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        parent_height: u32,
    ) -> WalletResult<Option<String>> {
        if let Some(work) = sqlx::query_scalar::<_, String>(
            "SELECT chain_work FROM chaintracks_bulk_headers WHERE height = ? LIMIT 1",
        )
        .bind(i64::from(parent_height))
        .fetch_optional(&mut **tx)
        .await?
        {
            return Ok(Some(work));
        }

        let live_work = sqlx::query_scalar::<_, String>(
            "SELECT chain_work FROM chaintracks_live_headers \
             WHERE height = ? AND is_active = 1 LIMIT 1",
        )
        .bind(i64::from(parent_height))
        .fetch_optional(&mut **tx)
        .await?;

        Ok(live_work)
    }

    /// Get all headers at a specific height (including forks)
    pub async fn get_headers_at_height(&self, height: u32) -> WalletResult<Vec<LiveBlockHeader>> {
        let rows = sqlx::query("SELECT * FROM chaintracks_live_headers WHERE height = ?")
            .bind(height as i64)
            .fetch_all(&self.pool)
            .await?;

        Ok(rows.iter().map(Self::row_to_header).collect())
    }

    /// Get active headers only
    pub async fn get_active_headers(&self) -> WalletResult<Vec<LiveBlockHeader>> {
        let rows = sqlx::query(
            "SELECT * FROM chaintracks_live_headers WHERE is_active = 1 ORDER BY height ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(Self::row_to_header).collect())
    }

    /// Get inactive (fork) headers only
    pub async fn get_fork_headers(&self) -> WalletResult<Vec<LiveBlockHeader>> {
        let rows = sqlx::query(
            "SELECT * FROM chaintracks_live_headers WHERE is_active = 0 ORDER BY height ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(Self::row_to_header).collect())
    }

    /// Find headers that build on a given hash (children)
    pub async fn find_children(&self, parent_hash: &str) -> WalletResult<Vec<LiveBlockHeader>> {
        let rows = sqlx::query("SELECT * FROM chaintracks_live_headers WHERE previous_hash = ?")
            .bind(parent_hash)
            .fetch_all(&self.pool)
            .await?;

        Ok(rows.iter().map(Self::row_to_header).collect())
    }

    /// Mark all headers at or above a height as inactive (for reorg handling)
    ///
    /// Returns the number of headers marked inactive.
    pub async fn mark_headers_inactive_above_height(&self, height: u32) -> WalletResult<u32> {
        let result = sqlx::query(
            "UPDATE chaintracks_live_headers SET is_active = 0, is_chain_tip = 0, updated_at = ? WHERE height >= ? AND is_active = 1",
        )
        .bind(Utc::now().to_rfc3339())
        .bind(height as i64)
        .execute(&self.pool)
        .await?;

        let count = result.rows_affected() as u32;
        if count > 0 {
            info!("Marked {} headers inactive above height {}", count, height);
        }

        Ok(count)
    }
}

#[async_trait]
impl ChaintracksStorageQuery for SqliteStorage {
    fn chain(&self) -> Chain {
        self.chain.clone()
    }

    fn live_height_threshold(&self) -> u32 {
        self.live_height_threshold
    }

    fn reorg_height_threshold(&self) -> u32 {
        self.reorg_height_threshold
    }

    async fn find_chain_tip_header(&self) -> WalletResult<Option<LiveBlockHeader>> {
        self.get_tip().await
    }

    async fn find_chain_tip_hash(&self) -> WalletResult<Option<String>> {
        Ok(self.get_tip().await?.map(|h| h.hash))
    }

    async fn find_header_for_height(&self, height: u32) -> WalletResult<Option<BlockHeader>> {
        // Live (active) window first.
        let row = sqlx::query(
            r#"
            SELECT * FROM chaintracks_live_headers
            WHERE height = ? AND is_active = 1
            LIMIT 1
            "#,
        )
        .bind(height as i64)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(r) = row {
            return Ok(Some(Self::row_to_header(&r).into()));
        }

        // Fall back to archived bulk storage so heights migrated out of the live
        // window remain reachable and still validate. Matches TS
        // `findHeaderForHeightOrUndefined`.
        let bulk = sqlx::query("SELECT * FROM chaintracks_bulk_headers WHERE height = ? LIMIT 1")
            .bind(height as i64)
            .fetch_optional(&self.pool)
            .await?;

        Ok(bulk.map(|r| Self::bulk_row_to_header(&r)))
    }

    async fn find_live_header_for_block_hash(
        &self,
        hash: &str,
    ) -> WalletResult<Option<LiveBlockHeader>> {
        let row = sqlx::query("SELECT * FROM chaintracks_live_headers WHERE hash = ?")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await?;

        Ok(row.map(|r| Self::row_to_header(&r)))
    }

    async fn find_header_for_block_hash(&self, hash: &str) -> WalletResult<Option<BlockHeader>> {
        if let Some(live) = self.find_live_header_for_block_hash(hash).await? {
            return Ok(Some(BlockHeader::from(live)));
        }
        let bulk = sqlx::query("SELECT * FROM chaintracks_bulk_headers WHERE hash = ? LIMIT 1")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await?;
        Ok(bulk.map(|r| Self::bulk_row_to_header(&r)))
    }

    async fn find_live_header_for_merkle_root(
        &self,
        merkle_root: &str,
    ) -> WalletResult<Option<LiveBlockHeader>> {
        let row = sqlx::query(
            r#"
            SELECT * FROM chaintracks_live_headers
            WHERE merkle_root = ? AND is_active = 1
            LIMIT 1
            "#,
        )
        .bind(merkle_root)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| Self::row_to_header(&r)))
    }

    async fn get_headers_bytes(&self, height: u32, count: u32) -> WalletResult<Vec<u8>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let end = u64::from(height) + u64::from(count);

        // Live (active) window rows in range.
        let live_rows = sqlx::query(
            r#"
            SELECT * FROM chaintracks_live_headers
            WHERE height >= ? AND height < ? AND is_active = 1
            ORDER BY height ASC
            "#,
        )
        .bind(i64::from(height))
        .bind(end as i64)
        .fetch_all(&self.pool)
        .await?;

        // Serialized 80-byte headers keyed by height, so a range spanning the
        // live/bulk boundary is emitted contiguously in ascending height order.
        // Live takes precedence over bulk at any shared height.
        let mut by_height: std::collections::BTreeMap<u32, [u8; 80]> =
            std::collections::BTreeMap::new();

        // Archived bulk rows in range fill the heights the live window no longer holds.
        let bulk_rows = sqlx::query(
            r#"
            SELECT * FROM chaintracks_bulk_headers
            WHERE height >= ? AND height < ?
            ORDER BY height ASC
            "#,
        )
        .bind(i64::from(height))
        .bind(end as i64)
        .fetch_all(&self.pool)
        .await?;

        for row in bulk_rows {
            let h = Self::bulk_row_to_header(&row);
            by_height.insert(
                h.height,
                Self::header_fields_to_bytes(
                    h.version,
                    &h.previous_hash,
                    &h.merkle_root,
                    h.time,
                    h.bits,
                    h.nonce,
                ),
            );
        }

        for row in live_rows {
            let header = Self::row_to_header(&row);
            by_height.insert(
                header.height,
                Self::header_fields_to_bytes(
                    header.version,
                    &header.previous_hash,
                    &header.merkle_root,
                    header.time,
                    header.bits,
                    header.nonce,
                ),
            );
        }

        let mut bytes = Vec::with_capacity(by_height.len() * 80);
        for header_bytes in by_height.values() {
            bytes.extend_from_slice(header_bytes);
        }

        Ok(bytes)
    }

    async fn get_live_headers(&self) -> WalletResult<Vec<LiveBlockHeader>> {
        let rows = sqlx::query("SELECT * FROM chaintracks_live_headers ORDER BY height DESC")
            .fetch_all(&self.pool)
            .await?;

        Ok(rows.iter().map(Self::row_to_header).collect())
    }

    async fn get_available_height_ranges(&self) -> WalletResult<Vec<HeightRange>> {
        // Contiguous height ranges covered by archived bulk storage via SQL
        // gaps-and-islands so we return one row per contiguous island instead
        // of materializing up to ~900,000 height rows in Rust memory.
        let rows: Vec<(i64, i64)> = sqlx::query_as(
            r#"
            SELECT MIN(height) AS low, MAX(height) AS high
            FROM (
                SELECT height, height - ROW_NUMBER() OVER (ORDER BY height) AS grp
                FROM chaintracks_bulk_headers
            )
            GROUP BY grp
            ORDER BY low ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(low, high)| HeightRange::new(low as u32, high as u32))
            .collect())
    }

    async fn find_live_height_range(&self) -> WalletResult<Option<HeightRange>> {
        let row: Option<(Option<i64>, Option<i64>)> = sqlx::query_as(
            r#"
            SELECT MIN(height), MAX(height)
            FROM chaintracks_live_headers
            WHERE is_active = 1
            "#,
        )
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some((Some(min), Some(max))) => Ok(Some(HeightRange::new(min as u32, max as u32))),
            _ => Ok(None),
        }
    }

    async fn find_common_ancestor(
        &self,
        header1: &LiveBlockHeader,
        header2: &LiveBlockHeader,
    ) -> WalletResult<Option<LiveBlockHeader>> {
        // Walk back from both headers until we find a common hash
        let mut h1 = Some(header1.clone());
        let mut h2 = Some(header2.clone());

        while let (Some(ref a), Some(ref b)) = (&h1, &h2) {
            if a.hash == b.hash {
                return Ok(h1);
            }

            // Move the higher one back
            match a.height.cmp(&b.height) {
                std::cmp::Ordering::Greater => {
                    h1 = if let Some(prev_id) = a.previous_header_id {
                        let row = sqlx::query(
                            "SELECT * FROM chaintracks_live_headers WHERE header_id = ?",
                        )
                        .bind(prev_id as i64)
                        .fetch_optional(&self.pool)
                        .await?;
                        row.map(|r| Self::row_to_header(&r))
                    } else {
                        None
                    };
                }
                std::cmp::Ordering::Less => {
                    h2 = if let Some(prev_id) = b.previous_header_id {
                        let row = sqlx::query(
                            "SELECT * FROM chaintracks_live_headers WHERE header_id = ?",
                        )
                        .bind(prev_id as i64)
                        .fetch_optional(&self.pool)
                        .await?;
                        row.map(|r| Self::row_to_header(&r))
                    } else {
                        None
                    };
                }
                std::cmp::Ordering::Equal => {
                    // Same height but different hashes - move both back
                    h1 = if let Some(prev_id) = a.previous_header_id {
                        let row = sqlx::query(
                            "SELECT * FROM chaintracks_live_headers WHERE header_id = ?",
                        )
                        .bind(prev_id as i64)
                        .fetch_optional(&self.pool)
                        .await?;
                        row.map(|r| Self::row_to_header(&r))
                    } else {
                        None
                    };

                    h2 = if let Some(prev_id) = b.previous_header_id {
                        let row = sqlx::query(
                            "SELECT * FROM chaintracks_live_headers WHERE header_id = ?",
                        )
                        .bind(prev_id as i64)
                        .fetch_optional(&self.pool)
                        .await?;
                        row.map(|r| Self::row_to_header(&r))
                    } else {
                        None
                    };
                }
            }
        }

        Ok(None)
    }

    async fn find_reorg_depth(&self, new_header: &LiveBlockHeader) -> WalletResult<u32> {
        let tip = self.get_tip().await?;
        match tip {
            None => Ok(0),
            Some(current_tip) => {
                if new_header.previous_hash == current_tip.hash {
                    // Extends current tip, no reorg
                    Ok(0)
                } else {
                    // Find common ancestor
                    let ancestor = self.find_common_ancestor(new_header, &current_tip).await?;
                    match ancestor {
                        Some(a) => Ok(current_tip.height.saturating_sub(a.height)),
                        None => Ok(0),
                    }
                }
            }
        }
    }
}

#[async_trait]
impl ChaintracksStorageIngest for SqliteStorage {
    async fn insert_header(&self, mut header: LiveBlockHeader) -> WalletResult<InsertHeaderResult> {
        let mut tx = self.pool.begin().await?;

        // Check for duplicate inside transaction
        let existing = sqlx::query("SELECT 1 FROM chaintracks_live_headers WHERE hash = ? LIMIT 1")
            .bind(&header.hash)
            .fetch_optional(&mut *tx)
            .await?;
        if existing.is_some() {
            tx.rollback().await?;
            return Ok(InsertHeaderResult {
                added: false,
                dupe: true,
                ..Default::default()
            });
        }

        // Find previous header inside transaction
        let previous_header = if header.height > 0 || header.previous_hash != "0".repeat(64) {
            let row = sqlx::query("SELECT * FROM chaintracks_live_headers WHERE hash = ?")
                .bind(&header.previous_hash)
                .fetch_optional(&mut *tx)
                .await?;
            row.map(|r| Self::row_to_header(&r))
        } else {
            None
        };

        // Accumulate cumulative chain work from the parent. Storage is
        // authoritative for chain_work — it always derives the cumulative value
        // (TS `addWork(oneBack.chainWork, convertBitsToWork(header.bits))`),
        // with genesis / the first live header carrying its own work.
        let block_work = calculate_work(header.bits);
        header.chain_work = match &previous_header {
            Some(parent) => add_work(&parent.chain_work, &block_work),
            None => block_work,
        };

        let previous_header_id_i64: Option<i64> = previous_header
            .as_ref()
            .and_then(|h| h.header_id.map(|v| v as i64));

        // Get current tip inside transaction
        let current_tip = sqlx::query(
            r#"
            SELECT * FROM chaintracks_live_headers
            WHERE is_chain_tip = 1
            LIMIT 1
            "#,
        )
        .fetch_optional(&mut *tx)
        .await?
        .map(|r| Self::row_to_header(&r));

        // Determine if this becomes the new tip. Fork choice is by cumulative
        // work, not height (TS `isMoreWork(chainWork, priorTip.chainWork)`).
        let becomes_tip = match &current_tip {
            None => true,
            Some(tip) => is_more_work(&header.chain_work, &tip.chain_work),
        };

        // Insert the header with is_active = 0, is_chain_tip = 0 BEFORE handle_reorg_tx so
        // reorg deactivation queries (`WHERE is_active = 1 AND height > ancestor`) NEVER match
        // or deactivate the newly inserted tip.
        let now = Utc::now().to_rfc3339();
        let result = sqlx::query(
            r#"
            INSERT INTO chaintracks_live_headers (
                previous_header_id, previous_hash, height, is_active, is_chain_tip,
                hash, chain_work, version, merkle_root, time, bits, nonce,
                created_at, updated_at
            )
            VALUES (?, ?, ?, 0, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(previous_header_id_i64)
        .bind(&header.previous_hash)
        .bind(header.height as i64)
        .bind(&header.hash)
        .bind(&header.chain_work)
        .bind(header.version as i64)
        .bind(&header.merkle_root)
        .bind(header.time as i64)
        .bind(header.bits as i64)
        .bind(header.nonce as i64)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await?;

        let header_id = result.last_insert_rowid();
        header.header_id = Some(header_id as u64);
        header.previous_header_id = previous_header_id_i64.map(|v| v as u64);

        let mut insert_result = InsertHeaderResult {
            added: true,
            no_prev: previous_header.is_none() && header.height > 0,
            no_tip: current_tip.is_none(),
            is_active_tip: false,
            ..Default::default()
        };

        // Handle chain tip changes atomically within the same transaction
        if becomes_tip {
            let mut reorg_aborted = false;

            if let Some(ref tip) = current_tip {
                if header.previous_hash != tip.hash {
                    // This is a reorg
                    match self.handle_reorg_tx(&mut tx, &header, tip).await? {
                        Some(deactivated) => {
                            insert_result.reorg_depth = deactivated.len() as u32;
                            insert_result.deactivated_headers =
                                deactivated.into_iter().map(BlockHeader::from).collect();
                            insert_result.prior_tip = Some(BlockHeader::from(tip.clone()));
                        }
                        None => {
                            // Fail-closed: no common ancestor found; keep existing tip intact.
                            insert_result.no_active_ancestor = true;
                            reorg_aborted = true;
                        }
                    }
                } else {
                    insert_result.prior_tip = Some(BlockHeader::from(tip.clone()));
                }
            }

            if !reorg_aborted {
                Self::set_tip_tx(&mut tx, header_id).await?;
                insert_result.is_active_tip = true;
            }
        }

        tx.commit().await?;

        debug!(
            "Inserted header at height {} with hash {}",
            header.height,
            &header.hash[..header.hash.len().min(16)]
        );

        Ok(insert_result)
    }

    async fn insert_bulk_headers_batch(&self, headers: &[BlockHeader]) -> WalletResult<u32> {
        if headers.is_empty() {
            return Ok(0);
        }

        // Ensure headers are processed in ascending height order so cumulative
        // `chain_work` accumulates accurately from the parent block.
        let sorted_owned: Vec<BlockHeader>;
        let ordered: &[BlockHeader] = if headers.windows(2).all(|w| w[0].height <= w[1].height) {
            headers
        } else {
            sorted_owned = {
                let mut v = headers.to_vec();
                v.sort_by_key(|h| h.height);
                v
            };
            &sorted_owned
        };

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let now = Utc::now().to_rfc3339();

        // Pre-compute cumulative chain_work for each header in ascending height order.
        let mut prev_height_work: Option<(u32, String)> = None;
        let mut rows: Vec<(&BlockHeader, String)> = Vec::with_capacity(ordered.len());

        for h in ordered {
            let parent_work: Option<String> = if h.height == 0 {
                None
            } else if let Some((ph, ref pw)) = prev_height_work {
                if ph == h.height - 1 {
                    Some(pw.clone())
                } else {
                    Self::fetch_parent_chain_work_tx(&mut tx, h.height - 1).await?
                }
            } else {
                Self::fetch_parent_chain_work_tx(&mut tx, h.height - 1).await?
            };

            let block_work = calculate_work(h.bits);
            let cumulative_work = match parent_work {
                Some(ref pw) if !pw.is_empty() => add_work(pw, &block_work),
                _ => block_work,
            };
            prev_height_work = Some((h.height, cumulative_work.clone()));
            rows.push((h, cumulative_work));
        }

        // Batch into multi-row VALUES chunks (90 rows * 10 cols = 900 binds,
        // safely below SQLite's 999 legacy bind-parameter limit).
        const CHUNK_ROWS: usize = 90;
        let mut inserted: u32 = 0;

        for chunk in rows.chunks(CHUNK_ROWS) {
            let mut sql = String::from(
                "INSERT OR IGNORE INTO chaintracks_bulk_headers \
                 (height, hash, previous_hash, merkle_root, chain_work, \
                  version, time, bits, nonce, created_at) VALUES ",
            );
            for (idx, _) in chunk.iter().enumerate() {
                if idx > 0 {
                    sql.push(',');
                }
                sql.push_str("(?,?,?,?,?,?,?,?,?,?)");
            }

            let mut query = sqlx::query(&sql);
            for (h, work) in chunk {
                query = query
                    .bind(i64::from(h.height))
                    .bind(&h.hash)
                    .bind(&h.previous_hash)
                    .bind(&h.merkle_root)
                    .bind(work)
                    .bind(i64::from(h.version))
                    .bind(i64::from(h.time))
                    .bind(i64::from(h.bits))
                    .bind(i64::from(h.nonce))
                    .bind(&now);
            }

            let res = query.execute(&mut *tx).await?;
            inserted += res.rows_affected() as u32;
        }

        tx.commit().await?;
        Ok(inserted)
    }

    async fn prune_live_block_headers(&self, active_tip_height: u32) -> WalletResult<u32> {
        let threshold = active_tip_height.saturating_sub(self.live_height_threshold);

        // First, clear previous_header_id references for headers that will be pruned
        // This prevents foreign key constraint violations
        sqlx::query(
            r#"
            UPDATE chaintracks_live_headers
            SET previous_header_id = NULL
            WHERE previous_header_id IN (
                SELECT header_id FROM chaintracks_live_headers
                WHERE is_active = 0 AND height < ?
            )
            "#,
        )
        .bind(threshold as i64)
        .execute(&self.pool)
        .await?;

        // Now delete the inactive headers below threshold
        let result = sqlx::query(
            r#"
            DELETE FROM chaintracks_live_headers
            WHERE is_active = 0 AND height < ?
            "#,
        )
        .bind(threshold as i64)
        .execute(&self.pool)
        .await?;

        let count = result.rows_affected() as u32;
        if count > 0 {
            info!(
                "Pruned {} inactive headers below height {}",
                count, threshold
            );
        }

        Ok(count)
    }

    async fn migrate_live_to_bulk(&self, count: u32) -> WalletResult<u32> {
        if count == 0 {
            return Ok(0);
        }

        // Acquire the SQLite write lock BEFORE reading the tip and candidates so no
        // concurrent reorg can interleave between snapshot selection, bulk archival,
        // and live-window deletion.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        // Never migrate the current chain tip: leaving it in the live window
        // keeps fork-choice and tip invariants intact (fail-closed). Candidates
        // are the oldest `count` *active* headers strictly below the tip height.
        let tip_height: i64 = match sqlx::query_scalar(
            "SELECT height FROM chaintracks_live_headers WHERE is_chain_tip = 1 LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?
        {
            Some(height) => height,
            None => {
                tx.rollback().await?;
                return Ok(0);
            }
        };

        let candidates = sqlx::query(
            r#"
            SELECT * FROM chaintracks_live_headers
            WHERE is_active = 1 AND height < ?
            ORDER BY height ASC
            LIMIT ?
            "#,
        )
        .bind(tip_height)
        .bind(i64::from(count))
        .fetch_all(&mut *tx)
        .await?;

        if candidates.is_empty() {
            tx.rollback().await?;
            return Ok(0);
        }

        let now = Utc::now().to_rfc3339();
        let headers: Vec<LiveBlockHeader> = candidates.iter().map(Self::row_to_header).collect();
        let max_height: u32 = headers.iter().map(|h| h.height).max().unwrap_or(0);
        let migrated: u32 = headers.len() as u32;

        // Defensive invariant: never archive/delete at or above the current tip height.
        if i64::from(max_height) >= tip_height {
            tx.rollback().await?;
            return Ok(0);
        }

        // Archive confirmed headers into bulk storage in multi-row chunks (idempotent per height).
        const CHUNK_ROWS: usize = 90;
        for chunk in headers.chunks(CHUNK_ROWS) {
            let mut sql = String::from(
                "INSERT OR REPLACE INTO chaintracks_bulk_headers \
                 (height, hash, previous_hash, merkle_root, chain_work, \
                  version, time, bits, nonce, created_at) VALUES ",
            );
            for (idx, _) in chunk.iter().enumerate() {
                if idx > 0 {
                    sql.push(',');
                }
                sql.push_str("(?,?,?,?,?,?,?,?,?,?)");
            }
            let mut query = sqlx::query(&sql);
            for h in chunk {
                query = query
                    .bind(i64::from(h.height))
                    .bind(&h.hash)
                    .bind(&h.previous_hash)
                    .bind(&h.merkle_root)
                    .bind(&h.chain_work)
                    .bind(i64::from(h.version))
                    .bind(i64::from(h.time))
                    .bind(i64::from(h.bits))
                    .bind(i64::from(h.nonce))
                    .bind(&now);
            }
            query.execute(&mut *tx).await?;
        }

        // Remove every live header at or below the highest migrated height —
        // active (now archived) and any stale forks alike — atomically in the
        // same transaction (FK-safe). Mirrors TS `deleteOlderLiveBlockHeaders(...)`.
        sqlx::query(
            r#"
            UPDATE chaintracks_live_headers
            SET previous_header_id = NULL
            WHERE previous_header_id IN (
                SELECT header_id FROM chaintracks_live_headers
                WHERE height <= ?
            )
            "#,
        )
        .bind(i64::from(max_height))
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM chaintracks_live_headers WHERE height <= ? AND is_chain_tip = 0")
            .bind(i64::from(max_height))
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;

        info!(
            "Migrated {} live headers (through height {}) to bulk storage",
            migrated, max_height
        );

        Ok(migrated)
    }

    async fn delete_older_live_block_headers(&self, max_height: u32) -> WalletResult<u32> {
        // First, clear previous_header_id references to prevent FK constraint violations
        sqlx::query(
            r#"
            UPDATE chaintracks_live_headers
            SET previous_header_id = NULL
            WHERE previous_header_id IN (
                SELECT header_id FROM chaintracks_live_headers
                WHERE height <= ?
            )
            "#,
        )
        .bind(max_height as i64)
        .execute(&self.pool)
        .await?;

        // Now delete the headers
        let result = sqlx::query("DELETE FROM chaintracks_live_headers WHERE height <= ?")
            .bind(max_height as i64)
            .execute(&self.pool)
            .await?;

        let count = result.rows_affected() as u32;
        if count > 0 {
            warn!(
                "Deleted {} headers at or below height {}",
                count, max_height
            );
        }

        Ok(count)
    }

    async fn make_available(&self) -> WalletResult<()> {
        let mut available = self.available.write().map_err(|_| {
            WalletError::Internal("chaintracks sqlite availability lock poisoned".to_string())
        })?;
        *available = true;
        Ok(())
    }

    async fn migrate_latest(&self) -> WalletResult<()> {
        self.create_tables().await
    }

    async fn drop_all_data(&self) -> WalletResult<()> {
        sqlx::query("DELETE FROM chaintracks_live_headers")
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM chaintracks_bulk_headers")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn destroy(&self) -> WalletResult<()> {
        if let Ok(mut available) = self.available.write() {
            *available = false;
        }
        self.pool.close().await;
        Ok(())
    }
}

#[async_trait]
impl ChaintracksStorage for SqliteStorage {
    fn storage_type(&self) -> &str {
        "sqlite"
    }

    async fn is_available(&self) -> bool {
        *self
            .available
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn create_test_storage() -> SqliteStorage {
        let storage = SqliteStorage::in_memory(Chain::Test).await.unwrap();
        storage.migrate_latest().await.unwrap();
        storage.make_available().await.unwrap();
        storage
    }

    fn create_test_header(height: u32, prev_hash: &str, hash: &str) -> LiveBlockHeader {
        LiveBlockHeader {
            header_id: None,
            previous_header_id: None,
            previous_hash: prev_hash.to_string(),
            height,
            is_active: false,
            is_chain_tip: false,
            hash: hash.to_string(),
            chain_work: "".to_string(),
            version: 1,
            merkle_root: format!("merkle_{hash}"),
            time: 1234567890 + height,
            bits: 0x1d00ffff,
            nonce: 12345,
        }
    }

    /// Header with explicit difficulty `bits` (empty chain_work; storage
    /// computes the cumulative value). Used by the fork-choice-by-work tests.
    fn header_bits(height: u32, prev_hash: &str, hash: &str, bits: u32) -> LiveBlockHeader {
        let mut h = create_test_header(height, prev_hash, hash);
        h.bits = bits;
        h
    }

    // Compact difficulty values whose work differs by ~65536x (compact exponent
    // 0x1b vs 0x1d), so a couple of high-difficulty blocks outweigh many low ones.
    const LOW_BITS: u32 = 0x1d00ffff;
    const HIGH_BITS: u32 = 0x1b00ffff;

    #[tokio::test]
    async fn test_storage_type() {
        let storage = create_test_storage().await;
        assert_eq!(storage.storage_type(), "sqlite");
    }

    #[tokio::test]
    async fn test_is_available() {
        let storage = create_test_storage().await;
        assert!(storage.is_available().await);
    }

    #[tokio::test]
    async fn test_insert_header() {
        let storage = create_test_storage().await;

        let header = create_test_header(0, &"0".repeat(64), "hash_0");
        let result = storage.insert_header(header).await.unwrap();

        assert!(result.added);
        assert!(!result.dupe);
        assert!(result.is_active_tip);
        assert!(result.no_tip);
    }

    #[tokio::test]
    async fn test_duplicate_detection() {
        let storage = create_test_storage().await;

        let header = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(header.clone()).await.unwrap();

        let result = storage.insert_header(header).await.unwrap();
        assert!(!result.added);
        assert!(result.dupe);
    }

    #[tokio::test]
    async fn test_find_by_hash() {
        let storage = create_test_storage().await;

        let header = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(header).await.unwrap();

        let found = storage
            .find_live_header_for_block_hash("hash_0")
            .await
            .unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().height, 0);
    }

    #[tokio::test]
    async fn test_find_by_height() {
        let storage = create_test_storage().await;

        let header = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(header).await.unwrap();

        let found = storage.find_header_for_height(0).await.unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().hash, "hash_0");
    }

    #[tokio::test]
    async fn test_chain_growth() {
        let storage = create_test_storage().await;

        // Insert genesis
        let genesis = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(genesis).await.unwrap();

        // Insert block 1
        let block1 = create_test_header(1, "hash_0", "hash_1");
        let result = storage.insert_header(block1).await.unwrap();

        assert!(result.added);
        assert!(result.is_active_tip);
        assert_eq!(result.reorg_depth, 0);

        // Verify tip
        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(tip.height, 1);
        assert_eq!(tip.hash, "hash_1");
    }

    #[tokio::test]
    async fn test_find_merkle_root() {
        let storage = create_test_storage().await;

        let header = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(header).await.unwrap();

        let found = storage
            .find_live_header_for_merkle_root("merkle_hash_0")
            .await
            .unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().hash, "hash_0");
    }

    #[tokio::test]
    async fn test_prune_inactive() {
        let storage = create_test_storage().await;

        // Insert a chain of headers
        let genesis = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(genesis).await.unwrap();

        let block1 = create_test_header(1, "hash_0", "hash_1");
        storage.insert_header(block1).await.unwrap();

        // Manually mark genesis as inactive (simulating a reorg)
        sqlx::query("UPDATE chaintracks_live_headers SET is_active = 0 WHERE hash = 'hash_0'")
            .execute(storage.pool())
            .await
            .unwrap();

        // Prune with tip at height 2002 (threshold 2000)
        let pruned = storage.prune_live_block_headers(2002).await.unwrap();

        // Genesis (height 0) should be pruned since it's inactive and below threshold
        assert_eq!(pruned, 1);
    }

    #[tokio::test]
    async fn test_drop_all_data() {
        let storage = create_test_storage().await;

        let header = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(header).await.unwrap();

        assert_eq!(storage.header_count().await.unwrap(), 1);

        storage.drop_all_data().await.unwrap();

        assert_eq!(storage.header_count().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_find_live_height_range() {
        let storage = create_test_storage().await;

        // Empty storage
        let range = storage.find_live_height_range().await.unwrap();
        assert!(range.is_none());

        // Insert headers
        let genesis = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(genesis).await.unwrap();

        let block1 = create_test_header(1, "hash_0", "hash_1");
        storage.insert_header(block1).await.unwrap();

        let block2 = create_test_header(2, "hash_1", "hash_2");
        storage.insert_header(block2).await.unwrap();

        let range = storage.find_live_height_range().await.unwrap().unwrap();
        assert_eq!(range.low, 0);
        assert_eq!(range.high, 2);
    }

    #[tokio::test]
    async fn test_get_headers_bytes() {
        let storage = create_test_storage().await;

        // Insert genesis
        let genesis = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(genesis).await.unwrap();

        // Get header bytes
        let bytes = storage.get_headers_bytes(0, 1).await.unwrap();

        // Each header is 80 bytes
        assert_eq!(bytes.len(), 80);
    }

    #[tokio::test]
    async fn test_live_header_exists() {
        let storage = create_test_storage().await;

        // Initially doesn't exist
        assert!(!storage.live_header_exists("hash_0").await.unwrap());

        // Insert header
        let header = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(header).await.unwrap();

        // Now exists
        assert!(storage.live_header_exists("hash_0").await.unwrap());
        assert!(!storage.live_header_exists("nonexistent").await.unwrap());
    }

    #[tokio::test]
    async fn test_find_headers_for_height_less_than_or_equal_sorted() {
        let storage = create_test_storage().await;

        // Insert several headers
        for i in 0..5 {
            let prev_hash = if i == 0 {
                "0".repeat(64)
            } else {
                format!("hash_{}", i - 1)
            };
            let header = create_test_header(i, &prev_hash, &format!("hash_{i}"));
            storage.insert_header(header).await.unwrap();
        }

        // Find headers at or below height 2
        let headers = storage
            .find_headers_for_height_less_than_or_equal_sorted(2, 10)
            .await
            .unwrap();

        assert_eq!(headers.len(), 3); // heights 0, 1, 2
        assert_eq!(headers[0].height, 0);
        assert_eq!(headers[1].height, 1);
        assert_eq!(headers[2].height, 2);
    }

    #[tokio::test]
    async fn test_find_headers_with_limit() {
        let storage = create_test_storage().await;

        // Insert several headers
        for i in 0..10 {
            let prev_hash = if i == 0 {
                "0".repeat(64)
            } else {
                format!("hash_{}", i - 1)
            };
            let header = create_test_header(i, &prev_hash, &format!("hash_{i}"));
            storage.insert_header(header).await.unwrap();
        }

        // Find with limit
        let headers = storage
            .find_headers_for_height_less_than_or_equal_sorted(9, 3)
            .await
            .unwrap();

        assert_eq!(headers.len(), 3);
    }

    #[tokio::test]
    async fn test_delete_live_headers_by_ids() {
        let storage = create_test_storage().await;

        // Insert headers
        let h0 = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(h0).await.unwrap();

        let h1 = create_test_header(1, "hash_0", "hash_1");
        storage.insert_header(h1).await.unwrap();

        let h2 = create_test_header(2, "hash_1", "hash_2");
        storage.insert_header(h2).await.unwrap();

        assert_eq!(storage.header_count().await.unwrap(), 3);

        // Get the IDs
        let header0 = storage
            .find_live_header_for_block_hash("hash_0")
            .await
            .unwrap()
            .unwrap();
        let header1 = storage
            .find_live_header_for_block_hash("hash_1")
            .await
            .unwrap()
            .unwrap();

        // Delete headers 0 and 1
        let deleted = storage
            .delete_live_headers_by_ids(&[header0.header_id.unwrap(), header1.header_id.unwrap()])
            .await
            .unwrap();

        assert_eq!(deleted, 2);
        assert_eq!(storage.header_count().await.unwrap(), 1);

        // Verify remaining header
        let remaining = storage
            .find_live_header_for_block_hash("hash_2")
            .await
            .unwrap();
        assert!(remaining.is_some());
    }

    #[tokio::test]
    async fn test_delete_empty_ids() {
        let storage = create_test_storage().await;

        let deleted = storage.delete_live_headers_by_ids(&[]).await.unwrap();
        assert_eq!(deleted, 0);
    }

    #[tokio::test]
    async fn test_set_chain_tip_by_id() {
        let storage = create_test_storage().await;

        let header = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(header).await.unwrap();

        let h = storage
            .find_live_header_for_block_hash("hash_0")
            .await
            .unwrap()
            .unwrap();
        assert!(h.is_chain_tip);

        // Clear chain tip
        storage
            .set_chain_tip_by_id(h.header_id.unwrap(), false)
            .await
            .unwrap();

        let h = storage
            .find_live_header_for_block_hash("hash_0")
            .await
            .unwrap()
            .unwrap();
        assert!(!h.is_chain_tip);

        // Set it back
        storage
            .set_chain_tip_by_id(h.header_id.unwrap(), true)
            .await
            .unwrap();

        let h = storage
            .find_live_header_for_block_hash("hash_0")
            .await
            .unwrap()
            .unwrap();
        assert!(h.is_chain_tip);
    }

    #[tokio::test]
    async fn test_set_active_by_id() {
        let storage = create_test_storage().await;

        let header = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(header).await.unwrap();

        let h = storage
            .find_live_header_for_block_hash("hash_0")
            .await
            .unwrap()
            .unwrap();
        assert!(h.is_active);

        // Mark inactive
        storage
            .set_active_by_id(h.header_id.unwrap(), false)
            .await
            .unwrap();

        let h = storage
            .find_live_header_for_block_hash("hash_0")
            .await
            .unwrap()
            .unwrap();
        assert!(!h.is_active);
    }

    #[tokio::test]
    async fn test_batch_insert() {
        let storage = create_test_storage().await;

        // Create batch of headers
        let mut headers = Vec::new();
        for i in 0..100 {
            let prev_hash = if i == 0 {
                "0".repeat(64)
            } else {
                format!("hash_{:04}", i - 1)
            };
            headers.push(create_test_header(i, &prev_hash, &format!("hash_{i:04}")));
        }

        // Batch insert
        let inserted = storage.insert_headers_batch(&headers).await.unwrap();
        assert_eq!(inserted, 100);
        assert_eq!(storage.header_count().await.unwrap(), 100);

        // Update chain tip
        let tip = storage
            .update_chain_tip_to_highest()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tip.height, 99);
    }

    #[tokio::test]
    async fn test_batch_insert_with_duplicates() {
        let storage = create_test_storage().await;

        // Insert some headers first
        let h0 = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(h0).await.unwrap();

        let h1 = create_test_header(1, "hash_0", "hash_1");
        storage.insert_header(h1).await.unwrap();

        // Batch insert with duplicates
        let headers = vec![
            create_test_header(0, &"0".repeat(64), "hash_0"), // duplicate
            create_test_header(1, "hash_0", "hash_1"),        // duplicate
            create_test_header(2, "hash_1", "hash_2"),        // new
            create_test_header(3, "hash_2", "hash_3"),        // new
        ];

        let inserted = storage.insert_headers_batch(&headers).await.unwrap();
        assert_eq!(inserted, 2); // Only 2 new headers
        assert_eq!(storage.header_count().await.unwrap(), 4);
    }

    #[tokio::test]
    async fn test_batch_insert_empty() {
        let storage = create_test_storage().await;

        let inserted = storage.insert_headers_batch(&[]).await.unwrap();
        assert_eq!(inserted, 0);
    }

    #[tokio::test]
    async fn test_update_chain_tip_to_highest() {
        let storage = create_test_storage().await;

        // Insert headers without setting tip
        let headers = vec![
            create_test_header(0, &"0".repeat(64), "hash_0"),
            create_test_header(1, "hash_0", "hash_1"),
            create_test_header(2, "hash_1", "hash_2"),
        ];

        storage.insert_headers_batch(&headers).await.unwrap();

        // Chain tip should be none or not the highest yet
        // Update to highest
        let tip = storage
            .update_chain_tip_to_highest()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tip.height, 2);
        assert_eq!(tip.hash, "hash_2");

        // Verify tip is set
        let fetched_tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(fetched_tip.height, 2);
    }

    #[tokio::test]
    async fn test_update_chain_tip_empty_storage() {
        let storage = create_test_storage().await;

        let tip = storage.update_chain_tip_to_highest().await.unwrap();
        assert!(tip.is_none());
    }

    #[tokio::test]
    async fn test_get_headers_by_height_range() {
        let storage = create_test_storage().await;

        // Insert headers
        for i in 0..10 {
            let prev_hash = if i == 0 {
                "0".repeat(64)
            } else {
                format!("hash_{}", i - 1)
            };
            let header = create_test_header(i, &prev_hash, &format!("hash_{i}"));
            storage.insert_header(header).await.unwrap();
        }

        // Get range
        let headers = storage.get_headers_by_height_range(3, 7).await.unwrap();

        assert_eq!(headers.len(), 5);
        assert_eq!(headers[0].height, 3);
        assert_eq!(headers[4].height, 7);
    }

    #[tokio::test]
    async fn test_get_headers_at_height() {
        let storage = create_test_storage().await;

        let h0 = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(h0).await.unwrap();

        let headers = storage.get_headers_at_height(0).await.unwrap();
        assert_eq!(headers.len(), 1);

        let headers = storage.get_headers_at_height(1).await.unwrap();
        assert!(headers.is_empty());
    }

    #[tokio::test]
    async fn test_get_active_headers() {
        let storage = create_test_storage().await;

        // Insert chain
        for i in 0..3 {
            let prev_hash = if i == 0 {
                "0".repeat(64)
            } else {
                format!("hash_{}", i - 1)
            };
            let header = create_test_header(i, &prev_hash, &format!("hash_{i}"));
            storage.insert_header(header).await.unwrap();
        }

        // Mark one as inactive
        let h1 = storage
            .find_live_header_for_block_hash("hash_1")
            .await
            .unwrap()
            .unwrap();
        storage
            .set_active_by_id(h1.header_id.unwrap(), false)
            .await
            .unwrap();

        let active = storage.get_active_headers().await.unwrap();
        assert_eq!(active.len(), 2);
    }

    #[tokio::test]
    async fn test_get_fork_headers() {
        let storage = create_test_storage().await;

        // Insert chain
        for i in 0..3 {
            let prev_hash = if i == 0 {
                "0".repeat(64)
            } else {
                format!("hash_{}", i - 1)
            };
            let header = create_test_header(i, &prev_hash, &format!("hash_{i}"));
            storage.insert_header(header).await.unwrap();
        }

        // Initially no forks
        let forks = storage.get_fork_headers().await.unwrap();
        assert!(forks.is_empty());

        // Mark one as inactive (simulated fork)
        let h1 = storage
            .find_live_header_for_block_hash("hash_1")
            .await
            .unwrap()
            .unwrap();
        storage
            .set_active_by_id(h1.header_id.unwrap(), false)
            .await
            .unwrap();

        let forks = storage.get_fork_headers().await.unwrap();
        assert_eq!(forks.len(), 1);
        assert_eq!(forks[0].hash, "hash_1");
    }

    #[tokio::test]
    async fn test_find_children() {
        let storage = create_test_storage().await;

        let h0 = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(h0).await.unwrap();

        let h1 = create_test_header(1, "hash_0", "hash_1");
        storage.insert_header(h1).await.unwrap();

        let children = storage.find_children("hash_0").await.unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].hash, "hash_1");

        let no_children = storage.find_children("hash_1").await.unwrap();
        assert!(no_children.is_empty());
    }

    #[tokio::test]
    async fn test_mark_headers_inactive_above_height() {
        let storage = create_test_storage().await;

        // Insert chain
        for i in 0..5 {
            let prev_hash = if i == 0 {
                "0".repeat(64)
            } else {
                format!("hash_{}", i - 1)
            };
            let header = create_test_header(i, &prev_hash, &format!("hash_{i}"));
            storage.insert_header(header).await.unwrap();
        }

        // Mark headers at or above height 3 as inactive
        let marked = storage.mark_headers_inactive_above_height(3).await.unwrap();
        assert_eq!(marked, 2); // heights 3 and 4

        // Verify
        let h2 = storage
            .find_live_header_for_block_hash("hash_2")
            .await
            .unwrap()
            .unwrap();
        assert!(h2.is_active);

        let h3 = storage
            .find_live_header_for_block_hash("hash_3")
            .await
            .unwrap()
            .unwrap();
        assert!(!h3.is_active);

        let h4 = storage
            .find_live_header_for_block_hash("hash_4")
            .await
            .unwrap()
            .unwrap();
        assert!(!h4.is_active);
    }

    #[tokio::test]
    async fn test_reorg_handling() {
        let storage = create_test_storage().await;

        // Build main chain: 0 -> 1 -> 2
        let h0 = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(h0).await.unwrap();

        let h1 = create_test_header(1, "hash_0", "hash_1");
        storage.insert_header(h1).await.unwrap();

        let h2 = create_test_header(2, "hash_1", "hash_2");
        storage.insert_header(h2).await.unwrap();

        // Verify tip is at height 2
        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(tip.height, 2);

        // Create a competing chain: 0 -> 1' -> 2' -> 3'
        // First we need to manually insert a fork at height 1
        // Fork header at height 1, same previous as original h1
        let fork1 = create_test_header(1, "hash_0", "fork_hash_1");
        // This won't become tip because same height as existing tip chain

        // Create fork chain that's longer
        let fork2 = create_test_header(2, "fork_hash_1", "fork_hash_2");
        let fork3 = create_test_header(3, "fork_hash_2", "fork_hash_3");

        // Insert fork headers
        storage.insert_header(fork1).await.unwrap();
        storage.insert_header(fork2).await.unwrap();

        // Fork 3 should trigger reorg since it's higher than current tip
        let result = storage.insert_header(fork3).await.unwrap();
        assert!(result.added);
        assert!(result.is_active_tip);
        assert!(result.reorg_depth > 0);

        // Verify new tip
        let new_tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(new_tip.height, 3);
        assert_eq!(new_tip.hash, "fork_hash_3");
    }

    #[tokio::test]
    async fn test_empty_database_queries() {
        let storage = create_test_storage().await;

        // All queries should handle empty database gracefully
        assert!(storage.find_chain_tip_header().await.unwrap().is_none());
        assert!(storage.find_chain_tip_hash().await.unwrap().is_none());
        assert!(storage.find_header_for_height(0).await.unwrap().is_none());
        assert!(storage
            .find_live_header_for_block_hash("any")
            .await
            .unwrap()
            .is_none());
        assert!(storage
            .find_live_header_for_merkle_root("any")
            .await
            .unwrap()
            .is_none());
        assert!(storage.get_headers_bytes(0, 10).await.unwrap().is_empty());
        assert!(storage.get_live_headers().await.unwrap().is_empty());
        assert!(storage.find_live_height_range().await.unwrap().is_none());
        assert_eq!(storage.header_count().await.unwrap(), 0);
        assert!(!storage.live_header_exists("any").await.unwrap());
        assert!(storage
            .get_headers_by_height_range(0, 10)
            .await
            .unwrap()
            .is_empty());
        assert!(storage.get_headers_at_height(0).await.unwrap().is_empty());
        assert!(storage.get_active_headers().await.unwrap().is_empty());
        assert!(storage.get_fork_headers().await.unwrap().is_empty());
        assert!(storage.find_children("any").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_common_ancestor_detection() {
        let storage = create_test_storage().await;

        // Build chain: 0 -> 1 -> 2
        for i in 0..3 {
            let prev_hash = if i == 0 {
                "0".repeat(64)
            } else {
                format!("hash_{}", i - 1)
            };
            let header = create_test_header(i, &prev_hash, &format!("hash_{i}"));
            storage.insert_header(header).await.unwrap();
        }

        let h0 = storage
            .find_live_header_for_block_hash("hash_0")
            .await
            .unwrap()
            .unwrap();
        let h2 = storage
            .find_live_header_for_block_hash("hash_2")
            .await
            .unwrap()
            .unwrap();

        let ancestor = storage
            .find_common_ancestor(&h0, &h2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ancestor.hash, "hash_0");
    }

    #[tokio::test]
    async fn test_reorg_depth_calculation() {
        let storage = create_test_storage().await;

        // Build chain: 0 -> 1 -> 2
        for i in 0..3 {
            let prev_hash = if i == 0 {
                "0".repeat(64)
            } else {
                format!("hash_{}", i - 1)
            };
            let header = create_test_header(i, &prev_hash, &format!("hash_{i}"));
            storage.insert_header(header).await.unwrap();
        }

        // A new header extending the tip has 0 reorg depth
        let extending = create_test_header(3, "hash_2", "hash_3");
        let depth = storage
            .find_reorg_depth(&LiveBlockHeader {
                previous_hash: "hash_2".to_string(),
                ..extending
            })
            .await
            .unwrap();
        assert_eq!(depth, 0);
    }

    #[tokio::test]
    async fn test_batch_insert_large() {
        let storage = create_test_storage().await;

        // Create a large batch (simulating bulk ingestor)
        let mut headers = Vec::new();
        for i in 0..1000 {
            let prev_hash = if i == 0 {
                "0".repeat(64)
            } else {
                format!("hash_{:06}", i - 1)
            };
            headers.push(create_test_header(i, &prev_hash, &format!("hash_{i:06}")));
        }

        let inserted = storage.insert_headers_batch(&headers).await.unwrap();
        assert_eq!(inserted, 1000);

        // Update chain tip
        let tip = storage
            .update_chain_tip_to_highest()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tip.height, 999);

        // Verify some lookups
        let h500 = storage.find_header_for_height(500).await.unwrap().unwrap();
        assert_eq!(h500.height, 500);
    }

    #[tokio::test]
    async fn test_headers_bytes_multiple() {
        let storage = create_test_storage().await;

        // Insert a chain
        for i in 0..3 {
            let prev_hash = if i == 0 {
                "0".repeat(64)
            } else {
                format!("{:064x}", i - 1)
            };
            let mut header = create_test_header(i, &prev_hash, &format!("{i:064x}"));
            header.merkle_root = format!("{:064x}", i + 100);
            storage.insert_header(header).await.unwrap();
        }

        let bytes = storage.get_headers_bytes(0, 3).await.unwrap();
        assert_eq!(bytes.len(), 240); // 3 * 80 bytes
    }

    #[tokio::test]
    async fn test_destroy() {
        let storage = create_test_storage().await;

        let header = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(header).await.unwrap();

        assert_eq!(storage.header_count().await.unwrap(), 1);
        assert!(storage.is_available().await);

        storage.destroy().await.unwrap();

        assert!(!storage.is_available().await);
        assert!(storage.pool().is_closed());
    }

    #[tokio::test]
    async fn test_tip_selection_ignores_longer_lower_work_fork() {
        let storage = create_test_storage().await;
        let zero = "0".repeat(64);

        // Main chain: genesis(low) -> a1(high) -> a2(high) at height 2.
        storage
            .insert_header(header_bits(0, &zero, "g", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(1, "g", "a1", HIGH_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(2, "a1", "a2", HIGH_BITS))
            .await
            .unwrap();

        // Longer but all-low-difficulty fork: genesis -> b1 -> b2 -> b3 (height 3).
        storage
            .insert_header(header_bits(1, "g", "b1", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(2, "b1", "b2", LOW_BITS))
            .await
            .unwrap();
        let r = storage
            .insert_header(header_bits(3, "b2", "b3", LOW_BITS))
            .await
            .unwrap();

        assert!(
            !r.is_active_tip,
            "longer but lower-work fork must not become the tip"
        );
        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(tip.hash, "a2");
        assert_eq!(tip.height, 2);
        let b3 = storage
            .find_live_header_for_block_hash("b3")
            .await
            .unwrap()
            .unwrap();
        assert!(!b3.is_active, "fork header must remain inactive");
    }

    #[tokio::test]
    async fn test_equal_height_higher_work_fork_takes_tip() {
        let storage = create_test_storage().await;
        let zero = "0".repeat(64);

        // Main chain: genesis -> a1 -> a2, all low difficulty. Tip a2 at height 2.
        storage
            .insert_header(header_bits(0, &zero, "g", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(1, "g", "a1", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(2, "a1", "a2", LOW_BITS))
            .await
            .unwrap();

        // Fork at height 1 with low work does not yet outweigh the tip.
        let r1 = storage
            .insert_header(header_bits(1, "g", "b1", LOW_BITS))
            .await
            .unwrap();
        assert!(!r1.is_active_tip);

        // b2 at the SAME height as the tip but with a high-difficulty block gives
        // the fork strictly more cumulative work -> it takes the tip.
        let r2 = storage
            .insert_header(header_bits(2, "b1", "b2", HIGH_BITS))
            .await
            .unwrap();
        assert!(
            r2.is_active_tip,
            "equal-height higher-work fork must take the tip"
        );
        assert!(r2.reorg_depth > 0, "expected a reorg");

        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(tip.hash, "b2");
        assert_eq!(tip.height, 2);

        let a2 = storage
            .find_live_header_for_block_hash("a2")
            .await
            .unwrap()
            .unwrap();
        assert!(!a2.is_active, "old chain must be deactivated");
        let b2 = storage
            .find_live_header_for_block_hash("b2")
            .await
            .unwrap()
            .unwrap();
        assert!(b2.is_active, "new higher-work chain must be active");
    }

    #[tokio::test]
    async fn test_chain_work_accumulates_across_chain() {
        let storage = create_test_storage().await;
        let zero = "0".repeat(64);

        storage
            .insert_header(header_bits(0, &zero, "g", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(1, "g", "h1", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(2, "h1", "h2", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(3, "h2", "h3", LOW_BITS))
            .await
            .unwrap();

        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        let w = calculate_work(LOW_BITS);
        let expected = add_work(&add_work(&add_work(&w, &w), &w), &w);
        assert_eq!(tip.chain_work, expected);
        assert_ne!(
            tip.chain_work, w,
            "tip chain_work must be cumulative, not single-block"
        );
    }

    #[tokio::test]
    async fn test_migrate_live_to_bulk_empty() {
        let storage = create_test_storage().await;
        // Nothing to migrate from empty storage.
        let count = storage.migrate_live_to_bulk(100).await.unwrap();
        assert_eq!(count, 0);
        assert_eq!(storage.bulk_header_count().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_migrate_live_to_bulk_moves_old_heights() {
        let storage = create_test_storage().await;

        // Build a linear active chain of heights 0..=5.
        storage
            .insert_header(create_test_header(0, &"0".repeat(64), "hash0"))
            .await
            .unwrap();
        for i in 1..=5u32 {
            storage
                .insert_header(create_test_header(
                    i,
                    &format!("hash{}", i - 1),
                    &format!("hash{i}"),
                ))
                .await
                .unwrap();
        }
        assert_eq!(storage.header_count().await.unwrap(), 6);
        assert_eq!(storage.bulk_header_count().await.unwrap(), 0);

        // Capture the merkle root of height 1 before migration.
        let root_at_1 = storage
            .find_header_for_height(1)
            .await
            .unwrap()
            .unwrap()
            .merkle_root;

        // Migrate the oldest 3 headers (heights 0,1,2) into bulk storage.
        let migrated = storage.migrate_live_to_bulk(3).await.unwrap();
        assert_eq!(migrated, 3);

        // Live table shrank by 3 (bounded); bulk gained 3 (archived).
        assert_eq!(storage.header_count().await.unwrap(), 3);
        assert_eq!(storage.bulk_header_count().await.unwrap(), 3);

        // Migrated heights are gone from the LIVE table...
        assert!(storage
            .find_live_header_for_block_hash("hash1")
            .await
            .unwrap()
            .is_none());

        // ...but still reachable via find_header_for_height (bulk fallback).
        let h1 = storage.find_header_for_height(1).await.unwrap().unwrap();
        assert_eq!(h1.hash, "hash1");
        assert_eq!(h1.merkle_root, root_at_1);

        // is_valid_root_for_height's mechanism (find_header_for_height + merkle
        // equality) still validates a migrated, buried height.
        let valid = storage
            .find_header_for_height(1)
            .await
            .unwrap()
            .map(|h| h.merkle_root == root_at_1)
            .unwrap_or(false);
        assert!(
            valid,
            "merkle root must still validate for a migrated height"
        );

        // Bulk range covers 0..=2; live range is now 3..=5.
        assert_eq!(
            storage.get_available_height_ranges().await.unwrap(),
            vec![HeightRange::new(0, 2)]
        );
        let live = storage.find_live_height_range().await.unwrap().unwrap();
        assert_eq!(live.low, 3);
        assert_eq!(live.high, 5);

        // A byte range spanning the bulk/live boundary returns every header.
        let bytes = storage.get_headers_bytes(0, 6).await.unwrap();
        assert_eq!(bytes.len(), 80 * 6);
    }

    #[tokio::test]
    async fn test_migrate_never_removes_tip() {
        let storage = create_test_storage().await;
        storage
            .insert_header(create_test_header(0, &"0".repeat(64), "hash0"))
            .await
            .unwrap();
        storage
            .insert_header(create_test_header(1, "hash0", "hash1"))
            .await
            .unwrap();

        // Asking to migrate more than exist must still retain the chain tip.
        let migrated = storage.migrate_live_to_bulk(100).await.unwrap();
        assert_eq!(migrated, 1); // only height 0; height 1 is the tip
        assert_eq!(storage.header_count().await.unwrap(), 1);
        assert_eq!(storage.bulk_header_count().await.unwrap(), 1);
        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(tip.hash, "hash1");
    }

    #[tokio::test]
    async fn test_drop_all_data_clears_bulk() {
        let storage = create_test_storage().await;
        storage
            .insert_header(create_test_header(0, &"0".repeat(64), "hash0"))
            .await
            .unwrap();
        storage
            .insert_header(create_test_header(1, "hash0", "hash1"))
            .await
            .unwrap();
        storage.migrate_live_to_bulk(1).await.unwrap();
        assert_eq!(storage.bulk_header_count().await.unwrap(), 1);

        storage.drop_all_data().await.unwrap();
        assert_eq!(storage.header_count().await.unwrap(), 0);
        assert_eq!(storage.bulk_header_count().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_bulk_batch_multi_row_cumulative_chain_work_and_bounds() {
        let storage = create_test_storage().await;

        // Build 120 headers (> 90-row SQLite chunk size) and feed them in reverse order
        // to verify insert_bulk_headers_batch sorts ascending and computes cumulative chain_work.
        let mut headers = Vec::with_capacity(120);
        for i in 0..120u32 {
            let prev = if i == 0 {
                "0".repeat(64)
            } else {
                format!("{:064x}", i)
            };
            headers.push(BlockHeader {
                version: 1,
                previous_hash: prev,
                merkle_root: format!("{:064x}", 10_000 + i),
                time: 1_700_000_000 + i,
                bits: 0x1d00_ffff,
                nonce: i,
                height: i,
                hash: format!("{:064x}", i + 1),
            });
        }
        headers.reverse();

        let inserted = storage.insert_bulk_headers_batch(&headers).await.unwrap();
        assert_eq!(inserted, 120);
        assert_eq!(storage.bulk_header_count().await.unwrap(), 120);

        // Verify cumulative chain_work grew strictly across the batch.
        let cw0: String =
            sqlx::query_scalar("SELECT chain_work FROM chaintracks_bulk_headers WHERE height = 0")
                .fetch_one(storage.pool())
                .await
                .unwrap();
        let cw119: String = sqlx::query_scalar(
            "SELECT chain_work FROM chaintracks_bulk_headers WHERE height = 119",
        )
        .fetch_one(storage.pool())
        .await
        .unwrap();
        assert!(
            cw119 > cw0,
            "bulk chain_work must accumulate across heights (h0={cw0}, h119={cw119})"
        );

        // Overflowing height + count in get_headers_bytes must return empty without wrapping.
        let empty = storage.get_headers_bytes(u32::MAX, 50).await.unwrap();
        assert!(empty.is_empty());
    }
}

//! SQLite-specific storage setup with dual-pool WAL mode.
//!
//! Provides `create_sqlite_pools` which creates a single-writer pool
//! and a multi-reader pool, both configured with WAL journal mode.

#[cfg(feature = "sqlite")]
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};
#[cfg(feature = "sqlite")]
use std::str::FromStr;

#[cfg(feature = "sqlite")]
use crate::error::WalletResult;
#[cfg(feature = "sqlite")]
use crate::storage::{SqliteSyncMode, StorageConfig};

/// Create dual SQLite pools: one writer (max 1 connection) and one reader
/// (max N connections) both in WAL journal mode.
///
/// The writer pool uses `max_connections(1)` to serialize writes, and waits
/// up to `config.write_acquire_timeout` for the connection — all writes
/// queue through it, so its acquire timeout is a write-queue bound, not a
/// connect bound. The reader pool uses
/// `max_connections(config.sqlite_read_connections)` for concurrent reads
/// with the shorter `config.connect_timeout`.
///
/// All pragmas are set in the connect options so every connection the pools
/// ever open — including replacements for recycled connections — gets the
/// same journal mode, busy timeout, and synchronous level.
#[cfg(feature = "sqlite")]
pub async fn create_sqlite_pools(config: &StorageConfig) -> WalletResult<(SqlitePool, SqlitePool)> {
    let synchronous = match config.sqlite_synchronous {
        SqliteSyncMode::Full => SqliteSynchronous::Full,
        SqliteSyncMode::Normal => SqliteSynchronous::Normal,
    };
    let base_opts = SqliteConnectOptions::from_str(&config.url)?
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(synchronous)
        // SQLite ignores declared foreign keys unless this is ON, PER
        // CONNECTION — the schema has declared them throughout and they were
        // decorative. Set here with the other pragmas so every connection a
        // pool ever opens, including replacements for recycled ones, enforces
        // them; setting it after connect would protect only the first.
        //
        // The referential integrity of a restored wallet was resting entirely
        // on the BRC-38 validator's hand-maintained relationship checks. That
        // list is correct today, but it is the same fail-open shape as any
        // other hand-maintained list: an added table with a new reference is
        // unguarded until someone remembers to extend it. The database should
        // be the one enforcing this.
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(30))
        .create_if_missing(true)
        .pragma("cache_size", "-4096")
        .pragma("journal_size_limit", "8388608")
        .pragma("temp_store", "MEMORY")
        .statement_cache_capacity(config.statement_cache_capacity);

    // Writer pool: exactly 1 connection for serialized writes
    let writer_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .min_connections(config.min_connections.min(1))
        .idle_timeout(config.idle_timeout)
        .max_lifetime(config.max_lifetime)
        .acquire_timeout(config.write_acquire_timeout)
        .connect_with(base_opts.clone())
        .await?;

    // Reader pool: multiple connections for concurrent reads
    let reader_pool = SqlitePoolOptions::new()
        .max_connections(config.sqlite_read_connections)
        .min_connections(config.min_connections)
        .idle_timeout(config.idle_timeout)
        .max_lifetime(config.max_lifetime)
        .acquire_timeout(config.connect_timeout)
        .connect_with(base_opts.read_only(true))
        .await?;

    Ok((writer_pool, reader_pool))
}

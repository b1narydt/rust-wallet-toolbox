//! FindArgs structs for all 16 table types.
//!
//! Each `FindXxxArgs` struct follows the TS `FindPartialSincePagedArgs` pattern:
//! - `partial`: A struct with all-Option fields matching table columns for equality filtering.
//! - `since`: Optional datetime for filtering records updated since a given time.
//! - `paged`: Optional pagination with limit and offset.
//!
//! Some args have additional fields matching their TS counterparts
//! (e.g., `status` filter on transactions, `include_basket`/`include_tags` on outputs).

use chrono::NaiveDateTime;
use serde::Serialize;

use crate::status::{ProvenTxReqStatus, SyncStatus, TransactionStatus};
use crate::types::{Chain, StorageProvidedBy};

/// Pagination parameters.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Paged {
    /// Maximum number of records to return.
    pub limit: i64,
    /// Number of records to skip before returning results.
    pub offset: i64,
}

// ---------------------------------------------------------------------------
// User
// ---------------------------------------------------------------------------

/// Partial filter for the `users` table.
#[derive(Debug, Default)]
pub struct UserPartial {
    /// Filter by user primary key.
    pub user_id: Option<i64>,
    /// Filter by identity key (hex public key).
    pub identity_key: Option<String>,
    /// Filter by active storage name.
    pub active_storage: Option<String>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying users.
#[derive(Debug, Default)]
pub struct FindUsersArgs {
    /// Column equality filters.
    pub partial: UserPartial,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// Certificate
// ---------------------------------------------------------------------------

/// Partial filter for the `certificates` table.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificatePartial {
    /// Filter by certificate primary key.
    pub certificate_id: Option<i64>,
    /// Filter by owning user.
    pub user_id: Option<i64>,
    /// Filter by certificate type identifier.
    pub cert_type: Option<String>,
    /// Filter by serial number.
    pub serial_number: Option<String>,
    /// Filter by certifier identity key.
    pub certifier: Option<String>,
    /// Filter by subject identity key.
    pub subject: Option<String>,
    /// Filter by verifier identity key.
    pub verifier: Option<String>,
    /// Filter by revocation outpoint (txid.vout).
    pub revocation_outpoint: Option<String>,
    /// Filter by signature value.
    pub signature: Option<String>,
    /// Filter by soft-delete flag.
    pub is_deleted: Option<bool>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying certificates.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindCertificatesArgs {
    /// Column equality filters.
    pub partial: CertificatePartial,
    /// Optional filter matching `certifier IN (...)` (applied in SQL before pagination).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certifiers: Option<Vec<String>>,
    /// Optional filter matching `type IN (...)` (applied in SQL before pagination).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub types: Option<Vec<String>>,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// CertificateField
// ---------------------------------------------------------------------------

/// Partial filter for the `certificate_fields` table.
#[derive(Debug, Default)]
pub struct CertificateFieldPartial {
    /// Filter by parent certificate.
    pub certificate_id: Option<i64>,
    /// Filter by owning user.
    pub user_id: Option<i64>,
    /// Filter by field name.
    pub field_name: Option<String>,
    /// Filter by field value.
    pub field_value: Option<String>,
    /// Filter by master key used for encryption.
    pub master_key: Option<String>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying certificate fields.
#[derive(Debug, Default)]
pub struct FindCertificateFieldsArgs {
    /// Column equality filters.
    pub partial: CertificateFieldPartial,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// Commission
// ---------------------------------------------------------------------------

/// Partial filter for the `commissions` table.
#[derive(Debug, Default)]
pub struct CommissionPartial {
    /// Filter by commission primary key.
    pub commission_id: Option<i64>,
    /// Filter by owning user.
    pub user_id: Option<i64>,
    /// Filter by parent transaction.
    pub transaction_id: Option<i64>,
    /// Filter by satoshi amount.
    pub satoshis: Option<i64>,
    /// Filter by key offset string.
    pub key_offset: Option<String>,
    /// Filter by redeemed flag.
    pub is_redeemed: Option<bool>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying commissions.
#[derive(Debug, Default)]
pub struct FindCommissionsArgs {
    /// Column equality filters.
    pub partial: CommissionPartial,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// MonitorEvent
// ---------------------------------------------------------------------------

/// Partial filter for the `monitor_events` table.
#[derive(Debug, Default)]
pub struct MonitorEventPartial {
    /// Filter by event primary key.
    pub id: Option<i64>,
    /// Filter by event type string.
    pub event: Option<String>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying monitor events.
#[derive(Debug, Default)]
pub struct FindMonitorEventsArgs {
    /// Column equality filters.
    pub partial: MonitorEventPartial,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// OutputBasket
// ---------------------------------------------------------------------------

/// Partial filter for the `output_baskets` table.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutputBasketPartial {
    /// Filter by basket primary key.
    pub basket_id: Option<i64>,
    /// Filter by owning user.
    pub user_id: Option<i64>,
    /// Filter by basket name.
    pub name: Option<String>,
    /// Filter by soft-delete flag.
    pub is_deleted: Option<bool>,
    /// Number of desired UTXOs for change management.
    pub number_of_desired_utxos: Option<i64>,
    /// Minimum desired UTXO value in satoshis for change management.
    pub minimum_desired_utxo_value: Option<i64>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying output baskets.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindOutputBasketsArgs {
    /// Column equality filters.
    pub partial: OutputBasketPartial,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// OutputTag
// ---------------------------------------------------------------------------

/// Partial filter for the `output_tags` table.
#[derive(Debug, Default)]
pub struct OutputTagPartial {
    /// Filter by output tag primary key.
    pub output_tag_id: Option<i64>,
    /// Filter by owning user.
    pub user_id: Option<i64>,
    /// Filter by tag name.
    pub tag: Option<String>,
    /// Filter by soft-delete flag.
    pub is_deleted: Option<bool>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying output tags.
#[derive(Debug, Default)]
pub struct FindOutputTagsArgs {
    /// Column equality filters.
    pub partial: OutputTagPartial,
    /// Filter by output tag IDs using `outputTagId IN (...)`.
    pub output_tag_ids: Option<Vec<i64>>,
    /// Filter by tag names using `tag IN (...)`. An empty vector matches nothing.
    pub tags: Option<Vec<String>>,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// OutputTagMap
// ---------------------------------------------------------------------------

/// Partial filter for the `output_tag_maps` join table.
#[derive(Debug, Default)]
pub struct OutputTagMapPartial {
    /// Filter by tag foreign key.
    pub output_tag_id: Option<i64>,
    /// Filter by output foreign key.
    pub output_id: Option<i64>,
    /// Filter by soft-delete flag.
    pub is_deleted: Option<bool>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying output tag mappings.
#[derive(Debug, Default)]
pub struct FindOutputTagMapsArgs {
    /// Column equality filters.
    pub partial: OutputTagMapPartial,
    /// Filter by output IDs using `outputId IN (...)`.
    pub output_ids: Option<Vec<i64>>,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// Partial filter for the `outputs` table.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutputPartial {
    /// Filter by output primary key.
    pub output_id: Option<i64>,
    /// Filter by owning user.
    pub user_id: Option<i64>,
    /// Filter by parent transaction.
    pub transaction_id: Option<i64>,
    /// Filter by output basket.
    pub basket_id: Option<i64>,
    /// Filter by spendable flag.
    pub spendable: Option<bool>,
    /// Filter by change output flag.
    pub change: Option<bool>,
    /// Filter by output index within the transaction.
    pub vout: Option<i32>,
    /// Filter by satoshi amount.
    pub satoshis: Option<i64>,
    /// Filter by who provided the storage.
    pub provided_by: Option<StorageProvidedBy>,
    /// Filter by purpose string.
    pub purpose: Option<String>,
    /// Filter by output type descriptor.
    pub output_type: Option<String>,
    /// Filter by transaction ID hex.
    pub txid: Option<String>,
    /// Filter by sender identity key.
    pub sender_identity_key: Option<String>,
    /// Filter by the transaction ID that spent this output.
    pub spent_by: Option<i64>,
    /// Update the output description (update target only).
    pub output_description: Option<String>,
    /// Update the spending description (update target only).
    pub spending_description: Option<String>,
    /// Update the custom spending instructions (update target only).
    pub custom_instructions: Option<String>,
    /// Update the locking script length (update target only).
    pub script_length: Option<i64>,
    /// Update the locking script byte offset (update target only).
    pub script_offset: Option<i64>,
    /// Update the raw locking script bytes (update target only).
    pub locking_script: Option<Vec<u8>>,
    /// Update the BRC-29 derivation prefix (update target only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derivation_prefix: Option<String>,
    /// Update the BRC-29 derivation suffix (update target only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derivation_suffix: Option<String>,
    /// Explicitly clear `basketId` to `NULL` during an update (avoids `basketId = 0` FK issues).
    #[serde(skip)]
    pub clear_basket_id: bool,
    /// Explicitly clear `spentBy` to `NULL` during an update.
    #[serde(skip)]
    pub clear_spent_by: bool,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying outputs.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindOutputsArgs {
    /// Column equality filters.
    pub partial: OutputPartial,
    /// Filter by parent transactions using `transactionId IN (...)`.
    ///
    /// These serde skips are load-bearing: `FindOutputsArgs` is also sent to
    /// TypeScript storage servers, which do not understand the Rust-only
    /// batching filters. Keeping absent fields off the wire preserves the
    /// existing RPC shape byte-for-byte.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_ids: Option<Vec<i64>>,
    /// Filter by spending transactions using `spentBy IN (...)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spent_by_ids: Option<Vec<i64>>,
    /// Filter outputs by associated non-deleted output tag IDs in SQL before pagination.
    /// An empty vector matches nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag_ids: Option<Vec<i64>>,
    /// When `true` and `tag_ids` is set, outputs must have ALL specified tags;
    /// when `false`, outputs must have ANY of the specified tags.
    #[serde(skip)]
    pub tag_query_mode_all: bool,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
    /// When `true` and `paged` is set, order results by `outputId DESC` (used for negative offset).
    #[serde(skip)]
    pub descending: bool,
    /// Lock candidate rows for an atomic claim within the supplied transaction.
    /// This is local SQL execution state and is never sent to remote storage.
    #[serde(skip)]
    pub for_update: bool,
    /// Filter by transaction status (joined through the transactions table).
    /// An empty vector matches nothing.
    pub tx_status: Option<Vec<TransactionStatus>>,
    /// If true, do not return the locking_script field (performance optimization).
    pub no_script: bool,
    /// If true, include the basket details for each output.
    pub include_basket: bool,
    /// If true, include the tags for each output.
    pub include_tags: bool,
}

// ---------------------------------------------------------------------------
// ProvenTx
// ---------------------------------------------------------------------------

/// Partial filter for the `proven_txs` table.
#[derive(Debug, Default)]
pub struct ProvenTxPartial {
    /// Filter by proven tx primary key.
    pub proven_tx_id: Option<i64>,
    /// Filter by transaction ID hex.
    pub txid: Option<String>,
    /// Filter by block height.
    pub height: Option<i32>,
    /// Filter by block hash hex.
    pub block_hash: Option<String>,
    /// Update the serialized merkle path bytes (update target only).
    pub merkle_path: Option<Vec<u8>>,
    /// Update the merkle root hex string (update target only).
    pub merkle_root: Option<String>,
    /// Update the transaction index within the block (update target only).
    pub index: Option<i64>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying proven transactions.
#[derive(Debug, Default)]
pub struct FindProvenTxsArgs {
    /// Column equality filters.
    pub partial: ProvenTxPartial,
    /// Filter by transaction IDs using `txid IN (...)`. An empty vector matches nothing.
    pub txids: Option<Vec<String>>,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
    /// If true, omit the `raw_tx` blob column (returning an empty `Vec<u8>`) to avoid
    /// transferring large raw transaction payloads when only metadata or proofs are needed.
    pub no_raw_tx: bool,
}

// ---------------------------------------------------------------------------
// ProvenTxReq
// ---------------------------------------------------------------------------

/// Partial filter for the `proven_tx_reqs` table.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvenTxReqPartial {
    /// Filter by proven tx req primary key.
    pub proven_tx_req_id: Option<i64>,
    /// Filter by associated proven tx.
    pub proven_tx_id: Option<i64>,
    /// Filter by request status.
    pub status: Option<ProvenTxReqStatus>,
    /// Filter by transaction ID hex.
    pub txid: Option<String>,
    /// Filter by batch identifier.
    pub batch: Option<String>,
    /// Filter by notification flag.
    pub notified: Option<bool>,
    /// When used as an update target, overwrite the `attempts` counter.
    /// Filter semantics are unused (updates only). Mirrors the TS
    /// `attemptToPostReqsToNetwork` flow where a ServiceError bumps
    /// `req.attempts` in the same update as the status transition.
    pub attempts: Option<i32>,
    /// JSON-encoded processing history (update target only).
    pub history: Option<String>,
    /// JSON-encoded notification payload (update target only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notify: Option<String>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying proven transaction requests.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindProvenTxReqsArgs {
    /// Column equality filters.
    pub partial: ProvenTxReqPartial,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
    /// Multi-status filter: if set, generates a `status IN (...)` clause; an empty vector matches nothing.
    /// Takes precedence over `partial.status` if both are set.
    pub statuses: Option<Vec<ProvenTxReqStatus>>,
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

/// Partial filter for the `settings` table.
#[derive(Debug, Default)]
pub struct SettingsPartial {
    /// Filter by storage identity key.
    pub storage_identity_key: Option<String>,
    /// Filter by storage name.
    pub storage_name: Option<String>,
    /// Filter by BSV chain type.
    pub chain: Option<Chain>,
    /// Wallet settings JSON blob to write (used by update_settings).
    /// When set to Some("null") during update, clears the stored settings.
    pub wallet_settings_json: Option<String>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying settings.
#[derive(Debug, Default)]
pub struct FindSettingsArgs {
    /// Column equality filters.
    pub partial: SettingsPartial,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// SyncState
// ---------------------------------------------------------------------------

/// Partial filter for the `sync_states` table.
#[derive(Debug, Default)]
pub struct SyncStatePartial {
    /// Filter by sync state primary key.
    pub sync_state_id: Option<i64>,
    /// Filter by owning user.
    pub user_id: Option<i64>,
    /// Filter by storage identity key.
    pub storage_identity_key: Option<String>,
    /// Filter by storage name.
    pub storage_name: Option<String>,
    /// Filter by sync status.
    pub status: Option<SyncStatus>,
    /// Filter by initialization flag.
    pub init: Option<bool>,
    /// Updated sync map JSON (used by update_sync_state).
    pub sync_map: Option<String>,
    /// Timestamp of last successful sync (advances the high-watermark for the next sync).
    pub when: Option<chrono::NaiveDateTime>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying sync states.
#[derive(Debug, Default)]
pub struct FindSyncStatesArgs {
    /// Column equality filters.
    pub partial: SyncStatePartial,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// Transaction
// ---------------------------------------------------------------------------

/// Partial filter for the `transactions` table.
#[derive(Debug, Default)]
pub struct TransactionPartial {
    /// Filter by transaction primary key.
    pub transaction_id: Option<i64>,
    /// Filter by owning user.
    pub user_id: Option<i64>,
    /// Filter by associated proven tx.
    pub proven_tx_id: Option<i64>,
    /// Filter by transaction status.
    pub status: Option<TransactionStatus>,
    /// Filter by reference string.
    pub reference: Option<String>,
    /// Filter by outgoing direction flag.
    pub is_outgoing: Option<bool>,
    /// Filter by transaction ID hex.
    pub txid: Option<String>,
    /// Update raw transaction bytes.
    pub raw_tx: Option<Vec<u8>>,
    /// Update the transaction version number (update target only).
    pub version: Option<i32>,
    /// Update the transaction locktime value (update target only, full u32 range).
    pub lock_time: Option<i64>,
    /// Update the net satoshi value (update target only).
    pub satoshis: Option<i64>,
    /// Update the human-readable description (update target only).
    pub description: Option<String>,
    /// Update the input BEEF bytes (update target only).
    pub input_beef: Option<Vec<u8>>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying transactions.
#[derive(Debug, Default)]
pub struct FindTransactionsArgs {
    /// Column equality filters.
    pub partial: TransactionPartial,
    /// Filter by transaction IDs using `txid IN (...)`. An empty vector matches nothing.
    pub txids: Option<Vec<String>>,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
    /// Filter by multiple statuses. An empty vector matches nothing.
    pub status: Option<Vec<TransactionStatus>>,
    /// If true, do not return raw_tx and input_beef fields.
    pub no_raw_tx: bool,
}

// ---------------------------------------------------------------------------
// TxLabel
// ---------------------------------------------------------------------------

/// Partial filter for the `tx_labels` table.
#[derive(Debug, Default)]
pub struct TxLabelPartial {
    /// Filter by tx label primary key.
    pub tx_label_id: Option<i64>,
    /// Filter by owning user.
    pub user_id: Option<i64>,
    /// Filter by label text.
    pub label: Option<String>,
    /// Filter by soft-delete flag.
    pub is_deleted: Option<bool>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying transaction labels.
#[derive(Debug, Default)]
pub struct FindTxLabelsArgs {
    /// Column equality filters.
    pub partial: TxLabelPartial,
    /// Filter by label IDs using `txLabelId IN (...)`.
    pub tx_label_ids: Option<Vec<i64>>,
    /// Filter by label text using `label IN (...)`. An empty vector matches nothing.
    pub labels: Option<Vec<String>>,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// TxLabelMap
// ---------------------------------------------------------------------------

/// Partial filter for the `tx_label_maps` join table.
#[derive(Debug, Default)]
pub struct TxLabelMapPartial {
    /// Filter by label foreign key.
    pub tx_label_id: Option<i64>,
    /// Filter by transaction foreign key.
    pub transaction_id: Option<i64>,
    /// Filter by soft-delete flag.
    pub is_deleted: Option<bool>,
    /// When used as an update target, the row's `updated_at` timestamp to
    /// write. `None` leaves the auto-touch behavior: the update stamps the
    /// current time. Sync merges pass the source row's timestamp through so
    /// a replica never stamps a row ahead of its source (TS parity:
    /// `validatePartialForUpdate`, StorageKnex.ts). Ignored by finds.
    pub updated_at: Option<NaiveDateTime>,
}

/// Arguments for querying transaction label mappings.
#[derive(Debug, Default)]
pub struct FindTxLabelMapsArgs {
    /// Column equality filters.
    pub partial: TxLabelMapPartial,
    /// Filter by transaction IDs using `transactionId IN (...)`.
    pub transaction_ids: Option<Vec<i64>>,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

// ---------------------------------------------------------------------------
// PurgeParams (used by Monitor purge operations)
// ---------------------------------------------------------------------------

/// Parameters controlling data purge operations.
///
/// Used by the Monitor's TaskPurge to clean up old records.
#[derive(Debug, Clone)]
pub struct PurgeParams {
    /// Whether to purge spent transaction records.
    pub purge_spent: bool,
    /// Whether to purge completed transaction records.
    pub purge_completed: bool,
    /// Whether to purge failed transaction records.
    pub purge_failed: bool,
    /// Age threshold (in msecs) for purging spent records.
    pub purge_spent_age: u64,
    /// Age threshold (in msecs) for purging completed records.
    pub purge_completed_age: u64,
    /// Age threshold (in msecs) for purging failed records.
    pub purge_failed_age: u64,
    /// Whether to purge old monitor event records.
    pub purge_monitor_events: bool,
    /// Age threshold (in msecs) for purging monitor events.
    pub purge_monitor_events_age: u64,
}

impl Default for PurgeParams {
    fn default() -> Self {
        Self {
            purge_spent: false,
            purge_completed: false,
            purge_failed: true,
            purge_spent_age: 2 * 604_800_000, // 2 weeks
            purge_completed_age: 2 * 604_800_000,
            purge_failed_age: 5 * 86_400_000, // 5 days
            purge_monitor_events: true,
            purge_monitor_events_age: 30 * 86_400_000, // 30 days
        }
    }
}

// ---------------------------------------------------------------------------
// ForUser (used by getProvenTxsForUser, etc.)
// ---------------------------------------------------------------------------

/// Arguments for querying records belonging to a specific user with pagination.
#[derive(Debug)]
pub struct FindForUserSincePagedArgs {
    /// The user to query records for.
    pub user_id: i64,
    /// Only return records updated after this timestamp.
    pub since: Option<NaiveDateTime>,
    /// Pagination (limit/offset).
    pub paged: Option<Paged>,
}

//! Find and count implementations for StorageSqlx backends.
//!
//! Implements the StorageReader trait for SQLite, MySQL, and PostgreSQL,
//! providing dynamic WHERE clause building for all 16 table types plus
//! the 4 for-user query methods.
//!
//! MySQL and PostgreSQL implementations are generated via the
//! `impl_storage_reader_find!` macro to avoid massive code duplication.
//! The key difference is placeholder style: `?` for SQLite/MySQL, `$N` for PostgreSQL.

use crate::storage::sqlx_impl::dialect::Dialect;

/// Every `outputs` column except `lockingScript`, in schema order.
///
/// Kept as bare names and quoted per-dialect at use: `change` is a reserved word
/// in MySQL, so an unquoted projection is a hard syntax error there (ERROR 1064)
/// while SQLite accepts it silently. The migrations already backtick it; this
/// list exists so the read path cannot drift from that.
#[cfg(any(feature = "sqlite", feature = "mysql", feature = "postgres"))]
const OUTPUTS_COLUMNS_WITHOUT_LOCKING_SCRIPT: &[&str] = &[
    "created_at",
    "updated_at",
    "outputId",
    "userId",
    "transactionId",
    "basketId",
    "spendable",
    "change",
    "vout",
    "satoshis",
    "providedBy",
    "purpose",
    "type",
    "outputDescription",
    "txid",
    "senderIdentityKey",
    "derivationPrefix",
    "derivationSuffix",
    "customInstructions",
    "spentBy",
    "sequenceNumber",
    "spendingDescription",
    "scriptLength",
    "scriptOffset",
];

/// Build the `no_script` projection for `dialect`, quoting every identifier so
/// reserved words are safe on all three backends.
#[cfg(any(feature = "sqlite", feature = "mysql", feature = "postgres"))]
fn outputs_without_locking_script(dialect: Dialect) -> String {
    let mut cols: Vec<String> = OUTPUTS_COLUMNS_WITHOUT_LOCKING_SCRIPT
        .iter()
        .map(|c| dialect.quote_column(c))
        .collect();
    cols.push(format!("NULL AS {}", dialect.quote_column("lockingScript")));
    cols.join(", ")
}

#[cfg(feature = "sqlite")]
mod sqlite_impl {
    use async_trait::async_trait;
    use sqlx::sqlite::SqliteRow;
    use sqlx::{FromRow, Row, Sqlite};

    use crate::error::{WalletError, WalletResult};
    use crate::storage::find_args::*;
    use crate::storage::sqlx_impl::dialect::{Dialect, WhereBuilder};
    use crate::storage::sqlx_impl::StorageSqlx;
    use crate::storage::traits::reader::StorageReader;
    use crate::storage::TrxToken;
    use crate::tables::*;

    // -----------------------------------------------------------------------
    // Helper: execute a query that returns rows, routing through trx or pool
    // -----------------------------------------------------------------------

    /// Execute a SELECT query against the SQLite database. If a transaction token
    /// is provided, the query runs within that transaction; otherwise it uses
    /// the read pool.
    async fn query_rows<T: for<'r> FromRow<'r, SqliteRow> + Send + Unpin>(
        storage: &StorageSqlx<Sqlite>,
        sql: &str,
        binds: Vec<SqliteBindValue>,
        trx: Option<&TrxToken>,
    ) -> WalletResult<Vec<T>> {
        storage.record_sql_statement();
        if let Some(trx_token) = trx {
            let inner = StorageSqlx::<Sqlite>::extract_sqlite_trx(trx_token)?;
            let mut guard = inner.lock().await;
            let tx = guard
                .as_mut()
                .ok_or_else(|| WalletError::Internal("Transaction already consumed".to_string()))?;
            let mut q = sqlx::query_as::<_, T>(sql);
            for bind in &binds {
                q = bind_value(q, bind);
            }
            let rows = q.fetch_all(&mut **tx).await?;
            Ok(rows)
        } else {
            let pool = storage.read_pool();
            let mut q = sqlx::query_as::<_, T>(sql);
            for bind in &binds {
                q = bind_value(q, bind);
            }
            let rows = q.fetch_all(pool).await?;
            Ok(rows)
        }
    }

    /// Execute a SELECT COUNT(*) query, returning the count as i64.
    async fn query_count(
        storage: &StorageSqlx<Sqlite>,
        sql: &str,
        binds: Vec<SqliteBindValue>,
        trx: Option<&TrxToken>,
    ) -> WalletResult<i64> {
        storage.record_sql_statement();
        if let Some(trx_token) = trx {
            let inner = StorageSqlx::<Sqlite>::extract_sqlite_trx(trx_token)?;
            let mut guard = inner.lock().await;
            let tx = guard
                .as_mut()
                .ok_or_else(|| WalletError::Internal("Transaction already consumed".to_string()))?;
            let mut q = sqlx::query(sql);
            for bind in &binds {
                q = bind_value_raw(q, bind);
            }
            let row = q.fetch_one(&mut **tx).await?;
            let count: i64 = row.get(0);
            Ok(count)
        } else {
            let pool = storage.read_pool();
            let mut q = sqlx::query(sql);
            for bind in &binds {
                q = bind_value_raw(q, bind);
            }
            let row = q.fetch_one(pool).await?;
            let count: i64 = row.get(0);
            Ok(count)
        }
    }

    // -----------------------------------------------------------------------
    // Bind value abstraction
    // -----------------------------------------------------------------------

    /// Represents a value that can be bound to a SQLite query parameter.
    #[derive(Debug, Clone)]
    enum SqliteBindValue {
        Int64(i64),
        Int32(i32),
        String(String),
        Bool(bool),
    }

    /// Bind a SqliteBindValue to a typed query_as.
    fn bind_value<'q, T>(
        q: sqlx::query::QueryAs<'q, Sqlite, T, sqlx::sqlite::SqliteArguments<'q>>,
        val: &'q SqliteBindValue,
    ) -> sqlx::query::QueryAs<'q, Sqlite, T, sqlx::sqlite::SqliteArguments<'q>>
    where
        T: for<'r> FromRow<'r, SqliteRow>,
    {
        match val {
            SqliteBindValue::Int64(v) => q.bind(*v),
            SqliteBindValue::Int32(v) => q.bind(*v),
            SqliteBindValue::String(v) => q.bind(v.as_str()),
            SqliteBindValue::Bool(v) => q.bind(*v),
        }
    }

    /// Bind a SqliteBindValue to a raw query.
    fn bind_value_raw<'q>(
        q: sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
        val: &'q SqliteBindValue,
    ) -> sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
        match val {
            SqliteBindValue::Int64(v) => q.bind(*v),
            SqliteBindValue::Int32(v) => q.bind(*v),
            SqliteBindValue::String(v) => q.bind(v.as_str()),
            SqliteBindValue::Bool(v) => q.bind(*v),
        }
    }

    // -----------------------------------------------------------------------
    // WHERE clause builders for each table's partial args
    //
    // Paging is appended only by find queries; counts intentionally ignore it
    // and cover the entire filtered set.
    // -----------------------------------------------------------------------

    fn build_users_where(args: &FindUsersArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.user_id {
            wb.add_eq("userId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.identity_key {
            wb.add_eq("identityKey");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.active_storage {
            wb.add_eq("activeStorage");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_users_count_query(args: &FindUsersArgs) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_users_where(args);
        (format!("SELECT COUNT(*) FROM users{where_clause}"), binds)
    }

    fn build_certificates_where(args: &FindCertificatesArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.certificate_id {
            wb.add_eq("certificateId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.user_id {
            wb.add_eq("userId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.cert_type {
            wb.add_eq("type");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.serial_number {
            wb.add_eq("serialNumber");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.certifier {
            wb.add_eq("certifier");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.subject {
            wb.add_eq("subject");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.verifier {
            wb.add_eq("verifier");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.revocation_outpoint {
            wb.add_eq("revocationOutpoint");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.signature {
            wb.add_eq("signature");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.is_deleted {
            wb.add_eq("isDeleted");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(certifiers) = &args.certifiers {
            wb.add_in("certifier", certifiers.len());
            for c in certifiers {
                binds.push(SqliteBindValue::String(c.clone()));
            }
        }
        if let Some(types) = &args.types {
            wb.add_in("type", types.len());
            for t in types {
                binds.push(SqliteBindValue::String(t.clone()));
            }
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_certificates_count_query(
        args: &FindCertificatesArgs,
    ) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_certificates_where(args);
        (
            format!("SELECT COUNT(*) FROM certificates{where_clause}"),
            binds,
        )
    }

    fn build_certificate_fields_where(
        args: &FindCertificateFieldsArgs,
    ) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.certificate_id {
            wb.add_eq("certificateId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.user_id {
            wb.add_eq("userId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.field_name {
            wb.add_eq("fieldName");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.field_value {
            wb.add_eq("fieldValue");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.master_key {
            wb.add_eq("masterKey");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_certificate_fields_count_query(
        args: &FindCertificateFieldsArgs,
    ) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_certificate_fields_where(args);
        (
            format!("SELECT COUNT(*) FROM certificate_fields{where_clause}"),
            binds,
        )
    }

    fn build_commissions_where(args: &FindCommissionsArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.commission_id {
            wb.add_eq("commissionId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.user_id {
            wb.add_eq("userId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.transaction_id {
            wb.add_eq("transactionId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.satoshis {
            wb.add_eq("satoshis");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.key_offset {
            wb.add_eq("keyOffset");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.is_redeemed {
            wb.add_eq("isRedeemed");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_commissions_count_query(args: &FindCommissionsArgs) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_commissions_where(args);
        (
            format!("SELECT COUNT(*) FROM commissions{where_clause}"),
            binds,
        )
    }

    fn build_monitor_events_where(args: &FindMonitorEventsArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.id {
            wb.add_eq("id");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.event {
            wb.add_eq("event");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_monitor_events_count_query(
        args: &FindMonitorEventsArgs,
    ) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_monitor_events_where(args);
        (
            format!("SELECT COUNT(*) FROM monitor_events{where_clause}"),
            binds,
        )
    }

    fn build_output_baskets_where(args: &FindOutputBasketsArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.basket_id {
            wb.add_eq("basketId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.user_id {
            wb.add_eq("userId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.name {
            wb.add_eq("name");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.is_deleted {
            wb.add_eq("isDeleted");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_output_baskets_count_query(
        args: &FindOutputBasketsArgs,
    ) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_output_baskets_where(args);
        (
            format!("SELECT COUNT(*) FROM output_baskets{where_clause}"),
            binds,
        )
    }

    fn build_output_tag_maps_where(args: &FindOutputTagMapsArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.output_tag_id {
            wb.add_eq("outputTagId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.output_id {
            wb.add_eq("outputId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(ids) = &args.output_ids {
            wb.add_in("outputId", ids.len());
            binds.extend(ids.iter().copied().map(SqliteBindValue::Int64));
        }
        if let Some(v) = &args.partial.is_deleted {
            wb.add_eq("isDeleted");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_output_tag_maps_count_query(
        args: &FindOutputTagMapsArgs,
    ) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_output_tag_maps_where(args);
        (
            format!("SELECT COUNT(*) FROM output_tags_map{where_clause}"),
            binds,
        )
    }

    fn build_output_tags_where(args: &FindOutputTagsArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.output_tag_id {
            wb.add_eq("outputTagId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(ids) = &args.output_tag_ids {
            wb.add_in("outputTagId", ids.len());
            binds.extend(ids.iter().copied().map(SqliteBindValue::Int64));
        }
        if let Some(v) = &args.partial.user_id {
            wb.add_eq("userId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.tag {
            wb.add_eq("tag");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(tags) = &args.tags {
            wb.add_in("tag", tags.len());
            binds.extend(tags.iter().cloned().map(SqliteBindValue::String));
        }
        if let Some(v) = &args.partial.is_deleted {
            wb.add_eq("isDeleted");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_output_tags_count_query(args: &FindOutputTagsArgs) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_output_tags_where(args);
        (
            format!("SELECT COUNT(*) FROM output_tags{where_clause}"),
            binds,
        )
    }

    fn build_outputs_where(args: &FindOutputsArgs) -> WalletResult<(String, Vec<SqliteBindValue>)> {
        if args.partial.locking_script.is_some() {
            return Err(WalletError::InvalidParameter {
                parameter: "args.partial.lockingScript".to_string(),
                must_be: "undefined. Outputs may not be found by lockingScript value.".to_string(),
            });
        }
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.output_id {
            wb.add_eq("outputId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.user_id {
            wb.add_eq("userId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.transaction_id {
            wb.add_eq("transactionId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(ids) = &args.transaction_ids {
            wb.add_in("transactionId", ids.len());
            binds.extend(ids.iter().copied().map(SqliteBindValue::Int64));
        }
        if let Some(v) = &args.partial.basket_id {
            wb.add_eq("basketId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.spendable {
            wb.add_eq("spendable");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(v) = &args.partial.change {
            wb.add_eq("change");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(v) = &args.partial.vout {
            wb.add_eq("vout");
            binds.push(SqliteBindValue::Int32(*v));
        }
        if let Some(v) = &args.partial.satoshis {
            wb.add_eq("satoshis");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.provided_by {
            wb.add_eq("providedBy");
            binds.push(SqliteBindValue::String(v.to_string()));
        }
        if let Some(v) = &args.partial.purpose {
            wb.add_eq("purpose");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.output_type {
            wb.add_eq("type");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.txid {
            wb.add_eq("txid");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.sender_identity_key {
            wb.add_eq("senderIdentityKey");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.spent_by {
            wb.add_eq("spentBy");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(ids) = &args.spent_by_ids {
            wb.add_in("spentBy", ids.len());
            binds.extend(ids.iter().copied().map(SqliteBindValue::Int64));
        }
        if let Some(v) = &args.partial.output_description {
            wb.add_eq("outputDescription");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.spending_description {
            wb.add_eq("spendingDescription");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.custom_instructions {
            wb.add_eq("customInstructions");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.script_length {
            wb.add_eq("scriptLength");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.script_offset {
            wb.add_eq("scriptOffset");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(statuses) = &args.tx_status {
            wb.add_subquery_in(
                "transactions",
                "status",
                "transactionId",
                "outputs",
                "transactionId",
                statuses.len(),
            );
            for s in statuses {
                binds.push(SqliteBindValue::String(s.to_string()));
            }
        }
        if let Some(tag_ids) = &args.tag_ids {
            let mut unique: Vec<i64> = Vec::with_capacity(tag_ids.len());
            for id in tag_ids {
                if !unique.contains(id) {
                    unique.push(*id);
                }
            }
            wb.add_map_filter(
                "output_tags_map",
                "outputTagId",
                "outputId",
                "outputs",
                "outputId",
                unique.len(),
                args.tag_query_mode_all,
            );
            if !unique.is_empty() {
                binds.push(SqliteBindValue::Bool(false));
                for id in &unique {
                    binds.push(SqliteBindValue::Int64(*id));
                }
                if args.tag_query_mode_all {
                    binds.push(SqliteBindValue::Int64(unique.len() as i64));
                }
            }
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        Ok((wb.build_where(), binds))
    }

    fn build_outputs_find_query(
        args: &FindOutputsArgs,
    ) -> WalletResult<(String, Vec<SqliteBindValue>)> {
        if args.for_update && args.paged.is_some() {
            return Err(WalletError::InvalidParameter {
                parameter: "args.paged".to_string(),
                must_be: "undefined when args.forUpdate is true; SKIP LOCKED cannot be combined with OFFSET pagination"
                    .to_string(),
            });
        }
        let (where_clause, binds) = build_outputs_where(args)?;
        let columns = if args.no_script {
            super::outputs_without_locking_script(Dialect::Sqlite)
        } else {
            "*".to_string()
        };
        let ordered_page = args.paged.as_ref().map_or_else(String::new, |paged| {
            WhereBuilder::build_ordered_page_dir(
                Dialect::Sqlite,
                &["outputId"],
                paged,
                args.descending,
            )
        });
        // Preserve the base per-transaction output order without adding it to counts.
        let batch_order = if args.paged.is_none() && args.transaction_ids.is_some() {
            format!(" ORDER BY {}", Dialect::Sqlite.quote_column("vout"))
        } else {
            String::new()
        };
        let locking_clause = if args.for_update {
            Dialect::Sqlite.locking_clause("outputs")
        } else {
            String::new()
        };
        Ok((
            format!(
                "SELECT {columns} FROM outputs{where_clause}{ordered_page}{batch_order}{locking_clause}"
            ),
            binds,
        ))
    }

    fn build_outputs_count_query(
        args: &FindOutputsArgs,
    ) -> WalletResult<(String, Vec<SqliteBindValue>)> {
        let (where_clause, binds) = build_outputs_where(args)?;
        // Counts intentionally ignore paging and cover the entire filtered set.
        Ok((format!("SELECT COUNT(*) FROM outputs{where_clause}"), binds))
    }

    #[cfg(test)]
    pub(crate) fn outputs_find_sql(args: &FindOutputsArgs) -> WalletResult<String> {
        build_outputs_find_query(args).map(|(sql, _)| sql)
    }

    #[cfg(test)]
    pub(crate) fn outputs_count_sql(args: &FindOutputsArgs) -> WalletResult<String> {
        build_outputs_count_query(args).map(|(sql, _)| sql)
    }

    #[cfg(test)]
    pub(crate) fn all_count_sqls(
        paged: Option<Paged>,
    ) -> WalletResult<Vec<(&'static str, String)>> {
        let (users_sql, _) = build_users_count_query(&FindUsersArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (certificates_sql, _) = build_certificates_count_query(&FindCertificatesArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (certificate_fields_sql, _) =
            build_certificate_fields_count_query(&FindCertificateFieldsArgs {
                paged: paged.clone(),
                ..Default::default()
            });
        let (commissions_sql, _) = build_commissions_count_query(&FindCommissionsArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (monitor_events_sql, _) = build_monitor_events_count_query(&FindMonitorEventsArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (output_baskets_sql, _) = build_output_baskets_count_query(&FindOutputBasketsArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (output_tag_maps_sql, _) = build_output_tag_maps_count_query(&FindOutputTagMapsArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (output_tags_sql, _) = build_output_tags_count_query(&FindOutputTagsArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (outputs_sql, _) = build_outputs_count_query(&FindOutputsArgs {
            transaction_ids: Some(vec![11, 12]),
            paged: paged.clone(),
            ..Default::default()
        })?;
        let (proven_txs_sql, _) = build_proven_txs_count_query(&FindProvenTxsArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (proven_tx_reqs_sql, _) = build_proven_tx_reqs_count_query(&FindProvenTxReqsArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (settings_sql, _) = build_settings_count_query(&FindSettingsArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (sync_states_sql, _) = build_sync_states_count_query(&FindSyncStatesArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (transactions_sql, _) = build_transactions_count_query(&FindTransactionsArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (tx_label_maps_sql, _) = build_tx_label_maps_count_query(&FindTxLabelMapsArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (tx_labels_sql, _) = build_tx_labels_count_query(&FindTxLabelsArgs {
            paged: paged.clone(),
            ..Default::default()
        });
        let (tx_by_labels_where, _) = build_transactions_where_with_labels(
            &FindTransactionsArgs {
                paged,
                ..Default::default()
            },
            Some((&[1, 2], true)),
        );
        let tx_by_labels_sql = format!("SELECT COUNT(*) FROM transactions{tx_by_labels_where}");

        Ok(vec![
            ("count_users", users_sql),
            ("count_certificates", certificates_sql),
            ("count_certificate_fields", certificate_fields_sql),
            ("count_commissions", commissions_sql),
            ("count_monitor_events", monitor_events_sql),
            ("count_output_baskets", output_baskets_sql),
            ("count_output_tag_maps", output_tag_maps_sql),
            ("count_output_tags", output_tags_sql),
            ("count_outputs", outputs_sql),
            ("count_proven_txs", proven_txs_sql),
            ("count_proven_tx_reqs", proven_tx_reqs_sql),
            ("count_settings", settings_sql),
            ("count_sync_states", sync_states_sql),
            ("count_transactions", transactions_sql),
            ("count_tx_label_maps", tx_label_maps_sql),
            ("count_tx_labels", tx_labels_sql),
            ("count_transactions_by_labels", tx_by_labels_sql),
        ])
    }

    fn build_proven_txs_where(args: &FindProvenTxsArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.proven_tx_id {
            wb.add_eq("provenTxId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(txids) = &args.txids {
            wb.add_in("txid", txids.len());
            for txid in txids {
                binds.push(SqliteBindValue::String(txid.clone()));
            }
        } else if let Some(v) = &args.partial.txid {
            wb.add_eq("txid");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.height {
            wb.add_eq("height");
            binds.push(SqliteBindValue::Int32(*v));
        }
        if let Some(v) = &args.partial.block_hash {
            wb.add_eq("blockHash");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_proven_txs_count_query(args: &FindProvenTxsArgs) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_proven_txs_where(args);
        (
            format!("SELECT COUNT(*) FROM proven_txs{where_clause}"),
            binds,
        )
    }

    fn build_proven_tx_reqs_where(args: &FindProvenTxReqsArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.proven_tx_req_id {
            wb.add_eq("provenTxReqId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.proven_tx_id {
            wb.add_eq("provenTxId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        // Multi-status filter takes precedence over single partial.status
        if let Some(statuses) = &args.statuses {
            wb.add_in("status", statuses.len());
            for s in statuses {
                binds.push(SqliteBindValue::String(s.to_string()));
            }
        } else if let Some(v) = &args.partial.status {
            wb.add_eq("status");
            binds.push(SqliteBindValue::String(v.to_string()));
        }
        if let Some(v) = &args.partial.txid {
            wb.add_eq("txid");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.batch {
            wb.add_eq("batch");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.notified {
            wb.add_eq("notified");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_proven_tx_reqs_count_query(
        args: &FindProvenTxReqsArgs,
    ) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_proven_tx_reqs_where(args);
        (
            format!("SELECT COUNT(*) FROM proven_tx_reqs{where_clause}"),
            binds,
        )
    }

    fn build_settings_where(args: &FindSettingsArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.storage_identity_key {
            wb.add_eq("storageIdentityKey");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.storage_name {
            wb.add_eq("storageName");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.chain {
            wb.add_eq("chain");
            binds.push(SqliteBindValue::String(v.to_string()));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_settings_count_query(args: &FindSettingsArgs) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_settings_where(args);
        (
            format!("SELECT COUNT(*) FROM settings{where_clause}"),
            binds,
        )
    }

    fn build_sync_states_where(args: &FindSyncStatesArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.sync_state_id {
            wb.add_eq("syncStateId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.user_id {
            wb.add_eq("userId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.storage_identity_key {
            wb.add_eq("storageIdentityKey");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.storage_name {
            wb.add_eq("storageName");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.status {
            wb.add_eq("status");
            binds.push(SqliteBindValue::String(v.to_string()));
        }
        if let Some(v) = &args.partial.init {
            wb.add_eq("init");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_sync_states_count_query(args: &FindSyncStatesArgs) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_sync_states_where(args);
        (
            format!("SELECT COUNT(*) FROM sync_states{where_clause}"),
            binds,
        )
    }

    fn build_transactions_where(args: &FindTransactionsArgs) -> (String, Vec<SqliteBindValue>) {
        build_transactions_where_with_labels(args, None)
    }

    fn build_transactions_where_with_labels(
        args: &FindTransactionsArgs,
        label_filter: Option<(&[i64], bool)>,
    ) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.transaction_id {
            wb.add_eq("transactionId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.user_id {
            wb.add_eq("userId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.proven_tx_id {
            wb.add_eq("provenTxId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        // Multi-status filter takes precedence over single partial.status
        if let Some(statuses) = &args.status {
            wb.add_in("status", statuses.len());
            for s in statuses {
                binds.push(SqliteBindValue::String(s.to_string()));
            }
        } else if let Some(v) = &args.partial.status {
            wb.add_eq("status");
            binds.push(SqliteBindValue::String(v.to_string()));
        }
        if let Some(v) = &args.partial.reference {
            wb.add_eq("reference");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.is_outgoing {
            wb.add_eq("isOutgoing");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(v) = &args.partial.txid {
            wb.add_eq("txid");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(txids) = &args.txids {
            wb.add_in("txid", txids.len());
            binds.extend(txids.iter().cloned().map(SqliteBindValue::String));
        }
        if let Some((label_ids, query_mode_all)) = label_filter {
            let mut unique: Vec<i64> = Vec::with_capacity(label_ids.len());
            for id in label_ids {
                if !unique.contains(id) {
                    unique.push(*id);
                }
            }
            wb.add_map_filter(
                "tx_labels_map",
                "txLabelId",
                "transactionId",
                "transactions",
                "transactionId",
                unique.len(),
                query_mode_all,
            );
            if !unique.is_empty() {
                binds.push(SqliteBindValue::Bool(false));
                for id in &unique {
                    binds.push(SqliteBindValue::Int64(*id));
                }
                if query_mode_all {
                    binds.push(SqliteBindValue::Int64(unique.len() as i64));
                }
            }
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_transactions_count_query(
        args: &FindTransactionsArgs,
    ) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_transactions_where(args);
        (
            format!("SELECT COUNT(*) FROM transactions{where_clause}"),
            binds,
        )
    }

    fn build_tx_label_maps_where(args: &FindTxLabelMapsArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.tx_label_id {
            wb.add_eq("txLabelId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.transaction_id {
            wb.add_eq("transactionId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(ids) = &args.transaction_ids {
            wb.add_in("transactionId", ids.len());
            binds.extend(ids.iter().copied().map(SqliteBindValue::Int64));
        }
        if let Some(v) = &args.partial.is_deleted {
            wb.add_eq("isDeleted");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_tx_label_maps_count_query(
        args: &FindTxLabelMapsArgs,
    ) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_tx_label_maps_where(args);
        (
            format!("SELECT COUNT(*) FROM tx_labels_map{where_clause}"),
            binds,
        )
    }

    fn build_tx_labels_where(args: &FindTxLabelsArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        if let Some(v) = &args.partial.tx_label_id {
            wb.add_eq("txLabelId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(ids) = &args.tx_label_ids {
            wb.add_in("txLabelId", ids.len());
            binds.extend(ids.iter().copied().map(SqliteBindValue::Int64));
        }
        if let Some(labels) = &args.labels {
            wb.add_in("label", labels.len());
            binds.extend(labels.iter().cloned().map(SqliteBindValue::String));
        }
        if let Some(v) = &args.partial.user_id {
            wb.add_eq("userId");
            binds.push(SqliteBindValue::Int64(*v));
        }
        if let Some(v) = &args.partial.label {
            wb.add_eq("label");
            binds.push(SqliteBindValue::String(v.clone()));
        }
        if let Some(v) = &args.partial.is_deleted {
            wb.add_eq("isDeleted");
            binds.push(SqliteBindValue::Bool(*v));
        }
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        (wb.build_where(), binds)
    }

    fn build_tx_labels_count_query(args: &FindTxLabelsArgs) -> (String, Vec<SqliteBindValue>) {
        let (where_clause, binds) = build_tx_labels_where(args);
        (
            format!("SELECT COUNT(*) FROM tx_labels{where_clause}"),
            binds,
        )
    }

    // -----------------------------------------------------------------------
    // For-user WHERE builders
    // -----------------------------------------------------------------------

    #[allow(dead_code)]
    fn build_for_user_where(args: &FindForUserSincePagedArgs) -> (String, Vec<SqliteBindValue>) {
        let mut wb = WhereBuilder::new_sqlite();
        let mut binds = Vec::new();
        wb.add_eq("userId");
        binds.push(SqliteBindValue::Int64(args.user_id));
        if let Some(v) = &args.since {
            wb.add_gte("updated_at");
            binds.push(SqliteBindValue::String(
                v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            ));
        }
        let mut sql = wb.build_where();
        if let Some(paged) = &args.paged {
            sql.push_str(&WhereBuilder::build_ordered_page(
                Dialect::Sqlite,
                &["userId"],
                paged,
            ));
        }
        (sql, binds)
    }

    // -----------------------------------------------------------------------
    // StorageReader implementation
    // -----------------------------------------------------------------------

    #[async_trait]
    impl StorageReader for StorageSqlx<Sqlite> {
        async fn find_users(
            &self,
            args: &FindUsersArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<User>> {
            let (where_clause, binds) = build_users_where(args);
            let mut sql = format!("SELECT * FROM users{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["userId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_users(
            &self,
            args: &FindUsersArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_users_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_certificates(
            &self,
            args: &FindCertificatesArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<Certificate>> {
            let (where_clause, binds) = build_certificates_where(args);
            let mut sql = format!("SELECT * FROM certificates{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["certificateId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_certificates(
            &self,
            args: &FindCertificatesArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_certificates_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_certificate_fields(
            &self,
            args: &FindCertificateFieldsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<CertificateField>> {
            let (where_clause, binds) = build_certificate_fields_where(args);
            let mut sql = format!("SELECT * FROM certificate_fields{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["certificateId", "fieldName"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_certificate_fields(
            &self,
            args: &FindCertificateFieldsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_certificate_fields_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_commissions(
            &self,
            args: &FindCommissionsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<Commission>> {
            let (where_clause, binds) = build_commissions_where(args);
            let mut sql = format!("SELECT * FROM commissions{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["commissionId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_commissions(
            &self,
            args: &FindCommissionsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_commissions_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_monitor_events(
            &self,
            args: &FindMonitorEventsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<MonitorEvent>> {
            let (where_clause, binds) = build_monitor_events_where(args);
            let mut sql = format!("SELECT * FROM monitor_events{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page_dir(
                    Dialect::Sqlite,
                    &["id"],
                    paged,
                    true,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_monitor_events(
            &self,
            args: &FindMonitorEventsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_monitor_events_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_output_baskets(
            &self,
            args: &FindOutputBasketsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<OutputBasket>> {
            let (where_clause, binds) = build_output_baskets_where(args);
            let mut sql = format!("SELECT * FROM output_baskets{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["basketId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_output_baskets(
            &self,
            args: &FindOutputBasketsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_output_baskets_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_output_tag_maps(
            &self,
            args: &FindOutputTagMapsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<OutputTagMap>> {
            let (where_clause, binds) = build_output_tag_maps_where(args);
            let mut sql = format!("SELECT * FROM output_tags_map{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["outputId", "outputTagId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_output_tag_maps(
            &self,
            args: &FindOutputTagMapsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_output_tag_maps_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_output_tags(
            &self,
            args: &FindOutputTagsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<OutputTag>> {
            let (where_clause, binds) = build_output_tags_where(args);
            let mut sql = format!("SELECT * FROM output_tags{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["outputTagId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_output_tags(
            &self,
            args: &FindOutputTagsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_output_tags_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_outputs(
            &self,
            args: &FindOutputsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<Output>> {
            if args.for_update && trx.is_none() {
                return Err(WalletError::InvalidParameter {
                    parameter: "trx".to_string(),
                    must_be: "supplied when args.forUpdate is true".to_string(),
                });
            }
            let (sql, binds) = build_outputs_find_query(args)?;
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_outputs(
            &self,
            args: &FindOutputsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_outputs_count_query(args)?;
            query_count(self, &sql, binds, trx).await
        }

        async fn find_proven_txs(
            &self,
            args: &FindProvenTxsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<ProvenTx>> {
            let (where_clause, binds) = build_proven_txs_where(args);
            let cols = if args.no_raw_tx {
                "created_at, updated_at, provenTxId, txid, height, `index`, merklePath, X'' AS rawTx, blockHash, merkleRoot"
            } else {
                "*"
            };
            let mut sql = format!("SELECT {cols} FROM proven_txs{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["provenTxId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_proven_txs(
            &self,
            args: &FindProvenTxsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_proven_txs_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_proven_tx_reqs(
            &self,
            args: &FindProvenTxReqsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<ProvenTxReq>> {
            let (where_clause, binds) = build_proven_tx_reqs_where(args);
            let mut sql = format!("SELECT * FROM proven_tx_reqs{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["provenTxReqId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_proven_tx_reqs(
            &self,
            args: &FindProvenTxReqsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_proven_tx_reqs_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_settings(
            &self,
            args: &FindSettingsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<Settings>> {
            let (where_clause, binds) = build_settings_where(args);
            let mut sql = format!("SELECT * FROM settings{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["storageIdentityKey"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_settings(
            &self,
            args: &FindSettingsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_settings_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_sync_states(
            &self,
            args: &FindSyncStatesArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<SyncState>> {
            let (where_clause, binds) = build_sync_states_where(args);
            let mut sql = format!("SELECT * FROM sync_states{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["syncStateId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_sync_states(
            &self,
            args: &FindSyncStatesArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_sync_states_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_transactions(
            &self,
            args: &FindTransactionsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<Transaction>> {
            let (where_clause, binds) = build_transactions_where(args);
            let cols = if args.no_raw_tx {
                "created_at, updated_at, transactionId, userId, provenTxId, status, reference, isOutgoing, satoshis, description, version, lockTime, txid, NULL AS inputBEEF, NULL AS rawTx"
            } else {
                "*"
            };
            let mut sql = format!("SELECT {cols} FROM transactions{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["transactionId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_transactions(
            &self,
            args: &FindTransactionsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_transactions_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_transactions_by_labels(
            &self,
            args: &FindTransactionsArgs,
            label_ids: &[i64],
            query_mode_all: bool,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<Transaction>> {
            let (where_clause, binds) =
                build_transactions_where_with_labels(args, Some((label_ids, query_mode_all)));
            let cols = if args.no_raw_tx {
                "created_at, updated_at, transactionId, userId, provenTxId, status, reference, isOutgoing, satoshis, description, version, lockTime, txid, NULL AS inputBEEF, NULL AS rawTx"
            } else {
                "*"
            };
            let mut sql = format!("SELECT {cols} FROM transactions{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["transactionId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_transactions_by_labels(
            &self,
            args: &FindTransactionsArgs,
            label_ids: &[i64],
            query_mode_all: bool,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (where_clause, binds) =
                build_transactions_where_with_labels(args, Some((label_ids, query_mode_all)));
            let sql = format!("SELECT COUNT(*) FROM transactions{where_clause}");
            query_count(self, &sql, binds, trx).await
        }

        async fn find_tx_label_maps(
            &self,
            args: &FindTxLabelMapsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<TxLabelMap>> {
            let (where_clause, binds) = build_tx_label_maps_where(args);
            let mut sql = format!("SELECT * FROM tx_labels_map{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["transactionId", "txLabelId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_tx_label_maps(
            &self,
            args: &FindTxLabelMapsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_tx_label_maps_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        async fn find_tx_labels(
            &self,
            args: &FindTxLabelsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<TxLabel>> {
            let (where_clause, binds) = build_tx_labels_where(args);
            let mut sql = format!("SELECT * FROM tx_labels{where_clause}");
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["txLabelId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn count_tx_labels(
            &self,
            args: &FindTxLabelsArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let (sql, binds) = build_tx_labels_count_query(args);
            query_count(self, &sql, binds, trx).await
        }

        // -------------------------------------------------------------------
        // For-user methods
        // -------------------------------------------------------------------

        async fn get_proven_txs_for_user(
            &self,
            args: &FindForUserSincePagedArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<ProvenTx>> {
            // Join through transactions to find proven_txs for a user
            let mut sql = String::from(
                "SELECT DISTINCT pt.* FROM proven_txs pt \
                 INNER JOIN transactions t ON t.provenTxId = pt.provenTxId \
                 WHERE t.userId = ?",
            );
            let mut binds = vec![SqliteBindValue::Int64(args.user_id)];
            if let Some(v) = &args.since {
                sql.push_str(" AND pt.updated_at >= ?");
                binds.push(SqliteBindValue::String(
                    v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                ));
            }
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["pt.provenTxId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn get_proven_tx_reqs_for_user(
            &self,
            args: &FindForUserSincePagedArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<ProvenTxReq>> {
            // Join through transactions to find proven_tx_reqs for a user
            let mut sql = String::from(
                "SELECT DISTINCT ptr.* FROM proven_tx_reqs ptr \
                 INNER JOIN transactions t ON t.txid = ptr.txid \
                 WHERE t.userId = ?",
            );
            let mut binds = vec![SqliteBindValue::Int64(args.user_id)];
            if let Some(v) = &args.since {
                sql.push_str(" AND ptr.updated_at >= ?");
                binds.push(SqliteBindValue::String(
                    v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                ));
            }
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["ptr.provenTxReqId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn get_tx_label_maps_for_user(
            &self,
            args: &FindForUserSincePagedArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<TxLabelMap>> {
            // Join through tx_labels to find maps for a user
            let mut sql = String::from(
                "SELECT DISTINCT tlm.* FROM tx_labels_map tlm \
                 INNER JOIN tx_labels tl ON tl.txLabelId = tlm.txLabelId \
                 WHERE tl.userId = ?",
            );
            let mut binds = vec![SqliteBindValue::Int64(args.user_id)];
            if let Some(v) = &args.since {
                sql.push_str(" AND tlm.updated_at >= ?");
                binds.push(SqliteBindValue::String(
                    v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                ));
            }
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["tlm.transactionId", "tlm.txLabelId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }

        async fn get_output_tag_maps_for_user(
            &self,
            args: &FindForUserSincePagedArgs,
            trx: Option<&TrxToken>,
        ) -> WalletResult<Vec<OutputTagMap>> {
            // Join through output_tags to find maps for a user
            let mut sql = String::from(
                "SELECT DISTINCT otm.* FROM output_tags_map otm \
                 INNER JOIN output_tags ot ON ot.outputTagId = otm.outputTagId \
                 WHERE ot.userId = ?",
            );
            let mut binds = vec![SqliteBindValue::Int64(args.user_id)];
            if let Some(v) = &args.since {
                sql.push_str(" AND otm.updated_at >= ?");
                binds.push(SqliteBindValue::String(
                    v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                ));
            }
            if let Some(paged) = &args.paged {
                sql.push_str(&WhereBuilder::build_ordered_page(
                    Dialect::Sqlite,
                    &["otm.outputId", "otm.outputTagId"],
                    paged,
                ));
            }
            query_rows(self, &sql, binds, trx).await
        }
    }
}

// ---------------------------------------------------------------------------
// Macro-generated MySQL and PostgreSQL StorageReader implementations
// ---------------------------------------------------------------------------
//
// Design decision: Macro-based code generation (Plan Option A).
// sqlx's generic trait bounds make truly generic code difficult because
// each backend has its own Row/Arguments types. A macro generates nearly
// identical code for each backend, varying only the DB type, Row type,
// Arguments type, placeholder style, trx extraction function, and dialect.
// ---------------------------------------------------------------------------

/// Generates a complete StorageReader implementation for a non-SQLite backend.
///
/// Parameters:
///   $feature   -- cargo feature gate string (e.g., "mysql")
///   $mod_name  -- module name (e.g., mysql_impl)
///   $db        -- sqlx database type (e.g., sqlx::MySql)
///   $row       -- sqlx row type (e.g., sqlx::mysql::MySqlRow)
///   $args_ty   -- sqlx arguments type (e.g., sqlx::mysql::MySqlArguments)
///   $dialect   -- Dialect variant (e.g., Dialect::Mysql)
///   $extract   -- trx extraction function (e.g., StorageSqlx::<sqlx::MySql>::extract_mysql_trx)
///   $trx_name  -- human name for error messages (e.g., "MySQL")
macro_rules! impl_storage_reader_find {
    (
        feature = $feature:literal,
        mod_name = $mod_name:ident,
        db = $db:ty,
        row = $row:ty,
        args_ty = $args_ty:ty,
        dialect = $dialect:expr,
        extract_trx = $extract:path,
        trx_name = $trx_name:literal
    ) => {
        #[cfg(feature = $feature)]
        mod $mod_name {
            use async_trait::async_trait;
            use sqlx::{FromRow, Row};

            use crate::error::{WalletError, WalletResult};
            use crate::storage::find_args::*;
            use crate::storage::sqlx_impl::dialect::{Dialect, WhereBuilder};
            use crate::storage::sqlx_impl::StorageSqlx;
            use crate::storage::traits::reader::StorageReader;
            use crate::storage::TrxToken;
            use crate::tables::*;

            #[derive(Debug, Clone)]
            enum BindVal {
                Int64(i64),
                Int32(i32),
                String(String),
                Bool(bool),
                DateTime(chrono::NaiveDateTime),
            }

            fn bind_value<'q, T>(
                q: sqlx::query::QueryAs<'q, $db, T, $args_ty>,
                val: &'q BindVal,
            ) -> sqlx::query::QueryAs<'q, $db, T, $args_ty>
            where
                T: for<'r> FromRow<'r, $row>,
            {
                match val {
                    BindVal::Int64(v) => q.bind(*v),
                    BindVal::Int32(v) => q.bind(*v),
                    BindVal::String(v) => q.bind(v.as_str()),
                    BindVal::Bool(v) => q.bind(*v),
                    BindVal::DateTime(v) => q.bind(*v),
                }
            }

            fn bind_value_raw<'q>(
                q: sqlx::query::Query<'q, $db, $args_ty>,
                val: &'q BindVal,
            ) -> sqlx::query::Query<'q, $db, $args_ty> {
                match val {
                    BindVal::Int64(v) => q.bind(*v),
                    BindVal::Int32(v) => q.bind(*v),
                    BindVal::String(v) => q.bind(v.as_str()),
                    BindVal::Bool(v) => q.bind(*v),
                    BindVal::DateTime(v) => q.bind(*v),
                }
            }

            async fn query_rows<T: for<'r> FromRow<'r, $row> + Send + Unpin>(
                storage: &StorageSqlx<$db>,
                sql: &str,
                binds: Vec<BindVal>,
                trx: Option<&TrxToken>,
            ) -> WalletResult<Vec<T>> {
                storage.record_sql_statement();
                if let Some(trx_token) = trx {
                    let inner = $extract(trx_token)?;
                    let mut guard = inner.lock().await;
                    let tx = guard.as_mut().ok_or_else(|| {
                        WalletError::Internal("Transaction already consumed".to_string())
                    })?;
                    let mut q = sqlx::query_as::<_, T>(sql);
                    for bind in &binds {
                        q = bind_value(q, bind);
                    }
                    let rows = q.fetch_all(&mut **tx).await?;
                    Ok(rows)
                } else {
                    let pool = storage.read_pool();
                    let mut q = sqlx::query_as::<_, T>(sql);
                    for bind in &binds {
                        q = bind_value(q, bind);
                    }
                    let rows = q.fetch_all(pool).await?;
                    Ok(rows)
                }
            }

            async fn query_count(
                storage: &StorageSqlx<$db>,
                sql: &str,
                binds: Vec<BindVal>,
                trx: Option<&TrxToken>,
            ) -> WalletResult<i64> {
                storage.record_sql_statement();
                if let Some(trx_token) = trx {
                    let inner = $extract(trx_token)?;
                    let mut guard = inner.lock().await;
                    let tx = guard.as_mut().ok_or_else(|| {
                        WalletError::Internal("Transaction already consumed".to_string())
                    })?;
                    let mut q = sqlx::query(sql);
                    for bind in &binds {
                        q = bind_value_raw(q, bind);
                    }
                    let row = q.fetch_one(&mut **tx).await?;
                    let count: i64 = row.get(0);
                    Ok(count)
                } else {
                    let pool = storage.read_pool();
                    let mut q = sqlx::query(sql);
                    for bind in &binds {
                        q = bind_value_raw(q, bind);
                    }
                    let row = q.fetch_one(pool).await?;
                    let count: i64 = row.get(0);
                    Ok(count)
                }
            }

            // WHERE clause builders -- identical logic, just use dialect-aware WhereBuilder.
            // Paging is appended only by find queries; counts intentionally ignore it
            // and cover the entire filtered set.

            fn wb() -> WhereBuilder {
                WhereBuilder::new($dialect)
            }

            fn build_users_where(args: &FindUsersArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.user_id {
                    w.add_eq("userId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.identity_key {
                    w.add_eq("identityKey");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.active_storage {
                    w.add_eq("activeStorage");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_users_count_query(args: &FindUsersArgs) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_users_where(args);
                (format!("SELECT COUNT(*) FROM users{where_clause}"), binds)
            }

            fn build_certificates_where(args: &FindCertificatesArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.certificate_id {
                    w.add_eq("certificateId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.user_id {
                    w.add_eq("userId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.cert_type {
                    w.add_eq("type");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.serial_number {
                    w.add_eq("serialNumber");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.certifier {
                    w.add_eq("certifier");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.subject {
                    w.add_eq("subject");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.verifier {
                    w.add_eq("verifier");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.revocation_outpoint {
                    w.add_eq("revocationOutpoint");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.signature {
                    w.add_eq("signature");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.is_deleted {
                    w.add_eq("isDeleted");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(certifiers) = &args.certifiers {
                    w.add_in("certifier", certifiers.len());
                    for c in certifiers {
                        binds.push(BindVal::String(c.clone()));
                    }
                }
                if let Some(types) = &args.types {
                    w.add_in("type", types.len());
                    for t in types {
                        binds.push(BindVal::String(t.clone()));
                    }
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_certificates_count_query(
                args: &FindCertificatesArgs,
            ) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_certificates_where(args);
                (
                    format!("SELECT COUNT(*) FROM certificates{where_clause}"),
                    binds,
                )
            }

            fn build_certificate_fields_where(
                args: &FindCertificateFieldsArgs,
            ) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.certificate_id {
                    w.add_eq("certificateId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.user_id {
                    w.add_eq("userId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.field_name {
                    w.add_eq("fieldName");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.field_value {
                    w.add_eq("fieldValue");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.master_key {
                    w.add_eq("masterKey");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_certificate_fields_count_query(
                args: &FindCertificateFieldsArgs,
            ) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_certificate_fields_where(args);
                (
                    format!("SELECT COUNT(*) FROM certificate_fields{where_clause}"),
                    binds,
                )
            }

            fn build_commissions_where(args: &FindCommissionsArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.commission_id {
                    w.add_eq("commissionId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.user_id {
                    w.add_eq("userId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.transaction_id {
                    w.add_eq("transactionId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.satoshis {
                    w.add_eq("satoshis");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.key_offset {
                    w.add_eq("keyOffset");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.is_redeemed {
                    w.add_eq("isRedeemed");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_commissions_count_query(args: &FindCommissionsArgs) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_commissions_where(args);
                (
                    format!("SELECT COUNT(*) FROM commissions{where_clause}"),
                    binds,
                )
            }

            fn build_monitor_events_where(args: &FindMonitorEventsArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.id {
                    w.add_eq("id");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.event {
                    w.add_eq("event");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_monitor_events_count_query(
                args: &FindMonitorEventsArgs,
            ) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_monitor_events_where(args);
                (
                    format!("SELECT COUNT(*) FROM monitor_events{where_clause}"),
                    binds,
                )
            }

            fn build_output_baskets_where(args: &FindOutputBasketsArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.basket_id {
                    w.add_eq("basketId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.user_id {
                    w.add_eq("userId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.name {
                    w.add_eq("name");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.is_deleted {
                    w.add_eq("isDeleted");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_output_baskets_count_query(
                args: &FindOutputBasketsArgs,
            ) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_output_baskets_where(args);
                (
                    format!("SELECT COUNT(*) FROM output_baskets{where_clause}"),
                    binds,
                )
            }

            fn build_output_tag_maps_where(args: &FindOutputTagMapsArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.output_tag_id {
                    w.add_eq("outputTagId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.output_id {
                    w.add_eq("outputId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(ids) = &args.output_ids {
                    w.add_in("outputId", ids.len());
                    binds.extend(ids.iter().copied().map(BindVal::Int64));
                }
                if let Some(v) = &args.partial.is_deleted {
                    w.add_eq("isDeleted");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_output_tag_maps_count_query(
                args: &FindOutputTagMapsArgs,
            ) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_output_tag_maps_where(args);
                (
                    format!("SELECT COUNT(*) FROM output_tags_map{where_clause}"),
                    binds,
                )
            }

            fn build_output_tags_where(args: &FindOutputTagsArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.output_tag_id {
                    w.add_eq("outputTagId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(ids) = &args.output_tag_ids {
                    w.add_in("outputTagId", ids.len());
                    binds.extend(ids.iter().copied().map(BindVal::Int64));
                }
                if let Some(v) = &args.partial.user_id {
                    w.add_eq("userId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.tag {
                    w.add_eq("tag");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(tags) = &args.tags {
                    w.add_in("tag", tags.len());
                    binds.extend(tags.iter().cloned().map(BindVal::String));
                }
                if let Some(v) = &args.partial.is_deleted {
                    w.add_eq("isDeleted");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_output_tags_count_query(args: &FindOutputTagsArgs) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_output_tags_where(args);
                (
                    format!("SELECT COUNT(*) FROM output_tags{where_clause}"),
                    binds,
                )
            }

            fn build_outputs_where(args: &FindOutputsArgs) -> WalletResult<(String, Vec<BindVal>)> {
                if args.partial.locking_script.is_some() {
                    return Err(WalletError::InvalidParameter {
                        parameter: "args.partial.lockingScript".to_string(),
                        must_be: "undefined. Outputs may not be found by lockingScript value."
                            .to_string(),
                    });
                }
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.output_id {
                    w.add_eq("outputId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.user_id {
                    w.add_eq("userId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.transaction_id {
                    w.add_eq("transactionId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(ids) = &args.transaction_ids {
                    w.add_in("transactionId", ids.len());
                    binds.extend(ids.iter().copied().map(BindVal::Int64));
                }
                if let Some(v) = &args.partial.basket_id {
                    w.add_eq("basketId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.spendable {
                    w.add_eq("spendable");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(v) = &args.partial.change {
                    w.add_eq("change");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(v) = &args.partial.vout {
                    w.add_eq("vout");
                    binds.push(BindVal::Int32(*v));
                }
                if let Some(v) = &args.partial.satoshis {
                    w.add_eq("satoshis");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.provided_by {
                    w.add_eq("providedBy");
                    binds.push(BindVal::String(v.to_string()));
                }
                if let Some(v) = &args.partial.purpose {
                    w.add_eq("purpose");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.output_type {
                    w.add_eq("type");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.txid {
                    w.add_eq("txid");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.sender_identity_key {
                    w.add_eq("senderIdentityKey");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.spent_by {
                    w.add_eq("spentBy");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(ids) = &args.spent_by_ids {
                    w.add_in("spentBy", ids.len());
                    binds.extend(ids.iter().copied().map(BindVal::Int64));
                }
                if let Some(v) = &args.partial.output_description {
                    w.add_eq("outputDescription");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.spending_description {
                    w.add_eq("spendingDescription");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.custom_instructions {
                    w.add_eq("customInstructions");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.script_length {
                    w.add_eq("scriptLength");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.script_offset {
                    w.add_eq("scriptOffset");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(statuses) = &args.tx_status {
                    w.add_subquery_in(
                        "transactions",
                        "status",
                        "transactionId",
                        "outputs",
                        "transactionId",
                        statuses.len(),
                    );
                    for s in statuses {
                        binds.push(BindVal::String(s.to_string()));
                    }
                }
                if let Some(tag_ids) = &args.tag_ids {
                    let mut unique: Vec<i64> = Vec::with_capacity(tag_ids.len());
                    for id in tag_ids {
                        if !unique.contains(id) {
                            unique.push(*id);
                        }
                    }
                    w.add_map_filter(
                        "output_tags_map",
                        "outputTagId",
                        "outputId",
                        "outputs",
                        "outputId",
                        unique.len(),
                        args.tag_query_mode_all,
                    );
                    if !unique.is_empty() {
                        binds.push(BindVal::Bool(false));
                        for id in &unique {
                            binds.push(BindVal::Int64(*id));
                        }
                        if args.tag_query_mode_all {
                            binds.push(BindVal::Int64(unique.len() as i64));
                        }
                    }
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                Ok((w.build_where(), binds))
            }

            fn build_outputs_find_query(
                args: &FindOutputsArgs,
            ) -> WalletResult<(String, Vec<BindVal>)> {
                if args.for_update && args.paged.is_some() {
                    return Err(WalletError::InvalidParameter {
                        parameter: "args.paged".to_string(),
                        must_be: "undefined when args.forUpdate is true; SKIP LOCKED cannot be combined with OFFSET pagination"
                            .to_string(),
                    });
                }
                let (where_clause, binds) = build_outputs_where(args)?;
                let columns = if args.no_script {
                    super::outputs_without_locking_script($dialect)
                } else {
                    "*".to_string()
                };
                let ordered_page = args.paged.as_ref().map_or_else(String::new, |paged| {
                    WhereBuilder::build_ordered_page_dir(
                        $dialect,
                        &["outputId"],
                        paged,
                        args.descending,
                    )
                });
                // Preserve the base per-transaction output order without adding it to counts.
                let batch_order = if args.paged.is_none() && args.transaction_ids.is_some() {
                    format!(" ORDER BY {}", $dialect.quote_column("vout"))
                } else {
                    String::new()
                };
                let locking_clause = if args.for_update {
                    $dialect.locking_clause("outputs")
                } else {
                    String::new()
                };
                Ok((
                    format!(
                        "SELECT {columns} FROM outputs{where_clause}{ordered_page}{batch_order}{locking_clause}"
                    ),
                    binds,
                ))
            }

            fn build_outputs_count_query(
                args: &FindOutputsArgs,
            ) -> WalletResult<(String, Vec<BindVal>)> {
                let (where_clause, binds) = build_outputs_where(args)?;
                // Counts intentionally ignore paging and cover the entire filtered set.
                Ok((format!("SELECT COUNT(*) FROM outputs{where_clause}"), binds))
            }

            #[cfg(test)]
            pub(crate) fn outputs_find_sql(args: &FindOutputsArgs) -> WalletResult<String> {
                build_outputs_find_query(args).map(|(sql, _)| sql)
            }

            #[cfg(test)]
            pub(crate) fn outputs_count_sql(args: &FindOutputsArgs) -> WalletResult<String> {
                build_outputs_count_query(args).map(|(sql, _)| sql)
            }

            #[cfg(test)]
            pub(crate) fn all_count_sqls(
                paged: Option<Paged>,
            ) -> WalletResult<Vec<(&'static str, String)>> {
                let (users_sql, _) = build_users_count_query(&FindUsersArgs {
                    paged: paged.clone(),
                    ..Default::default()
                });
                let (certificates_sql, _) = build_certificates_count_query(&FindCertificatesArgs {
                    paged: paged.clone(),
                    ..Default::default()
                });
                let (certificate_fields_sql, _) =
                    build_certificate_fields_count_query(&FindCertificateFieldsArgs {
                        paged: paged.clone(),
                        ..Default::default()
                    });
                let (commissions_sql, _) = build_commissions_count_query(&FindCommissionsArgs {
                    paged: paged.clone(),
                    ..Default::default()
                });
                let (monitor_events_sql, _) =
                    build_monitor_events_count_query(&FindMonitorEventsArgs {
                        paged: paged.clone(),
                        ..Default::default()
                    });
                let (output_baskets_sql, _) =
                    build_output_baskets_count_query(&FindOutputBasketsArgs {
                        paged: paged.clone(),
                        ..Default::default()
                    });
                let (output_tag_maps_sql, _) =
                    build_output_tag_maps_count_query(&FindOutputTagMapsArgs {
                        paged: paged.clone(),
                        ..Default::default()
                    });
                let (output_tags_sql, _) = build_output_tags_count_query(&FindOutputTagsArgs {
                    paged: paged.clone(),
                    ..Default::default()
                });
                let (outputs_sql, _) = build_outputs_count_query(&FindOutputsArgs {
                    transaction_ids: Some(vec![11, 12]),
                    paged: paged.clone(),
                    ..Default::default()
                })?;
                let (proven_txs_sql, _) = build_proven_txs_count_query(&FindProvenTxsArgs {
                    paged: paged.clone(),
                    ..Default::default()
                });
                let (proven_tx_reqs_sql, _) =
                    build_proven_tx_reqs_count_query(&FindProvenTxReqsArgs {
                        paged: paged.clone(),
                        ..Default::default()
                    });
                let (settings_sql, _) = build_settings_count_query(&FindSettingsArgs {
                    paged: paged.clone(),
                    ..Default::default()
                });
                let (sync_states_sql, _) = build_sync_states_count_query(&FindSyncStatesArgs {
                    paged: paged.clone(),
                    ..Default::default()
                });
                let (transactions_sql, _) = build_transactions_count_query(&FindTransactionsArgs {
                    paged: paged.clone(),
                    ..Default::default()
                });
                let (tx_label_maps_sql, _) =
                    build_tx_label_maps_count_query(&FindTxLabelMapsArgs {
                        paged: paged.clone(),
                        ..Default::default()
                    });
                let (tx_labels_sql, _) = build_tx_labels_count_query(&FindTxLabelsArgs {
                    paged: paged.clone(),
                    ..Default::default()
                });
                let (tx_by_labels_where, _) = build_transactions_where_with_labels(
                    &FindTransactionsArgs {
                        paged,
                        ..Default::default()
                    },
                    Some((&[1, 2], true)),
                );
                let tx_by_labels_sql =
                    format!("SELECT COUNT(*) FROM transactions{tx_by_labels_where}");

                Ok(vec![
                    ("count_users", users_sql),
                    ("count_certificates", certificates_sql),
                    ("count_certificate_fields", certificate_fields_sql),
                    ("count_commissions", commissions_sql),
                    ("count_monitor_events", monitor_events_sql),
                    ("count_output_baskets", output_baskets_sql),
                    ("count_output_tag_maps", output_tag_maps_sql),
                    ("count_output_tags", output_tags_sql),
                    ("count_outputs", outputs_sql),
                    ("count_proven_txs", proven_txs_sql),
                    ("count_proven_tx_reqs", proven_tx_reqs_sql),
                    ("count_settings", settings_sql),
                    ("count_sync_states", sync_states_sql),
                    ("count_transactions", transactions_sql),
                    ("count_tx_label_maps", tx_label_maps_sql),
                    ("count_tx_labels", tx_labels_sql),
                    ("count_transactions_by_labels", tx_by_labels_sql),
                ])
            }

            fn build_proven_txs_where(args: &FindProvenTxsArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.proven_tx_id {
                    w.add_eq("provenTxId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(txids) = &args.txids {
                    w.add_in("txid", txids.len());
                    for txid in txids {
                        binds.push(BindVal::String(txid.clone()));
                    }
                } else if let Some(v) = &args.partial.txid {
                    w.add_eq("txid");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.height {
                    w.add_eq("height");
                    binds.push(BindVal::Int32(*v));
                }
                if let Some(v) = &args.partial.block_hash {
                    w.add_eq("blockHash");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_proven_txs_count_query(args: &FindProvenTxsArgs) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_proven_txs_where(args);
                (
                    format!("SELECT COUNT(*) FROM proven_txs{where_clause}"),
                    binds,
                )
            }

            fn build_proven_tx_reqs_where(args: &FindProvenTxReqsArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.proven_tx_req_id {
                    w.add_eq("provenTxReqId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.proven_tx_id {
                    w.add_eq("provenTxId");
                    binds.push(BindVal::Int64(*v));
                }
                // Multi-status filter takes precedence over single partial.status
                if let Some(statuses) = &args.statuses {
                    w.add_in("status", statuses.len());
                    for s in statuses {
                        binds.push(BindVal::String(s.to_string()));
                    }
                } else if let Some(v) = &args.partial.status {
                    w.add_eq("status");
                    binds.push(BindVal::String(v.to_string()));
                }
                if let Some(v) = &args.partial.txid {
                    w.add_eq("txid");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.batch {
                    w.add_eq("batch");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.notified {
                    w.add_eq("notified");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_proven_tx_reqs_count_query(
                args: &FindProvenTxReqsArgs,
            ) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_proven_tx_reqs_where(args);
                (
                    format!("SELECT COUNT(*) FROM proven_tx_reqs{where_clause}"),
                    binds,
                )
            }

            fn build_settings_where(args: &FindSettingsArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.storage_identity_key {
                    w.add_eq("storageIdentityKey");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.storage_name {
                    w.add_eq("storageName");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.chain {
                    w.add_eq("chain");
                    binds.push(BindVal::String(v.to_string()));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_settings_count_query(args: &FindSettingsArgs) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_settings_where(args);
                (
                    format!("SELECT COUNT(*) FROM settings{where_clause}"),
                    binds,
                )
            }

            fn build_sync_states_where(args: &FindSyncStatesArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.sync_state_id {
                    w.add_eq("syncStateId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.user_id {
                    w.add_eq("userId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.storage_identity_key {
                    w.add_eq("storageIdentityKey");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.storage_name {
                    w.add_eq("storageName");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.status {
                    w.add_eq("status");
                    binds.push(BindVal::String(v.to_string()));
                }
                if let Some(v) = &args.partial.init {
                    w.add_eq("init");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_sync_states_count_query(args: &FindSyncStatesArgs) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_sync_states_where(args);
                (
                    format!("SELECT COUNT(*) FROM sync_states{where_clause}"),
                    binds,
                )
            }

            fn build_transactions_where(args: &FindTransactionsArgs) -> (String, Vec<BindVal>) {
                build_transactions_where_with_labels(args, None)
            }

            fn build_transactions_where_with_labels(
                args: &FindTransactionsArgs,
                label_filter: Option<(&[i64], bool)>,
            ) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.transaction_id {
                    w.add_eq("transactionId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.user_id {
                    w.add_eq("userId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.proven_tx_id {
                    w.add_eq("provenTxId");
                    binds.push(BindVal::Int64(*v));
                }
                // Multi-status filter takes precedence over single partial.status
                if let Some(statuses) = &args.status {
                    w.add_in("status", statuses.len());
                    for s in statuses {
                        binds.push(BindVal::String(s.to_string()));
                    }
                } else if let Some(v) = &args.partial.status {
                    w.add_eq("status");
                    binds.push(BindVal::String(v.to_string()));
                }
                if let Some(v) = &args.partial.reference {
                    w.add_eq("reference");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.is_outgoing {
                    w.add_eq("isOutgoing");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(v) = &args.partial.txid {
                    w.add_eq("txid");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(txids) = &args.txids {
                    w.add_in("txid", txids.len());
                    binds.extend(txids.iter().cloned().map(BindVal::String));
                }
                if let Some((label_ids, query_mode_all)) = label_filter {
                    let mut unique: Vec<i64> = Vec::with_capacity(label_ids.len());
                    for id in label_ids {
                        if !unique.contains(id) {
                            unique.push(*id);
                        }
                    }
                    w.add_map_filter(
                        "tx_labels_map",
                        "txLabelId",
                        "transactionId",
                        "transactions",
                        "transactionId",
                        unique.len(),
                        query_mode_all,
                    );
                    if !unique.is_empty() {
                        binds.push(BindVal::Bool(false));
                        for id in &unique {
                            binds.push(BindVal::Int64(*id));
                        }
                        if query_mode_all {
                            binds.push(BindVal::Int64(unique.len() as i64));
                        }
                    }
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_transactions_count_query(
                args: &FindTransactionsArgs,
            ) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_transactions_where(args);
                (
                    format!("SELECT COUNT(*) FROM transactions{where_clause}"),
                    binds,
                )
            }

            fn build_tx_label_maps_where(args: &FindTxLabelMapsArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.tx_label_id {
                    w.add_eq("txLabelId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.transaction_id {
                    w.add_eq("transactionId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(ids) = &args.transaction_ids {
                    w.add_in("transactionId", ids.len());
                    binds.extend(ids.iter().copied().map(BindVal::Int64));
                }
                if let Some(v) = &args.partial.is_deleted {
                    w.add_eq("isDeleted");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_tx_label_maps_count_query(
                args: &FindTxLabelMapsArgs,
            ) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_tx_label_maps_where(args);
                (
                    format!("SELECT COUNT(*) FROM tx_labels_map{where_clause}"),
                    binds,
                )
            }

            fn build_tx_labels_where(args: &FindTxLabelsArgs) -> (String, Vec<BindVal>) {
                let mut w = wb();
                let mut binds = Vec::new();
                if let Some(v) = &args.partial.tx_label_id {
                    w.add_eq("txLabelId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(ids) = &args.tx_label_ids {
                    w.add_in("txLabelId", ids.len());
                    binds.extend(ids.iter().copied().map(BindVal::Int64));
                }
                if let Some(labels) = &args.labels {
                    w.add_in("label", labels.len());
                    binds.extend(labels.iter().cloned().map(BindVal::String));
                }
                if let Some(v) = &args.partial.user_id {
                    w.add_eq("userId");
                    binds.push(BindVal::Int64(*v));
                }
                if let Some(v) = &args.partial.label {
                    w.add_eq("label");
                    binds.push(BindVal::String(v.clone()));
                }
                if let Some(v) = &args.partial.is_deleted {
                    w.add_eq("isDeleted");
                    binds.push(BindVal::Bool(*v));
                }
                if let Some(v) = &args.since {
                    w.add_gte("updated_at");
                    binds.push(BindVal::DateTime(*v));
                }
                (w.build_where(), binds)
            }

            fn build_tx_labels_count_query(args: &FindTxLabelsArgs) -> (String, Vec<BindVal>) {
                let (where_clause, binds) = build_tx_labels_where(args);
                (
                    format!("SELECT COUNT(*) FROM tx_labels{where_clause}"),
                    binds,
                )
            }

            // -- For-user helper placeholder --
            fn ph(index: usize) -> String {
                crate::storage::sqlx_impl::dialect::placeholder($dialect, index)
            }

            fn qc(col: &str) -> String {
                $dialect.quote_column(col)
            }

            // StorageReader implementation
            #[async_trait]
            impl StorageReader for StorageSqlx<$db> {
                async fn find_users(
                    &self,
                    args: &FindUsersArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<User>> {
                    let (w, b) = build_users_where(args);
                    let mut sql = format!("SELECT {} FROM users{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["userId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_users(
                    &self,
                    args: &FindUsersArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_users_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_certificates(
                    &self,
                    args: &FindCertificatesArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<Certificate>> {
                    let (w, b) = build_certificates_where(args);
                    let mut sql = format!("SELECT {} FROM certificates{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["certificateId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_certificates(
                    &self,
                    args: &FindCertificatesArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_certificates_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_certificate_fields(
                    &self,
                    args: &FindCertificateFieldsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<CertificateField>> {
                    let (w, b) = build_certificate_fields_where(args);
                    let mut sql = format!("SELECT {} FROM certificate_fields{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["certificateId", "fieldName"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_certificate_fields(
                    &self,
                    args: &FindCertificateFieldsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_certificate_fields_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_commissions(
                    &self,
                    args: &FindCommissionsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<Commission>> {
                    let (w, b) = build_commissions_where(args);
                    let mut sql = format!("SELECT {} FROM commissions{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["commissionId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_commissions(
                    &self,
                    args: &FindCommissionsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_commissions_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_monitor_events(
                    &self,
                    args: &FindMonitorEventsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<MonitorEvent>> {
                    let (w, b) = build_monitor_events_where(args);
                    let mut sql = format!("SELECT {} FROM monitor_events{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page_dir(
                            $dialect,
                            &["id"],
                            paged,
                            true,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_monitor_events(
                    &self,
                    args: &FindMonitorEventsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_monitor_events_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_output_baskets(
                    &self,
                    args: &FindOutputBasketsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<OutputBasket>> {
                    let (w, b) = build_output_baskets_where(args);
                    let mut sql = format!("SELECT {} FROM output_baskets{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["basketId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_output_baskets(
                    &self,
                    args: &FindOutputBasketsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_output_baskets_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_output_tag_maps(
                    &self,
                    args: &FindOutputTagMapsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<OutputTagMap>> {
                    let (w, b) = build_output_tag_maps_where(args);
                    let mut sql = format!("SELECT {} FROM output_tags_map{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["outputId", "outputTagId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_output_tag_maps(
                    &self,
                    args: &FindOutputTagMapsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_output_tag_maps_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_output_tags(
                    &self,
                    args: &FindOutputTagsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<OutputTag>> {
                    let (w, b) = build_output_tags_where(args);
                    let mut sql = format!("SELECT {} FROM output_tags{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["outputTagId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_output_tags(
                    &self,
                    args: &FindOutputTagsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_output_tags_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_outputs(
                    &self,
                    args: &FindOutputsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<Output>> {
                    if args.for_update && trx.is_none() {
                        return Err(WalletError::InvalidParameter {
                            parameter: "trx".to_string(),
                            must_be: "supplied when args.forUpdate is true".to_string(),
                        });
                    }
                    let (sql, b) = build_outputs_find_query(args)?;
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_outputs(
                    &self,
                    args: &FindOutputsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, b) = build_outputs_count_query(args)?;
                    query_count(self, &sql, b, trx).await
                }
                async fn find_proven_txs(
                    &self,
                    args: &FindProvenTxsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<ProvenTx>> {
                    let (w, b) = build_proven_txs_where(args);
                    let cols = if args.no_raw_tx {
                        match $dialect {
                            Dialect::Postgres => r#""created_at", "updated_at", "provenTxId", "txid", "height", "index", "merklePath", ''::bytea AS "rawTx", "blockHash", "merkleRoot""#,
                            _ => "created_at, updated_at, provenTxId, txid, height, `index`, merklePath, X'' AS rawTx, blockHash, merkleRoot",
                        }
                    } else {
                        "*"
                    };
                    let mut sql = format!("SELECT {cols} FROM proven_txs{w}");
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["provenTxId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_proven_txs(
                    &self,
                    args: &FindProvenTxsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_proven_txs_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_proven_tx_reqs(
                    &self,
                    args: &FindProvenTxReqsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<ProvenTxReq>> {
                    let (w, b) = build_proven_tx_reqs_where(args);
                    let mut sql = format!("SELECT {} FROM proven_tx_reqs{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["provenTxReqId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_proven_tx_reqs(
                    &self,
                    args: &FindProvenTxReqsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_proven_tx_reqs_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_settings(
                    &self,
                    args: &FindSettingsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<Settings>> {
                    let (w, b) = build_settings_where(args);
                    let mut sql = format!("SELECT {} FROM settings{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["storageIdentityKey"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_settings(
                    &self,
                    args: &FindSettingsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_settings_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_sync_states(
                    &self,
                    args: &FindSyncStatesArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<SyncState>> {
                    let (w, b) = build_sync_states_where(args);
                    let mut sql = format!("SELECT {} FROM sync_states{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["syncStateId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_sync_states(
                    &self,
                    args: &FindSyncStatesArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_sync_states_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_transactions(
                    &self,
                    args: &FindTransactionsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<Transaction>> {
                    let (w, b) = build_transactions_where(args);
                    let cols = if args.no_raw_tx {
                        match $dialect {
                            Dialect::Postgres => r#""created_at", "updated_at", "transactionId", "userId", "provenTxId", "status", "reference", "isOutgoing", "satoshis", "description", "version", "lockTime", "txid", CAST(NULL AS BYTEA) AS "inputBEEF", CAST(NULL AS BYTEA) AS "rawTx""#,
                            _ => "created_at, updated_at, transactionId, userId, provenTxId, status, reference, isOutgoing, satoshis, description, version, lockTime, txid, NULL AS inputBEEF, NULL AS rawTx",
                        }
                    } else {
                        "*"
                    };
                    let mut sql = format!("SELECT {cols} FROM transactions{w}");
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["transactionId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_transactions(
                    &self,
                    args: &FindTransactionsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_transactions_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_transactions_by_labels(
                    &self,
                    args: &FindTransactionsArgs,
                    label_ids: &[i64],
                    query_mode_all: bool,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<Transaction>> {
                    let (w, b) = build_transactions_where_with_labels(
                        args,
                        Some((label_ids, query_mode_all)),
                    );
                    let cols = if args.no_raw_tx {
                        match $dialect {
                            Dialect::Postgres => r#""created_at", "updated_at", "transactionId", "userId", "provenTxId", "status", "reference", "isOutgoing", "satoshis", "description", "version", "lockTime", "txid", CAST(NULL AS BYTEA) AS "inputBEEF", CAST(NULL AS BYTEA) AS "rawTx""#,
                            _ => "created_at, updated_at, transactionId, userId, provenTxId, status, reference, isOutgoing, satoshis, description, version, lockTime, txid, NULL AS inputBEEF, NULL AS rawTx",
                        }
                    } else {
                        "*"
                    };
                    let mut sql = format!("SELECT {cols} FROM transactions{w}");
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["transactionId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_transactions_by_labels(
                    &self,
                    args: &FindTransactionsArgs,
                    label_ids: &[i64],
                    query_mode_all: bool,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (w, binds) = build_transactions_where_with_labels(
                        args,
                        Some((label_ids, query_mode_all)),
                    );
                    let sql = format!("SELECT COUNT(*) FROM transactions{w}");
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_tx_label_maps(
                    &self,
                    args: &FindTxLabelMapsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<TxLabelMap>> {
                    let (w, b) = build_tx_label_maps_where(args);
                    let mut sql = format!("SELECT {} FROM tx_labels_map{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["transactionId", "txLabelId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_tx_label_maps(
                    &self,
                    args: &FindTxLabelMapsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_tx_label_maps_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }
                async fn find_tx_labels(
                    &self,
                    args: &FindTxLabelsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<TxLabel>> {
                    let (w, b) = build_tx_labels_where(args);
                    let mut sql = format!("SELECT {} FROM tx_labels{}", "*", w);
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["txLabelId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, b, trx).await
                }
                async fn count_tx_labels(
                    &self,
                    args: &FindTxLabelsArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let (sql, binds) = build_tx_labels_count_query(args);
                    query_count(self, &sql, binds, trx).await
                }

                // For-user methods use JOIN queries with dialect-specific placeholders
                async fn get_proven_txs_for_user(
                    &self,
                    args: &FindForUserSincePagedArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<ProvenTx>> {
                    let mut sql = format!(
                        "SELECT DISTINCT {} FROM proven_txs pt \
                         INNER JOIN transactions t ON t.{} = pt.{} \
                         WHERE t.{} = {}",
                        "pt.*",
                        qc("provenTxId"),
                        qc("provenTxId"),
                        qc("userId"),
                        ph(1)
                    );
                    let mut binds = vec![BindVal::Int64(args.user_id)];
                    if let Some(v) = &args.since {
                        sql.push_str(&format!(" AND pt.{} >= {}", qc("updated_at"), ph(2)));
                        binds.push(BindVal::DateTime(*v));
                    }
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["pt.provenTxId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, binds, trx).await
                }

                async fn get_proven_tx_reqs_for_user(
                    &self,
                    args: &FindForUserSincePagedArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<ProvenTxReq>> {
                    let mut sql = format!(
                        "SELECT DISTINCT {} FROM proven_tx_reqs ptr \
                         INNER JOIN transactions t ON t.{} = ptr.{} \
                         WHERE t.{} = {}",
                        "ptr.*",
                        qc("txid"),
                        qc("txid"),
                        qc("userId"),
                        ph(1)
                    );
                    let mut binds = vec![BindVal::Int64(args.user_id)];
                    if let Some(v) = &args.since {
                        sql.push_str(&format!(" AND ptr.{} >= {}", qc("updated_at"), ph(2)));
                        binds.push(BindVal::DateTime(*v));
                    }
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["ptr.provenTxReqId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, binds, trx).await
                }

                async fn get_tx_label_maps_for_user(
                    &self,
                    args: &FindForUserSincePagedArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<TxLabelMap>> {
                    let mut sql = format!(
                        "SELECT DISTINCT {} FROM tx_labels_map tlm \
                         INNER JOIN tx_labels tl ON tl.{} = tlm.{} \
                         WHERE tl.{} = {}",
                        "tlm.*",
                        qc("txLabelId"),
                        qc("txLabelId"),
                        qc("userId"),
                        ph(1)
                    );
                    let mut binds = vec![BindVal::Int64(args.user_id)];
                    if let Some(v) = &args.since {
                        sql.push_str(&format!(" AND tlm.{} >= {}", qc("updated_at"), ph(2)));
                        binds.push(BindVal::DateTime(*v));
                    }
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["tlm.transactionId", "tlm.txLabelId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, binds, trx).await
                }

                async fn get_output_tag_maps_for_user(
                    &self,
                    args: &FindForUserSincePagedArgs,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<Vec<OutputTagMap>> {
                    let mut sql = format!(
                        "SELECT DISTINCT {} FROM output_tags_map otm \
                         INNER JOIN output_tags ot ON ot.{} = otm.{} \
                         WHERE ot.{} = {}",
                        "otm.*",
                        qc("outputTagId"),
                        qc("outputTagId"),
                        qc("userId"),
                        ph(1)
                    );
                    let mut binds = vec![BindVal::Int64(args.user_id)];
                    if let Some(v) = &args.since {
                        sql.push_str(&format!(" AND otm.{} >= {}", qc("updated_at"), ph(2)));
                        binds.push(BindVal::DateTime(*v));
                    }
                    if let Some(paged) = &args.paged {
                        sql.push_str(&WhereBuilder::build_ordered_page(
                            $dialect,
                            &["otm.outputId", "otm.outputTagId"],
                            paged,
                        ));
                    }
                    query_rows(self, &sql, binds, trx).await
                }
            }
        }
    };
}

#[cfg(all(test, feature = "sqlite"))]
mod paged_order_tests {
    //! Offset pagination is only correct over a stable enumeration order. An
    //! unordered SELECT's order is plan-dependent, and the sync protocol pages
    //! with LIMIT/OFFSET across separate statements -- if the order shifts
    //! between pages (ANALYZE, a schema change, a concurrent writer), rows are
    //! silently skipped or repeated, and skipped rows fall outside the sync
    //! window forever once `when` advances.
    //!
    //! SQLite's `reverse_unordered_selects` pragma reverses every SELECT that
    //! lacks an ORDER BY -- its documented purpose is to expose exactly this
    //! class of bug. Flipping it between pages simulates a plan shift
    //! mid-round; with `ORDER BY <primary key>` on the paged queries the flip
    //! must have no effect.

    use std::collections::BTreeSet;

    use chrono::NaiveDateTime;

    use crate::status::TransactionStatus;
    use crate::storage::find_args::*;
    use crate::storage::sqlx_impl::SqliteStorage;
    use crate::storage::traits::provider::StorageProvider;
    use crate::storage::traits::reader::StorageReader;
    use crate::storage::traits::reader_writer::StorageReaderWriter;
    use crate::storage::{StorageConfig, TrxToken};
    use crate::tables::{Transaction, TxLabel, TxLabelMap, User};
    use crate::types::Chain;

    fn dt(s: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").unwrap()
    }

    async fn setup() -> (SqliteStorage, i64) {
        let config = StorageConfig {
            url: "sqlite::memory:".to_string(),
            ..Default::default()
        };
        let storage = SqliteStorage::new_sqlite(config, Chain::Test)
            .await
            .unwrap();
        storage.migrate_database().await.unwrap();
        storage.make_available().await.unwrap();
        let now = dt("2024-01-15 10:00:00");
        let user_id = storage
            .insert_user(
                &User {
                    created_at: now,
                    updated_at: now,
                    user_id: 0,
                    identity_key: "02paged".to_string(),
                    active_storage: "default".to_string(),
                },
                None,
            )
            .await
            .unwrap();
        (storage, user_id)
    }

    /// Flip `reverse_unordered_selects` on the transaction's connection -- the
    /// same connection the paged queries below run on.
    async fn set_reverse(trx: &TrxToken, on: bool) {
        let inner = SqliteStorage::extract_sqlite_trx(trx).unwrap();
        let mut guard = inner.lock().await;
        let tx = guard.as_mut().unwrap();
        let sql = if on {
            "PRAGMA reverse_unordered_selects=ON"
        } else {
            "PRAGMA reverse_unordered_selects=OFF"
        };
        sqlx::query(sql).execute(&mut **tx).await.unwrap();
    }

    #[tokio::test]
    async fn paged_find_survives_enumeration_order_flip() {
        let (storage, user_id) = setup().await;
        let now = dt("2024-01-15 10:00:00");
        for i in 0..6 {
            storage
                .insert_tx_label(
                    &TxLabel {
                        created_at: now,
                        updated_at: now,
                        tx_label_id: 0,
                        user_id,
                        label: format!("label-{i}"),
                        is_deleted: false,
                    },
                    None,
                )
                .await
                .unwrap();
        }

        let trx = storage.begin_sqlite_transaction().await.unwrap();
        let mut seen: Vec<i64> = Vec::new();
        for (page, reversed) in [(0, true), (1, false)] {
            set_reverse(&trx, reversed).await;
            let rows = storage
                .find_tx_labels(
                    &FindTxLabelsArgs {
                        partial: TxLabelPartial {
                            user_id: Some(user_id),
                            ..Default::default()
                        },
                        paged: Some(Paged {
                            limit: 3,
                            offset: page * 3,
                        }),
                        ..Default::default()
                    },
                    Some(&trx),
                )
                .await
                .unwrap();
            seen.extend(rows.iter().map(|l| l.tx_label_id));
        }

        let distinct: BTreeSet<i64> = seen.iter().copied().collect();
        assert_eq!(
            distinct.len(),
            6,
            "pagination skipped or repeated rows when the unordered enumeration \
             flipped between pages: saw ids {seen:?}"
        );
    }

    #[tokio::test]
    async fn paged_distinct_join_survives_enumeration_order_flip() {
        let (storage, user_id) = setup().await;
        let now = dt("2024-01-15 10:00:00");
        // Six labels, one map each: the join's outer scan over tx_labels is
        // what the pragma reverses, so the map enumeration order flips with it.
        for i in 0..6 {
            let label_id = storage
                .insert_tx_label(
                    &TxLabel {
                        created_at: now,
                        updated_at: now,
                        tx_label_id: 0,
                        user_id,
                        label: format!("label-{i}"),
                        is_deleted: false,
                    },
                    None,
                )
                .await
                .unwrap();
            let tx_id = storage
                .insert_transaction(
                    &Transaction {
                        created_at: now,
                        updated_at: now,
                        transaction_id: 0,
                        user_id,
                        proven_tx_id: None,
                        status: TransactionStatus::Completed,
                        reference: format!("ref-{i}"),
                        is_outgoing: true,
                        satoshis: 1000,
                        description: "paged order test".to_string(),
                        version: Some(1),
                        lock_time: Some(0),
                        txid: Some(format!("txid-{i}")),
                        input_beef: None,
                        raw_tx: None,
                    },
                    None,
                )
                .await
                .unwrap();
            storage
                .insert_tx_label_map(
                    &TxLabelMap {
                        created_at: now,
                        updated_at: now,
                        tx_label_id: label_id,
                        transaction_id: tx_id,
                        is_deleted: false,
                    },
                    None,
                )
                .await
                .unwrap();
        }

        let trx = storage.begin_sqlite_transaction().await.unwrap();
        let mut seen: Vec<i64> = Vec::new();
        for (page, reversed) in [(0, true), (1, false)] {
            set_reverse(&trx, reversed).await;
            let rows = storage
                .get_tx_label_maps_for_user(
                    &FindForUserSincePagedArgs {
                        user_id,
                        since: None,
                        paged: Some(Paged {
                            limit: 3,
                            offset: page * 3,
                        }),
                    },
                    Some(&trx),
                )
                .await
                .unwrap();
            seen.extend(rows.iter().map(|m| m.transaction_id));
        }

        let distinct: BTreeSet<i64> = seen.iter().copied().collect();
        assert_eq!(
            distinct.len(),
            6,
            "DISTINCT+JOIN pagination skipped or repeated rows when the \
             unordered enumeration flipped between pages: saw ids {seen:?}"
        );
    }
}

impl_storage_reader_find! {
    feature = "mysql",
    mod_name = mysql_find_impl,
    db = sqlx::MySql,
    row = sqlx::mysql::MySqlRow,
    args_ty = sqlx::mysql::MySqlArguments,
    dialect = Dialect::Mysql,
    extract_trx = StorageSqlx::<sqlx::MySql>::extract_mysql_trx,
    trx_name = "MySQL"
}

impl_storage_reader_find! {
    feature = "postgres",
    mod_name = postgres_find_impl,
    db = sqlx::Postgres,
    row = sqlx::postgres::PgRow,
    args_ty = sqlx::postgres::PgArguments,
    dialect = Dialect::Postgres,
    extract_trx = StorageSqlx::<sqlx::Postgres>::extract_pg_trx,
    trx_name = "PostgreSQL"
}

#[cfg(test)]
mod output_sql_generation_tests {
    use crate::error::WalletResult;
    use crate::storage::find_args::{FindOutputsArgs, Paged};

    type Generator = fn(&FindOutputsArgs) -> WalletResult<String>;
    type AllCountGenerator = fn(Option<Paged>) -> WalletResult<Vec<(&'static str, String)>>;

    const COUNT_METHODS: [&str; 17] = [
        "count_users",
        "count_certificates",
        "count_certificate_fields",
        "count_commissions",
        "count_monitor_events",
        "count_output_baskets",
        "count_output_tag_maps",
        "count_output_tags",
        "count_outputs",
        "count_proven_txs",
        "count_proven_tx_reqs",
        "count_settings",
        "count_sync_states",
        "count_transactions",
        "count_tx_label_maps",
        "count_tx_labels",
        "count_transactions_by_labels",
    ];

    fn all_count_generators() -> Vec<(&'static str, AllCountGenerator)> {
        Vec::from([
            #[cfg(feature = "sqlite")]
            (
                "sqlite",
                super::sqlite_impl::all_count_sqls as AllCountGenerator,
            ),
            #[cfg(feature = "mysql")]
            (
                "mysql",
                super::mysql_find_impl::all_count_sqls as AllCountGenerator,
            ),
            #[cfg(feature = "postgres")]
            (
                "postgres",
                super::postgres_find_impl::all_count_sqls as AllCountGenerator,
            ),
        ])
    }

    fn assert_count_method_list_is_complete(actual_names: &[&str]) {
        // Extend COUNT_METHODS and every dialect hook when StorageReader gains a count method.
        assert_eq!(COUNT_METHODS.len(), 17);
        assert_eq!(actual_names, COUNT_METHODS);

        let trait_methods: Vec<_> = include_str!("../traits/reader.rs")
            .lines()
            .filter_map(|line| {
                line.trim_start()
                    .strip_prefix("async fn count_")
                    .map(|suffix| format!("count_{}", suffix.split('(').next().unwrap()))
            })
            .collect();
        assert_eq!(trait_methods, COUNT_METHODS);
    }

    /// Checks SQL from the real per-dialect count generators across all three dialects.
    /// It cannot catch paging appended inside a `count_*` method after its generator returns;
    /// `paged_count_ignores_paging_and_counts_whole_filtered_set` in
    /// `tests/storage_sqlite_tests.rs` covers that behavior.
    #[test]
    fn every_paged_count_sql_omits_order_limit_and_offset() {
        let paged = Some(Paged {
            limit: 5,
            offset: 2,
        });

        for (dialect, generator) in all_count_generators() {
            let sqls = generator(paged.clone()).expect("count SQL builds");
            let names: Vec<_> = sqls.iter().map(|(name, _)| *name).collect();
            assert_count_method_list_is_complete(&names);

            for (name, sql) in sqls {
                for forbidden in ["ORDER BY", "LIMIT", "OFFSET"] {
                    assert!(
                        !sql.contains(forbidden),
                        "{dialect} {name} contains {forbidden}: {sql}"
                    );
                }
            }
        }
    }

    #[test]
    fn paged_and_unpaged_count_sql_are_identical() {
        let paged = Some(Paged {
            limit: 5,
            offset: 2,
        });

        for (dialect, generator) in all_count_generators() {
            assert_eq!(
                generator(paged.clone()).expect("paged count SQL builds"),
                generator(None).expect("unpaged count SQL builds"),
                "{dialect} counts must ignore paging"
            );
        }
    }

    /// The `no_script` projection must quote every identifier.
    ///
    /// `change` is reserved in MySQL: an unquoted projection is ERROR 1064 there,
    /// while SQLite accepts it, so this was invisible to the SQLite-only suite.
    /// Verified against MySQL 8.4.11 — unquoted fails, quoted succeeds.
    fn assert_no_script_projection_is_quoted(find_sql: Generator, quote: &str) {
        let sql = find_sql(&FindOutputsArgs {
            no_script: true,
            ..Default::default()
        })
        .expect("no_script query builds");

        for column in super::OUTPUTS_COLUMNS_WITHOUT_LOCKING_SCRIPT {
            let quoted = format!("{quote}{column}{quote}");
            assert!(
                sql.contains(&quoted),
                "no_script projection must quote {column} for this dialect; got: {sql}"
            );
        }
        assert!(
            sql.contains(&format!("NULL AS {quote}lockingScript{quote}")),
            "lockingScript alias must be quoted; got: {sql}"
        );
        // Bare `change` outside backquotes is the MySQL syntax error.
        assert!(
            !sql.contains(", change,"),
            "unquoted `change` in projection is ERROR 1064 on MySQL; got: {sql}"
        );
    }

    fn assert_output_sql_for_dialect(
        find_sql: Generator,
        count_sql: Generator,
        quote: &str,
        placeholders: [&str; 2],
    ) {
        let q = |column: &str| format!("{quote}{column}{quote}");
        let cases = [
            (
                FindOutputsArgs::default(),
                "SELECT * FROM outputs".to_string(),
                "SELECT COUNT(*) FROM outputs".to_string(),
            ),
            (
                FindOutputsArgs {
                    transaction_ids: Some(vec![11, 12]),
                    ..Default::default()
                },
                format!(
                    "SELECT * FROM outputs WHERE {} IN ({}, {}) ORDER BY {}",
                    q("transactionId"),
                    placeholders[0],
                    placeholders[1],
                    q("vout")
                ),
                format!(
                    "SELECT COUNT(*) FROM outputs WHERE {} IN ({}, {})",
                    q("transactionId"),
                    placeholders[0],
                    placeholders[1]
                ),
            ),
            (
                FindOutputsArgs {
                    spent_by_ids: Some(vec![21, 22]),
                    ..Default::default()
                },
                format!(
                    "SELECT * FROM outputs WHERE {} IN ({}, {})",
                    q("spentBy"),
                    placeholders[0],
                    placeholders[1]
                ),
                format!(
                    "SELECT COUNT(*) FROM outputs WHERE {} IN ({}, {})",
                    q("spentBy"),
                    placeholders[0],
                    placeholders[1]
                ),
            ),
            (
                FindOutputsArgs {
                    transaction_ids: Some(Vec::new()),
                    ..Default::default()
                },
                format!("SELECT * FROM outputs WHERE 1 = 0 ORDER BY {}", q("vout")),
                "SELECT COUNT(*) FROM outputs WHERE 1 = 0".to_string(),
            ),
            (
                FindOutputsArgs {
                    spent_by_ids: Some(Vec::new()),
                    ..Default::default()
                },
                "SELECT * FROM outputs WHERE 1 = 0".to_string(),
                "SELECT COUNT(*) FROM outputs WHERE 1 = 0".to_string(),
            ),
        ];

        for (args, expected_find, expected_count) in cases {
            let actual_find = find_sql(&args).unwrap();
            let actual_count = count_sql(&args).unwrap();
            assert_eq!(actual_find, expected_find);
            assert_eq!(actual_count, expected_count);
            assert!(!actual_count.contains("ORDER BY"));
            assert!(!actual_count.contains("LIMIT"));
            assert!(!actual_count.contains("OFFSET"));
        }

        let paged_args = FindOutputsArgs {
            transaction_ids: Some(vec![11, 12]),
            paged: Some(Paged {
                limit: 5,
                offset: 2,
            }),
            ..Default::default()
        };
        assert_eq!(
            find_sql(&paged_args).unwrap(),
            format!(
                "SELECT * FROM outputs WHERE {} IN ({}, {}) ORDER BY {} LIMIT 5 OFFSET 2",
                q("transactionId"),
                placeholders[0],
                placeholders[1],
                q("outputId")
            )
        );
        assert_eq!(
            count_sql(&paged_args).unwrap(),
            format!(
                "SELECT COUNT(*) FROM outputs WHERE {} IN ({}, {})",
                q("transactionId"),
                placeholders[0],
                placeholders[1]
            )
        );
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_no_script_projection_is_quoted() {
        assert_no_script_projection_is_quoted(super::sqlite_impl::outputs_find_sql, "`");
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_find_and_count_output_sql_is_exact() {
        assert_output_sql_for_dialect(
            super::sqlite_impl::outputs_find_sql,
            super::sqlite_impl::outputs_count_sql,
            "`",
            ["?", "?"],
        );
    }

    #[cfg(feature = "mysql")]
    #[test]
    fn mysql_no_script_projection_is_quoted() {
        assert_no_script_projection_is_quoted(super::mysql_find_impl::outputs_find_sql, "`");
    }

    #[cfg(feature = "mysql")]
    #[test]
    fn mysql_find_and_count_output_sql_is_exact() {
        assert_output_sql_for_dialect(
            super::mysql_find_impl::outputs_find_sql,
            super::mysql_find_impl::outputs_count_sql,
            "`",
            ["?", "?"],
        );
    }

    #[cfg(feature = "postgres")]
    #[test]
    fn postgres_no_script_projection_is_quoted() {
        assert_no_script_projection_is_quoted(super::postgres_find_impl::outputs_find_sql, "\"");
    }

    #[cfg(feature = "postgres")]
    #[test]
    fn postgres_find_and_count_output_sql_is_exact() {
        assert_output_sql_for_dialect(
            super::postgres_find_impl::outputs_find_sql,
            super::postgres_find_impl::outputs_count_sql,
            "\"",
            ["$1", "$2"],
        );
    }
}

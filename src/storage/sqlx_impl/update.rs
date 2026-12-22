//! Update implementations for StorageSqlx backends.
//!
//! Provides UPDATE operations for all 16 table types. Updates use the Partial
//! structs to set only the fields that are Some.
//! MySQL and PostgreSQL implementations are generated via the
//! `impl_update_methods!` macro.

#[cfg(feature = "sqlite")]
mod sqlite_impl {
    use sqlx::Sqlite;

    use crate::error::{WalletError, WalletResult};
    use crate::storage::find_args::*;
    use crate::storage::sqlx_impl::StorageSqlx;
    use crate::storage::TrxToken;

    /// Bind value enum matching the one in find.rs, duplicated here to keep
    /// update module self-contained.
    #[derive(Debug, Clone)]
    enum BindVal {
        Int64(i64),
        Int32(i32),
        String(String),
        Bool(bool),
        Bytes(Vec<u8>),
    }

    /// Execute an UPDATE with dynamic SET clauses and bind values.
    async fn exec_update(
        storage: &StorageSqlx<Sqlite>,
        sql: &str,
        binds: &[BindVal],
        trx: Option<&TrxToken>,
    ) -> WalletResult<i64> {
        if let Some(trx_token) = trx {
            let inner = StorageSqlx::<Sqlite>::extract_sqlite_trx(trx_token)?;
            let mut guard = inner.lock().await;
            let tx = guard
                .as_mut()
                .ok_or_else(|| WalletError::Internal("Transaction already consumed".to_string()))?;
            let mut q = sqlx::query(sql);
            for bind in binds {
                q = match bind {
                    BindVal::Int64(v) => q.bind(*v),
                    BindVal::Int32(v) => q.bind(*v),
                    BindVal::String(v) => q.bind(v.as_str()),
                    BindVal::Bool(v) => q.bind(*v),
                    BindVal::Bytes(v) => q.bind(v.as_slice()),
                };
            }
            let result = q.execute(&mut **tx).await?;
            Ok(result.rows_affected() as i64)
        } else {
            let mut q = sqlx::query(sql);
            for bind in binds {
                q = match bind {
                    BindVal::Int64(v) => q.bind(*v),
                    BindVal::Int32(v) => q.bind(*v),
                    BindVal::String(v) => q.bind(v.as_str()),
                    BindVal::Bool(v) => q.bind(*v),
                    BindVal::Bytes(v) => q.bind(v.as_slice()),
                };
            }
            let result = q.execute(&storage.write_pool).await?;
            Ok(result.rows_affected() as i64)
        }
    }

    impl StorageSqlx<Sqlite> {
        pub(crate) async fn update_user_impl(
            &self,
            id: i64,
            update: &UserPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.identity_key {
                sets.push("identityKey = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.active_storage {
                sets.push("activeStorage = ?");
                binds.push(BindVal::String(v.clone()));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!("UPDATE users SET {} WHERE userId = ?", sets.join(", "));
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_certificate_impl(
            &self,
            id: i64,
            update: &CertificatePartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.user_id {
                sets.push("userId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.cert_type {
                sets.push("`type` = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.serial_number {
                sets.push("serialNumber = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.certifier {
                sets.push("certifier = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.subject {
                sets.push("subject = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.verifier {
                sets.push("verifier = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.revocation_outpoint {
                sets.push("revocationOutpoint = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.signature {
                sets.push("signature = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.is_deleted {
                sets.push("isDeleted = ?");
                binds.push(BindVal::Bool(*v));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE certificates SET {} WHERE certificateId = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_certificate_field_impl(
            &self,
            certificate_id: i64,
            field_name: &str,
            update: &CertificateFieldPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.field_value {
                sets.push("fieldValue = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.master_key {
                sets.push("masterKey = ?");
                binds.push(BindVal::String(v.clone()));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE certificate_fields SET {} WHERE certificateId = ? AND fieldName = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(certificate_id));
            binds.push(BindVal::String(field_name.to_string()));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_commission_impl(
            &self,
            id: i64,
            update: &CommissionPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.user_id {
                sets.push("userId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.transaction_id {
                sets.push("transactionId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.satoshis {
                sets.push("satoshis = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.key_offset {
                sets.push("keyOffset = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.is_redeemed {
                sets.push("isRedeemed = ?");
                binds.push(BindVal::Bool(*v));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE commissions SET {} WHERE commissionId = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_monitor_event_impl(
            &self,
            id: i64,
            update: &MonitorEventPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.event {
                sets.push("event = ?");
                binds.push(BindVal::String(v.clone()));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!("UPDATE monitor_events SET {} WHERE id = ?", sets.join(", "));
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_output_basket_impl(
            &self,
            id: i64,
            update: &OutputBasketPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.user_id {
                sets.push("userId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.name {
                sets.push("name = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.is_deleted {
                sets.push("isDeleted = ?");
                binds.push(BindVal::Bool(*v));
            }
            if let Some(v) = &update.number_of_desired_utxos {
                sets.push("numberOfDesiredUTXOs = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.minimum_desired_utxo_value {
                sets.push("minimumDesiredUTXOValue = ?");
                binds.push(BindVal::Int64(*v));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE output_baskets SET {} WHERE basketId = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_output_tag_impl(
            &self,
            id: i64,
            update: &OutputTagPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.user_id {
                sets.push("userId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.tag {
                sets.push("tag = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.is_deleted {
                sets.push("isDeleted = ?");
                binds.push(BindVal::Bool(*v));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE output_tags SET {} WHERE outputTagId = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_output_tag_map_impl(
            &self,
            output_id: i64,
            tag_id: i64,
            update: &OutputTagMapPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.is_deleted {
                sets.push("isDeleted = ?");
                binds.push(BindVal::Bool(*v));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE output_tags_map SET {} WHERE outputId = ? AND outputTagId = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(output_id));
            binds.push(BindVal::Int64(tag_id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_output_impl(
            &self,
            id: i64,
            update: &OutputPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.user_id {
                sets.push("userId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.transaction_id {
                sets.push("transactionId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if update.clear_basket_id {
                sets.push("basketId = NULL");
            } else if let Some(v) = &update.basket_id {
                if *v == 0 {
                    // Convention: basket_id=0 means "clear to NULL" (no basket),
                    // same as the spent_by=0 convention below. 0 is never a real
                    // basketId and would violate the FK.
                    sets.push("basketId = NULL");
                } else {
                    sets.push("basketId = ?");
                    binds.push(BindVal::Int64(*v));
                }
            }
            if let Some(v) = &update.spendable {
                sets.push("spendable = ?");
                binds.push(BindVal::Bool(*v));
            }
            if let Some(v) = &update.change {
                sets.push("`change` = ?");
                binds.push(BindVal::Bool(*v));
            }
            if let Some(v) = &update.vout {
                sets.push("vout = ?");
                binds.push(BindVal::Int32(*v));
            }
            if let Some(v) = &update.satoshis {
                sets.push("satoshis = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.provided_by {
                sets.push("providedBy = ?");
                binds.push(BindVal::String(v.to_string()));
            }
            if let Some(v) = &update.purpose {
                sets.push("purpose = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.output_type {
                sets.push("`type` = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.txid {
                sets.push("txid = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.sender_identity_key {
                sets.push("senderIdentityKey = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if update.clear_spent_by || update.spendable == Some(true) {
                // A spendable output cannot retain an allocation claim. Keep
                // this invariant at the shared update boundary as well as in
                // the guarded release primitive below.
                sets.push("spentBy = NULL");
            } else if let Some(v) = &update.spent_by {
                if *v == 0 {
                    // Convention: spent_by=0 means "clear to NULL" (TS sets spentBy=undefined→NULL).
                    // Transaction IDs are auto-incrementing from 1, so 0 is never valid.
                    sets.push("spentBy = NULL");
                } else {
                    sets.push("spentBy = ?");
                    binds.push(BindVal::Int64(*v));
                }
            }
            if let Some(v) = &update.output_description {
                sets.push("outputDescription = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.spending_description {
                sets.push("spendingDescription = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.custom_instructions {
                sets.push("customInstructions = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.derivation_prefix {
                sets.push("derivationPrefix = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.derivation_suffix {
                sets.push("derivationSuffix = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.script_length {
                sets.push("scriptLength = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.script_offset {
                sets.push("scriptOffset = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.locking_script {
                sets.push("lockingScript = ?");
                binds.push(BindVal::Bytes(v.clone()));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!("UPDATE outputs SET {} WHERE outputId = ?", sets.join(", "));
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn mark_inputs_spent_impl(
            &self,
            output_ids: &[i64],
            transaction_id: i64,
            user_id: i64,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            if output_ids.is_empty() {
                return Ok(0);
            }

            let placeholders = vec!["?"; output_ids.len()].join(", ");
            let sql = format!(
                "UPDATE outputs SET spendable = ?, spentBy = ?, updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now') \
                 WHERE outputId IN ({placeholders}) AND spendable = ? AND spentBy IS NULL \
                 AND userId = ?"
            );
            let mut binds = Vec::with_capacity(output_ids.len() + 4);
            binds.push(BindVal::Bool(false));
            binds.push(BindVal::Int64(transaction_id));
            binds.extend(output_ids.iter().copied().map(BindVal::Int64));
            binds.push(BindVal::Bool(true));
            binds.push(BindVal::Int64(user_id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn release_inputs_spent_by_impl(
            &self,
            output_ids: &[i64],
            transaction_id: i64,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            if output_ids.is_empty() {
                return Ok(0);
            }

            let placeholders = vec!["?"; output_ids.len()].join(", ");
            let sql = format!(
                "UPDATE outputs SET spendable = ?, spentBy = NULL, updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now') \
                 WHERE outputId IN ({placeholders}) AND (spentBy = ? OR spentBy IS NULL)"
            );
            let mut binds = Vec::with_capacity(output_ids.len() + 2);
            binds.push(BindVal::Bool(true));
            binds.extend(output_ids.iter().copied().map(BindVal::Int64));
            binds.push(BindVal::Int64(transaction_id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_proven_tx_impl(
            &self,
            id: i64,
            update: &ProvenTxPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.txid {
                sets.push("txid = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.height {
                sets.push("height = ?");
                binds.push(BindVal::Int32(*v));
            }
            if let Some(v) = &update.block_hash {
                sets.push("blockHash = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.merkle_path {
                sets.push("merklePath = ?");
                binds.push(BindVal::Bytes(v.clone()));
            }
            if let Some(v) = &update.merkle_root {
                sets.push("merkleRoot = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.index {
                sets.push("\"index\" = ?");
                binds.push(BindVal::Int64(*v));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE proven_txs SET {} WHERE provenTxId = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_proven_tx_req_impl(
            &self,
            id: i64,
            update: &ProvenTxReqPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.proven_tx_id {
                sets.push("provenTxId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.status {
                sets.push("status = ?");
                binds.push(BindVal::String(v.to_string()));
            }
            if let Some(v) = &update.txid {
                sets.push("txid = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.batch {
                sets.push("batch = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.notified {
                sets.push("notified = ?");
                binds.push(BindVal::Bool(*v));
            }
            if let Some(v) = &update.attempts {
                sets.push("attempts = ?");
                binds.push(BindVal::Int64(*v as i64));
            }
            if let Some(v) = &update.history {
                sets.push("history = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.notify {
                sets.push("notify = ?");
                binds.push(BindVal::String(v.clone()));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE proven_tx_reqs SET {} WHERE provenTxReqId = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_settings_impl(
            &self,
            update: &SettingsPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.storage_identity_key {
                sets.push("storageIdentityKey = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.storage_name {
                sets.push("storageName = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.chain {
                sets.push("chain = ?");
                binds.push(BindVal::String(v.to_string()));
            }
            if let Some(v) = &update.wallet_settings_json {
                sets.push("walletSettingsJson = ?");
                binds.push(BindVal::String(v.clone()));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            // Settings has no PK -- update all rows
            let sql = format!("UPDATE settings SET {}", sets.join(", "));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_transaction_impl(
            &self,
            id: i64,
            update: &TransactionPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.user_id {
                sets.push("userId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.proven_tx_id {
                sets.push("provenTxId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.status {
                sets.push("status = ?");
                binds.push(BindVal::String(v.to_string()));
            }
            if let Some(v) = &update.reference {
                sets.push("reference = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.is_outgoing {
                sets.push("isOutgoing = ?");
                binds.push(BindVal::Bool(*v));
            }
            if let Some(v) = &update.txid {
                sets.push("txid = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.raw_tx {
                sets.push("rawTx = ?");
                binds.push(BindVal::Bytes(v.clone()));
            }
            if let Some(v) = &update.version {
                sets.push("version = ?");
                binds.push(BindVal::Int32(*v));
            }
            if let Some(v) = &update.lock_time {
                sets.push("lockTime = ?");
                binds.push(BindVal::Int32(*v));
            }
            if let Some(v) = &update.satoshis {
                sets.push("satoshis = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.description {
                sets.push("description = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.input_beef {
                sets.push("inputBEEF = ?");
                binds.push(BindVal::Bytes(v.clone()));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE transactions SET {} WHERE transactionId = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_tx_label_impl(
            &self,
            id: i64,
            update: &TxLabelPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.user_id {
                sets.push("userId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.label {
                sets.push("label = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.is_deleted {
                sets.push("isDeleted = ?");
                binds.push(BindVal::Bool(*v));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE tx_labels SET {} WHERE txLabelId = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_tx_label_map_impl(
            &self,
            transaction_id: i64,
            tx_label_id: i64,
            update: &TxLabelMapPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.is_deleted {
                sets.push("isDeleted = ?");
                binds.push(BindVal::Bool(*v));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE tx_labels_map SET {} WHERE transactionId = ? AND txLabelId = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(transaction_id));
            binds.push(BindVal::Int64(tx_label_id));
            exec_update(self, &sql, &binds, trx).await
        }

        pub(crate) async fn update_sync_state_impl(
            &self,
            id: i64,
            update: &SyncStatePartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            let mut sets = Vec::new();
            let mut binds = Vec::new();
            if let Some(v) = &update.user_id {
                sets.push("userId = ?");
                binds.push(BindVal::Int64(*v));
            }
            if let Some(v) = &update.storage_identity_key {
                sets.push("storageIdentityKey = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.storage_name {
                sets.push("storageName = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.status {
                sets.push("status = ?");
                binds.push(BindVal::String(v.to_string()));
            }
            if let Some(v) = &update.init {
                sets.push("init = ?");
                binds.push(BindVal::Bool(*v));
            }
            if let Some(v) = &update.sync_map {
                sets.push("syncMap = ?");
                binds.push(BindVal::String(v.clone()));
            }
            if let Some(v) = &update.when {
                // "when" is a reserved word in SQLite — must be quoted.
                sets.push(r#""when" = ?"#);
                // SQLite stores datetimes as text; use the same format as other timestamps.
                binds.push(BindVal::String(
                    v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                ));
            }
            match &update.updated_at {
                Some(v) => {
                    sets.push("updated_at = ?");
                    binds.push(BindVal::String(
                        v.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                    ));
                }
                None => sets.push("updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')"),
            }
            let sql = format!(
                "UPDATE sync_states SET {} WHERE syncStateId = ?",
                sets.join(", ")
            );
            binds.push(BindVal::Int64(id));
            exec_update(self, &sql, &binds, trx).await
        }
    }
}

// ---------------------------------------------------------------------------
// Macro for MySQL/PostgreSQL update implementations
// ---------------------------------------------------------------------------
//
// The update logic is identical across backends except for:
// - Placeholder style: `?` for MySQL, `$N` for PostgreSQL
// - NOW() expression: `NOW()` for both MySQL and PostgreSQL (vs datetime('now') for SQLite)
// - Transaction extraction function
//
// The macro generates all 16 update methods plus the exec_update helper.

macro_rules! impl_update_methods {
    (
        feature = $feature:literal,
        mod_name = $mod_name:ident,
        db = $db:ty,
        args_ty = $args_ty:ty,
        extract_trx = $extract:path,
        now_expr = $now_expr:literal,
        placeholder_fn = $ph_fn:expr,
        quote_col_fn = $qc_fn:expr
    ) => {
        #[cfg(feature = $feature)]
        mod $mod_name {
            use crate::error::{WalletError, WalletResult};
            use crate::storage::find_args::*;
            use crate::storage::sqlx_impl::StorageSqlx;
            use crate::storage::TrxToken;

            #[derive(Debug, Clone)]
            enum BindVal {
                Int64(i64),
                Int32(i32),
                String(String),
                Bool(bool),
                Bytes(Vec<u8>),
                DateTime(chrono::NaiveDateTime),
            }

            async fn exec_update(
                storage: &StorageSqlx<$db>,
                sql: &str,
                binds: &[BindVal],
                trx: Option<&TrxToken>,
            ) -> WalletResult<i64> {
                if let Some(trx_token) = trx {
                    let inner = $extract(trx_token)?;
                    let mut guard = inner.lock().await;
                    let tx = guard.as_mut().ok_or_else(|| {
                        WalletError::Internal("Transaction already consumed".to_string())
                    })?;
                    let mut q = sqlx::query(sql);
                    for bind in binds {
                        q = match bind {
                            BindVal::Int64(v) => q.bind(*v),
                            BindVal::Int32(v) => q.bind(*v),
                            BindVal::String(v) => q.bind(v.as_str()),
                            BindVal::Bool(v) => q.bind(*v),
                            BindVal::Bytes(v) => q.bind(v.as_slice()),
                            BindVal::DateTime(v) => q.bind(*v),
                        };
                    }
                    let result = q.execute(&mut **tx).await?;
                    Ok(result.rows_affected() as i64)
                } else {
                    let mut q = sqlx::query(sql);
                    for bind in binds {
                        q = match bind {
                            BindVal::Int64(v) => q.bind(*v),
                            BindVal::Int32(v) => q.bind(*v),
                            BindVal::String(v) => q.bind(v.as_str()),
                            BindVal::Bool(v) => q.bind(*v),
                            BindVal::Bytes(v) => q.bind(v.as_slice()),
                            BindVal::DateTime(v) => q.bind(*v),
                        };
                    }
                    let result = q.execute(&storage.write_pool).await?;
                    Ok(result.rows_affected() as i64)
                }
            }

            /// Returns the placeholder for the given 1-based index.
            fn ph(index: usize) -> String {
                ($ph_fn)(index)
            }

            /// Quote a column name for this dialect.
            fn qc(col: &str) -> String {
                ($qc_fn)(col)
            }

            impl StorageSqlx<$db> {
                pub(crate) async fn update_user_impl(
                    &self,
                    id: i64,
                    update: &UserPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.identity_key {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("identityKey"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.active_storage {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("activeStorage"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE users SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("userId"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_certificate_impl(
                    &self,
                    id: i64,
                    update: &CertificatePartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.user_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("userId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.cert_type {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("type"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.serial_number {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("serialNumber"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.certifier {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("certifier"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.subject {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("subject"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.verifier {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("verifier"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.revocation_outpoint {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("revocationOutpoint"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.signature {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("signature"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.is_deleted {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("isDeleted"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE certificates SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("certificateId"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_certificate_field_impl(
                    &self,
                    certificate_id: i64,
                    field_name: &str,
                    update: &CertificateFieldPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.field_value {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("fieldValue"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.master_key {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("masterKey"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let p1 = ph(idx);
                    idx += 1;
                    let p2 = ph(idx);
                    let sql = format!(
                        "UPDATE certificate_fields SET {} WHERE {} = {} AND {} = {}",
                        sets.join(", "),
                        qc("certificateId"),
                        p1,
                        qc("fieldName"),
                        p2
                    );
                    binds.push(BindVal::Int64(certificate_id));
                    binds.push(BindVal::String(field_name.to_string()));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_commission_impl(
                    &self,
                    id: i64,
                    update: &CommissionPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.user_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("userId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.transaction_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("transactionId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.satoshis {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("satoshis"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.key_offset {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("keyOffset"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.is_redeemed {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("isRedeemed"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE commissions SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("commissionId"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_monitor_event_impl(
                    &self,
                    id: i64,
                    update: &MonitorEventPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.event {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("event"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE monitor_events SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("id"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_output_basket_impl(
                    &self,
                    id: i64,
                    update: &OutputBasketPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.user_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("userId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.name {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("name"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.is_deleted {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("isDeleted"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    if let Some(v) = &update.number_of_desired_utxos {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("numberOfDesiredUTXOs"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.minimum_desired_utxo_value {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("minimumDesiredUTXOValue"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE output_baskets SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("basketId"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_output_tag_impl(
                    &self,
                    id: i64,
                    update: &OutputTagPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.user_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("userId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.tag {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("tag"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.is_deleted {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("isDeleted"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE output_tags SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("outputTagId"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_output_tag_map_impl(
                    &self,
                    output_id: i64,
                    tag_id: i64,
                    update: &OutputTagMapPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.is_deleted {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("isDeleted"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let p1 = ph(idx);
                    idx += 1;
                    let p2 = ph(idx);
                    let sql = format!(
                        "UPDATE output_tags_map SET {} WHERE {} = {} AND {} = {}",
                        sets.join(", "),
                        qc("outputId"),
                        p1,
                        qc("outputTagId"),
                        p2
                    );
                    binds.push(BindVal::Int64(output_id));
                    binds.push(BindVal::Int64(tag_id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_output_impl(
                    &self,
                    id: i64,
                    update: &OutputPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.user_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("userId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.transaction_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("transactionId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if update.clear_basket_id {
                        sets.push(format!("{} = NULL", qc("basketId")));
                    } else if let Some(v) = &update.basket_id {
                        if *v == 0 {
                            // Convention: basket_id=0 means "clear to NULL" (no basket),
                            // same as the spent_by=0 convention below.
                            sets.push(format!("{} = NULL", qc("basketId")));
                        } else {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("basketId"), ph(idx)));
                            binds.push(BindVal::Int64(*v));
                        }
                    }
                    if let Some(v) = &update.spendable {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("spendable"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    if let Some(v) = &update.change {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("change"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    if let Some(v) = &update.vout {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("vout"), ph(idx)));
                        binds.push(BindVal::Int32(*v));
                    }
                    if let Some(v) = &update.satoshis {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("satoshis"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.provided_by {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("providedBy"), ph(idx)));
                        binds.push(BindVal::String(v.to_string()));
                    }
                    if let Some(v) = &update.purpose {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("purpose"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.output_type {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("type"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.txid {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("txid"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.sender_identity_key {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("senderIdentityKey"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if update.clear_spent_by || update.spendable == Some(true) {
                        // A spendable output cannot retain an allocation claim.
                        sets.push(format!("{} = NULL", qc("spentBy")));
                    } else if let Some(v) = &update.spent_by {
                        if *v == 0 {
                            // Convention: spent_by=0 means "clear to NULL" (matches TS spentBy=undefined→NULL)
                            sets.push(format!("{} = NULL", qc("spentBy")));
                        } else {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("spentBy"), ph(idx)));
                            binds.push(BindVal::Int64(*v));
                        }
                    }
                    if let Some(v) = &update.output_description {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("outputDescription"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.spending_description {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("spendingDescription"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.custom_instructions {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("customInstructions"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.derivation_prefix {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("derivationPrefix"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.derivation_suffix {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("derivationSuffix"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.script_length {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("scriptLength"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.script_offset {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("scriptOffset"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.locking_script {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("lockingScript"), ph(idx)));
                        binds.push(BindVal::Bytes(v.clone()));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE outputs SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("outputId"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn mark_inputs_spent_impl(&self, output_ids: &[i64], transaction_id: i64, user_id: i64, trx: Option<&TrxToken>) -> WalletResult<i64> {
                    if output_ids.is_empty() {
                        return Ok(0);
                    }

                    let mut binds = Vec::with_capacity(output_ids.len() + 4);
                    let mut idx = 0usize;

                    idx += 1;
                    let spendable_false = ph(idx);
                    binds.push(BindVal::Bool(false));

                    idx += 1;
                    let transaction_id_placeholder = ph(idx);
                    binds.push(BindVal::Int64(transaction_id));

                    let mut output_id_placeholders = Vec::with_capacity(output_ids.len());
                    for output_id in output_ids {
                        idx += 1;
                        output_id_placeholders.push(ph(idx));
                        binds.push(BindVal::Int64(*output_id));
                    }

                    idx += 1;
                    let spendable_true = ph(idx);
                    binds.push(BindVal::Bool(true));

                    idx += 1;
                    let user_id_placeholder = ph(idx);
                    binds.push(BindVal::Int64(user_id));

                    let sql = format!(
                        "UPDATE outputs SET {} = {spendable_false}, {} = {transaction_id_placeholder}, {} = {} WHERE {} IN ({}) AND {} = {spendable_true} AND {} IS NULL AND {} = {user_id_placeholder}",
                        qc("spendable"),
                        qc("spentBy"),
                        qc("updated_at"),
                        $now_expr,
                        qc("outputId"),
                        output_id_placeholders.join(", "),
                        qc("spendable"),
                        qc("spentBy"),
                        qc("userId"),
                    );
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn release_inputs_spent_by_impl(&self, output_ids: &[i64], transaction_id: i64, trx: Option<&TrxToken>) -> WalletResult<i64> {
                    if output_ids.is_empty() {
                        return Ok(0);
                    }

                    let mut binds = Vec::with_capacity(output_ids.len() + 2);
                    let mut idx = 0usize;

                    idx += 1;
                    let spendable_true = ph(idx);
                    binds.push(BindVal::Bool(true));

                    let mut output_id_placeholders = Vec::with_capacity(output_ids.len());
                    for output_id in output_ids {
                        idx += 1;
                        output_id_placeholders.push(ph(idx));
                        binds.push(BindVal::Int64(*output_id));
                    }

                    idx += 1;
                    let transaction_id_placeholder = ph(idx);
                    binds.push(BindVal::Int64(transaction_id));

                    let claim_predicate = format!(
                        "({} = {transaction_id_placeholder} OR {} IS NULL)",
                        qc("spentBy"),
                        qc("spentBy"),
                    );
                    let sql = format!(
                        "UPDATE outputs SET {} = {spendable_true}, {} = NULL, {} = {} WHERE {} IN ({}) AND {claim_predicate}",
                        qc("spendable"),
                        qc("spentBy"),
                        qc("updated_at"),
                        $now_expr,
                        qc("outputId"),
                        output_id_placeholders.join(", "),
                    );
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_proven_tx_impl(
                    &self,
                    id: i64,
                    update: &ProvenTxPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.txid {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("txid"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.height {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("height"), ph(idx)));
                        binds.push(BindVal::Int32(*v));
                    }
                    if let Some(v) = &update.block_hash {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("blockHash"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.merkle_path {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("merklePath"), ph(idx)));
                        binds.push(BindVal::Bytes(v.clone()));
                    }
                    if let Some(v) = &update.merkle_root {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("merkleRoot"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.index {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("index"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE proven_txs SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("provenTxId"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_proven_tx_req_impl(
                    &self,
                    id: i64,
                    update: &ProvenTxReqPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.proven_tx_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("provenTxId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.status {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("status"), ph(idx)));
                        binds.push(BindVal::String(v.to_string()));
                    }
                    if let Some(v) = &update.txid {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("txid"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.batch {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("batch"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.notified {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("notified"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    if let Some(v) = &update.attempts {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("attempts"), ph(idx)));
                        binds.push(BindVal::Int64(*v as i64));
                    }
                    if let Some(v) = &update.history {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("history"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.notify {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("notify"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE proven_tx_reqs SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("provenTxReqId"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_settings_impl(
                    &self,
                    update: &SettingsPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.storage_identity_key {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("storageIdentityKey"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.storage_name {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("storageName"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.chain {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("chain"), ph(idx)));
                        binds.push(BindVal::String(v.to_string()));
                    }
                    if let Some(v) = &update.wallet_settings_json {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("walletSettingsJson"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    let _ = idx;
                    let sql = format!("UPDATE settings SET {}", sets.join(", "));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_transaction_impl(
                    &self,
                    id: i64,
                    update: &TransactionPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.user_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("userId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.proven_tx_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("provenTxId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.status {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("status"), ph(idx)));
                        binds.push(BindVal::String(v.to_string()));
                    }
                    if let Some(v) = &update.reference {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("reference"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.is_outgoing {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("isOutgoing"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    if let Some(v) = &update.txid {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("txid"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.raw_tx {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("rawTx"), ph(idx)));
                        binds.push(BindVal::Bytes(v.clone()));
                    }
                    if let Some(v) = &update.version {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("version"), ph(idx)));
                        binds.push(BindVal::Int32(*v));
                    }
                    if let Some(v) = &update.lock_time {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("lockTime"), ph(idx)));
                        binds.push(BindVal::Int32(*v));
                    }
                    if let Some(v) = &update.satoshis {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("satoshis"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.description {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("description"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.input_beef {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("inputBEEF"), ph(idx)));
                        binds.push(BindVal::Bytes(v.clone()));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE transactions SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("transactionId"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_tx_label_impl(
                    &self,
                    id: i64,
                    update: &TxLabelPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.user_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("userId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.label {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("label"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.is_deleted {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("isDeleted"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE tx_labels SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("txLabelId"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_tx_label_map_impl(
                    &self,
                    transaction_id: i64,
                    tx_label_id: i64,
                    update: &TxLabelMapPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.is_deleted {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("isDeleted"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let p1 = ph(idx);
                    idx += 1;
                    let p2 = ph(idx);
                    let sql = format!(
                        "UPDATE tx_labels_map SET {} WHERE {} = {} AND {} = {}",
                        sets.join(", "),
                        qc("transactionId"),
                        p1,
                        qc("txLabelId"),
                        p2
                    );
                    binds.push(BindVal::Int64(transaction_id));
                    binds.push(BindVal::Int64(tx_label_id));
                    exec_update(self, &sql, &binds, trx).await
                }

                pub(crate) async fn update_sync_state_impl(
                    &self,
                    id: i64,
                    update: &SyncStatePartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let mut sets = Vec::new();
                    let mut binds = Vec::new();
                    let mut idx = 0usize;
                    if let Some(v) = &update.user_id {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("userId"), ph(idx)));
                        binds.push(BindVal::Int64(*v));
                    }
                    if let Some(v) = &update.storage_identity_key {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("storageIdentityKey"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.storage_name {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("storageName"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    if let Some(v) = &update.status {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("status"), ph(idx)));
                        binds.push(BindVal::String(v.to_string()));
                    }
                    if let Some(v) = &update.init {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("init"), ph(idx)));
                        binds.push(BindVal::Bool(*v));
                    }
                    if let Some(v) = &update.sync_map {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("syncMap"), ph(idx)));
                        binds.push(BindVal::String(v.clone()));
                    }
                    // "when" is a reserved word — quote it using the db-appropriate quoting fn.
                    if let Some(v) = &update.when {
                        idx += 1;
                        sets.push(format!("{} = {}", qc("when"), ph(idx)));
                        binds.push(BindVal::DateTime(*v));
                    }
                    match &update.updated_at {
                        Some(v) => {
                            idx += 1;
                            sets.push(format!("{} = {}", qc("updated_at"), ph(idx)));
                            binds.push(BindVal::DateTime(*v));
                        }
                        None => sets.push(format!("{} = {}", qc("updated_at"), $now_expr)),
                    }
                    idx += 1;
                    let sql = format!(
                        "UPDATE sync_states SET {} WHERE {} = {}",
                        sets.join(", "),
                        qc("syncStateId"),
                        ph(idx)
                    );
                    binds.push(BindVal::Int64(id));
                    exec_update(self, &sql, &binds, trx).await
                }
            }
        }
    };
}

impl_update_methods! {
    feature = "mysql",
    mod_name = mysql_update_impl,
    db = sqlx::MySql,
    args_ty = sqlx::mysql::MySqlArguments,
    extract_trx = StorageSqlx::<sqlx::MySql>::extract_mysql_trx,
    now_expr = "NOW()",
    placeholder_fn = |_idx: usize| -> String { "?".to_string() },
    quote_col_fn = |col: &str| -> String {
        crate::storage::sqlx_impl::dialect::Dialect::Mysql.quote_column(col)
    }
}

impl_update_methods! {
    feature = "postgres",
    mod_name = postgres_update_impl,
    db = sqlx::Postgres,
    args_ty = sqlx::postgres::PgArguments,
    extract_trx = StorageSqlx::<sqlx::Postgres>::extract_pg_trx,
    now_expr = "NOW()",
    placeholder_fn = |idx: usize| -> String { format!("${idx}") },
    quote_col_fn = |col: &str| -> String {
        crate::storage::sqlx_impl::dialect::Dialect::Postgres.quote_column(col)
    }
}

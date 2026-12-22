//! Trait implementations wiring StorageReaderWriter and StorageProvider
//! for StorageSqlx backends (SQLite, MySQL, PostgreSQL).
//! Delegates to the concrete insert/update methods defined in insert.rs
//! and update.rs. MySQL and PostgreSQL impls are generated via the
//! `impl_storage_rw_and_provider!` macro.

#[cfg(feature = "sqlite")]
mod sqlite_impl {
    use std::collections::HashSet;
    use std::sync::atomic::Ordering;

    use async_trait::async_trait;
    use sqlx::Sqlite;

    use crate::error::{WalletError, WalletResult};
    use crate::storage::find_args::*;
    use crate::storage::sqlx_impl::StorageSqlx;
    use crate::storage::traits::provider::StorageProvider;
    use crate::storage::traits::reader::StorageReader;
    use crate::storage::traits::reader_writer::StorageReaderWriter;
    use crate::storage::TrxToken;
    use crate::tables::*;
    use crate::types::Chain;

    #[async_trait]
    impl StorageReaderWriter for StorageSqlx<Sqlite> {
        async fn begin_transaction(&self) -> WalletResult<TrxToken> {
            self.begin_sqlite_transaction().await
        }

        async fn commit_transaction(&self, trx: TrxToken) -> WalletResult<()> {
            let inner = trx
                .downcast::<crate::storage::sqlx_impl::SqliteTrxInner>()
                .map_err(|_| {
                    WalletError::Internal(
                        "TrxToken does not contain a SQLite transaction".to_string(),
                    )
                })?;
            let mut guard = inner.lock().await;
            let tx = guard
                .take()
                .ok_or_else(|| WalletError::Internal("Transaction already consumed".to_string()))?;
            tx.commit().await?;
            Ok(())
        }

        async fn rollback_transaction(&self, trx: TrxToken) -> WalletResult<()> {
            let inner = trx
                .downcast::<crate::storage::sqlx_impl::SqliteTrxInner>()
                .map_err(|_| {
                    WalletError::Internal(
                        "TrxToken does not contain a SQLite transaction".to_string(),
                    )
                })?;
            let mut guard = inner.lock().await;
            let tx = guard
                .take()
                .ok_or_else(|| WalletError::Internal("Transaction already consumed".to_string()))?;
            tx.rollback().await?;
            Ok(())
        }

        // ----- Insert methods -----

        async fn insert_user(&self, user: &User, trx: Option<&TrxToken>) -> WalletResult<i64> {
            self.insert_user_impl(user, trx).await
        }

        async fn insert_certificate(
            &self,
            certificate: &Certificate,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.insert_certificate_impl(certificate, trx).await
        }

        async fn insert_certificate_field(
            &self,
            field: &CertificateField,
            trx: Option<&TrxToken>,
        ) -> WalletResult<()> {
            self.insert_certificate_field_impl(field, trx).await
        }

        async fn insert_commission(
            &self,
            commission: &Commission,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.insert_commission_impl(commission, trx).await
        }

        async fn insert_monitor_event(
            &self,
            event: &MonitorEvent,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.insert_monitor_event_impl(event, trx).await
        }

        async fn delete_monitor_events_before_id(
            &self,
            event_name: &str,
            before_id: i64,
            trx: Option<&TrxToken>,
        ) -> WalletResult<u64> {
            let sql = "DELETE FROM monitor_events WHERE event = ? AND id < ?";
            let result = if let Some(trx_token) = trx {
                let inner = Self::extract_sqlite_trx(trx_token)?;
                let mut guard = inner.lock().await;
                let tx = guard.as_mut().ok_or_else(|| {
                    WalletError::Internal("Transaction already consumed".to_string())
                })?;
                sqlx::query(sql)
                    .bind(event_name)
                    .bind(before_id)
                    .execute(&mut **tx)
                    .await?
            } else {
                sqlx::query(sql)
                    .bind(event_name)
                    .bind(before_id)
                    .execute(&self.write_pool)
                    .await?
            };
            Ok(result.rows_affected())
        }

        async fn insert_output_basket(
            &self,
            basket: &OutputBasket,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.insert_output_basket_impl(basket, trx).await
        }

        async fn insert_output_tag(
            &self,
            tag: &OutputTag,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.insert_output_tag_impl(tag, trx).await
        }

        async fn insert_output_tag_map(
            &self,
            tag_map: &OutputTagMap,
            trx: Option<&TrxToken>,
        ) -> WalletResult<()> {
            self.insert_output_tag_map_impl(tag_map, trx).await
        }

        async fn insert_output(
            &self,
            output: &Output,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.insert_output_impl(output, trx).await
        }

        async fn insert_proven_tx(
            &self,
            proven_tx: &ProvenTx,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.insert_proven_tx_impl(proven_tx, trx).await
        }

        async fn insert_proven_tx_req(
            &self,
            proven_tx_req: &ProvenTxReq,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.insert_proven_tx_req_impl(proven_tx_req, trx).await
        }

        async fn insert_transaction(
            &self,
            transaction: &Transaction,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.insert_transaction_impl(transaction, trx).await
        }

        async fn insert_tx_label(
            &self,
            label: &TxLabel,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.insert_tx_label_impl(label, trx).await
        }

        async fn insert_tx_label_map(
            &self,
            label_map: &TxLabelMap,
            trx: Option<&TrxToken>,
        ) -> WalletResult<()> {
            self.insert_tx_label_map_impl(label_map, trx).await
        }

        async fn insert_sync_state(
            &self,
            sync_state: &SyncState,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.insert_sync_state_impl(sync_state, trx).await
        }

        // ----- Update methods -----

        async fn update_user(
            &self,
            id: i64,
            update: &UserPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_user_impl(id, update, trx).await
        }

        async fn update_certificate(
            &self,
            id: i64,
            update: &CertificatePartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_certificate_impl(id, update, trx).await
        }

        async fn update_certificate_field(
            &self,
            certificate_id: i64,
            field_name: &str,
            update: &CertificateFieldPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_certificate_field_impl(certificate_id, field_name, update, trx)
                .await
        }

        async fn update_commission(
            &self,
            id: i64,
            update: &CommissionPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_commission_impl(id, update, trx).await
        }

        async fn update_monitor_event(
            &self,
            id: i64,
            update: &MonitorEventPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_monitor_event_impl(id, update, trx).await
        }

        async fn update_output_basket(
            &self,
            id: i64,
            update: &OutputBasketPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_output_basket_impl(id, update, trx).await
        }

        async fn update_output_tag(
            &self,
            id: i64,
            update: &OutputTagPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_output_tag_impl(id, update, trx).await
        }

        async fn update_output_tag_map(
            &self,
            output_id: i64,
            tag_id: i64,
            update: &OutputTagMapPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_output_tag_map_impl(output_id, tag_id, update, trx)
                .await
        }

        async fn update_output(
            &self,
            id: i64,
            update: &OutputPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_output_impl(id, update, trx).await
        }

        async fn mark_inputs_spent(
            &self,
            output_ids: &[i64],
            transaction_id: i64,
            user_id: i64,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.mark_inputs_spent_impl(output_ids, transaction_id, user_id, trx)
                .await
        }

        async fn release_inputs_spent_by(
            &self,
            output_ids: &[i64],
            transaction_id: i64,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.release_inputs_spent_by_impl(output_ids, transaction_id, trx)
                .await
        }

        async fn update_proven_tx(
            &self,
            id: i64,
            update: &ProvenTxPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_proven_tx_impl(id, update, trx).await
        }

        async fn update_proven_tx_req(
            &self,
            id: i64,
            update: &ProvenTxReqPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_proven_tx_req_impl(id, update, trx).await
        }

        async fn update_settings(
            &self,
            update: &SettingsPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_settings_impl(update, trx).await
        }

        async fn update_transaction(
            &self,
            id: i64,
            update: &TransactionPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_transaction_impl(id, update, trx).await
        }

        async fn update_tx_label(
            &self,
            id: i64,
            update: &TxLabelPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_tx_label_impl(id, update, trx).await
        }

        async fn update_tx_label_map(
            &self,
            transaction_id: i64,
            tx_label_id: i64,
            update: &TxLabelMapPartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_tx_label_map_impl(transaction_id, tx_label_id, update, trx)
                .await
        }

        async fn update_sync_state(
            &self,
            id: i64,
            update: &SyncStatePartial,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            self.update_sync_state_impl(id, update, trx).await
        }

        // ----- Monitor-related composite methods (Phase 6) -----

        async fn update_transaction_status(
            &self,
            txid: &str,
            new_status: crate::status::TransactionStatus,
            trx: Option<&TrxToken>,
        ) -> WalletResult<()> {
            use crate::storage::traits::reader::StorageReader;

            // Find the transaction by txid
            let txs = self
                .find_transactions(
                    &FindTransactionsArgs {
                        partial: TransactionPartial {
                            txid: Some(txid.to_string()),
                            ..Default::default()
                        },
                        no_raw_tx: true,
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            let tx = txs.first().ok_or_else(|| WalletError::InvalidParameter {
                parameter: "txid".to_string(),
                must_be: format!("an existing transaction, '{txid}' not found"),
            })?;

            // Update transaction status.
            //
            // IMPORTANT: this method intentionally does NOT cascade-restore the
            // tx's consumed inputs on Failed. That cascade used to live here
            // but regressed the DoubleSpend handler (which must only restore
            // chain-verified-unspent inputs). Callers that want the cascade
            // must now call `restore_consumed_inputs` explicitly — see
            // `broadcast_outcome::handle_permanent_broadcast_failure` (InvalidTx
            // path), `monitor::helpers` post-broadcast cascade, and
            // `monitor::tasks::task_fail_abandoned`.
            self.update_transaction_impl(
                tx.transaction_id,
                &TransactionPartial {
                    status: Some(new_status.clone()),
                    ..Default::default()
                },
                trx,
            )
            .await?;

            Ok(())
        }

        async fn restore_consumed_inputs(
            &self,
            tx_id: i64,
            trx: Option<&TrxToken>,
        ) -> WalletResult<u64> {
            use crate::storage::traits::reader::StorageReader;

            let outputs = self
                .find_outputs(
                    &FindOutputsArgs {
                        partial: OutputPartial {
                            spent_by: Some(tx_id),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            let output_ids: Vec<i64> = outputs.iter().map(|output| output.output_id).collect();
            Ok(self
                .release_inputs_spent_by_impl(&output_ids, tx_id, trx)
                .await? as u64)
        }

        async fn update_transactions_status(
            &self,
            txids: &[String],
            new_status: crate::status::TransactionStatus,
            trx: Option<&TrxToken>,
        ) -> WalletResult<()> {
            for txid in txids {
                self.update_transaction_status(txid, new_status.clone(), trx)
                    .await?;
            }
            Ok(())
        }

        async fn update_proven_tx_req_with_new_proven_tx(
            &self,
            req_id: i64,
            proven_tx: &ProvenTx,
            trx: Option<&TrxToken>,
        ) -> WalletResult<i64> {
            use crate::storage::traits::reader::StorageReader;

            // Run the composite insert/update/cascade inside a storage
            // transaction so it is atomic: either all three writes
            // succeed (proven_tx inserted, req → completed, matching
            // transactions rows → completed) or none do. Matches the
            // TS wrapper which calls this under a single storage
            // transaction.
            //
            // If the caller already owns a transaction, reuse it and
            // leave commit/rollback to the caller. Otherwise open a
            // fresh one here and commit on success / rollback on any
            // failure. Without this, a mid-loop failure would leave
            // `proven_tx_reqs.completed` paired with some
            // `transactions` rows still at `unproven` — exactly the
            // bug this cascade was added to fix, reintroduced
            // non-deterministically with no retry path because the
            // req is already `completed`.
            let owned_trx_token: Option<TrxToken> = if trx.is_none() {
                Some(self.begin_sqlite_transaction().await?)
            } else {
                None
            };
            let trx_ref: Option<&TrxToken> = trx.or(owned_trx_token.as_ref());

            let result = async {
                // Find-or-insert semantics on proven_txs. TS uses
                // `findOrInsertProvenTx` and only cascades when
                // `isNew === true` — if another concurrent task (e.g.
                // SPV ingest) already inserted a proven_tx for this
                // txid, a second plain INSERT here would fail with a
                // unique-constraint error, and even if it succeeded
                // the cascade would re-run unnecessarily.
                let existing = self
                    .find_proven_txs(
                        &FindProvenTxsArgs {
                            partial: ProvenTxPartial {
                                txid: Some(proven_tx.txid.clone()),
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        trx_ref,
                    )
                    .await?;

                let (proven_tx_id, is_new) = if let Some(ep) = existing.into_iter().next() {
                    if ep.merkle_path.is_empty() && !proven_tx.merkle_path.is_empty() {
                        self.update_proven_tx_impl(
                            ep.proven_tx_id,
                            &ProvenTxPartial {
                                height: Some(proven_tx.height),
                                index: Some(proven_tx.index as i64),
                                block_hash: Some(proven_tx.block_hash.clone()),
                                merkle_root: Some(proven_tx.merkle_root.clone()),
                                merkle_path: Some(proven_tx.merkle_path.clone()),
                                ..Default::default()
                            },
                            trx_ref,
                        )
                        .await?;
                        (ep.proven_tx_id, true)
                    } else {
                        (ep.proven_tx_id, false)
                    }
                } else {
                    (self.insert_proven_tx_impl(proven_tx, trx_ref).await?, true)
                };

                // Always update the proven_tx_req → completed and
                // link the proven_tx_id (this is correct regardless
                // of isNew — the req is what drives task state).
                self.update_proven_tx_req_impl(
                    req_id,
                    &ProvenTxReqPartial {
                        proven_tx_id: Some(proven_tx_id),
                        status: Some(crate::status::ProvenTxReqStatus::Completed),
                        ..Default::default()
                    },
                    trx_ref,
                )
                .await?;

                if is_new {
                    // Cascade the proof to any `transactions` row
                    // with a matching txid. Without this, the
                    // transaction row stays stuck at `unproven`
                    // forever even though the tx is mined and the
                    // associated ProvenTxReq is `completed`. The
                    // frontend uses `transactions.status` for balance
                    // and listOutputs visibility (see
                    // `TX_STATUS_ALLOWED` in `list_outputs.rs`), so a
                    // stuck `unproven` makes the wallet report
                    // incorrect balances (e.g. confirmed incoming
                    // payments appear as unconfirmed, confirmed
                    // change appears as unspendable).
                    //
                    // Matches TS `processProvenTx` which calls
                    // `updateTransaction({ status: 'completed',
                    // provenTxId })` alongside the ProvenTxReq update,
                    // gated on `isNew`.
                    let matching_txs = self
                        .find_transactions(
                            &FindTransactionsArgs {
                                partial: TransactionPartial {
                                    txid: Some(proven_tx.txid.clone()),
                                    ..Default::default()
                                },
                                no_raw_tx: true,
                                ..Default::default()
                            },
                            trx_ref,
                        )
                        .await?;
                    for t in &matching_txs {
                        self.update_transaction_impl(
                            t.transaction_id,
                            &TransactionPartial {
                                status: Some(crate::status::TransactionStatus::Completed),
                                proven_tx_id: Some(proven_tx_id),
                                ..Default::default()
                            },
                            trx_ref,
                        )
                        .await?;
                    }
                }

                Ok::<i64, WalletError>(proven_tx_id)
            }
            .await;

            // Commit or rollback the locally-owned transaction (if
            // any). Caller-owned transactions are left alone.
            match (owned_trx_token, &result) {
                (Some(token), Ok(_)) => {
                    StorageReaderWriter::commit_transaction(self, token).await?;
                }
                (Some(token), Err(_)) => {
                    // Best-effort rollback; the original error is the
                    // one we propagate regardless.
                    let _ = StorageReaderWriter::rollback_transaction(self, token).await;
                }
                (None, _) => {}
            }

            result
        }

        async fn review_status(
            &self,
            aged_limit: chrono::NaiveDateTime,
            trx: Option<&TrxToken>,
        ) -> WalletResult<String> {
            use crate::storage::traits::reader::StorageReader;

            // 1. Find ProvenTxReqs with stale statuses older than aged_limit
            let stale_statuses = vec![
                crate::status::ProvenTxReqStatus::Unsent,
                crate::status::ProvenTxReqStatus::Sending,
            ];

            let reqs = self
                .find_proven_tx_reqs(
                    &FindProvenTxReqsArgs {
                        statuses: Some(stale_statuses),
                        since: None,
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            let mut corrected = 0u32;
            for req in &reqs {
                if req.updated_at < aged_limit {
                    self.update_proven_tx_req_impl(
                        req.proven_tx_req_id,
                        &ProvenTxReqPartial {
                            status: Some(crate::status::ProvenTxReqStatus::Unsent),
                            ..Default::default()
                        },
                        trx,
                    )
                    .await?;
                    corrected += 1;
                }
            }

            // 2. Fail aged unsigned / unprocessed transactions (checked by created_at)
            // and restore their consumed inputs.
            let stale_txs = self
                .find_transactions(
                    &FindTransactionsArgs {
                        status: Some(vec![
                            crate::status::TransactionStatus::Unsigned,
                            crate::status::TransactionStatus::Unprocessed,
                        ]),
                        no_raw_tx: true,
                        ..Default::default()
                    },
                    trx,
                )
                .await?;

            let mut failed_txs = 0u32;
            for tx in &stale_txs {
                if tx.created_at < aged_limit {
                    self.update_transaction_impl(
                        tx.transaction_id,
                        &TransactionPartial {
                            status: Some(crate::status::TransactionStatus::Failed),
                            ..Default::default()
                        },
                        trx,
                    )
                    .await?;
                    let _ = self.restore_consumed_inputs(tx.transaction_id, trx).await?;
                    failed_txs += 1;
                }
            }

            Ok(format!(
                "review_status: checked {} reqs, corrected {}, failed {} stale txs",
                reqs.len(),
                corrected,
                failed_txs
            ))
        }

        async fn purge_data(
            &self,
            params: &crate::storage::find_args::PurgeParams,
            _trx: Option<&TrxToken>,
        ) -> WalletResult<String> {
            let mut summary = Vec::new();
            let now = chrono::Utc::now().naive_utc();
            let fmt_sqlite =
                |dt: chrono::NaiveDateTime| dt.format("%Y-%m-%d %H:%M:%S%.3f").to_string();

            if params.purge_failed {
                let cutoff = fmt_sqlite(
                    now - chrono::Duration::milliseconds(params.purge_failed_age as i64),
                );
                let req_res = sqlx::query(
                    "DELETE FROM proven_tx_reqs \
                     WHERE status IN ('invalid', 'doubleSpend') AND updated_at < ?",
                )
                .bind(&cutoff)
                .execute(&self.write_pool)
                .await?;

                let failed_tx_ids: Vec<(i64,)> = sqlx::query_as(
                    "SELECT transactionId FROM transactions \
                     WHERE status = 'failed' AND updated_at < ?",
                )
                .bind(&cutoff)
                .fetch_all(&self.write_pool)
                .await?;

                let mut deleted_failed_txs = 0u64;
                if !failed_tx_ids.is_empty() {
                    let mut db_tx = self.write_pool.begin_with("BEGIN IMMEDIATE").await?;
                    for (tx_id,) in failed_tx_ids {
                        let still_failed: Option<(i64,)> = sqlx::query_as(
                            "SELECT transactionId FROM transactions \
                             WHERE transactionId = ? AND status = 'failed' AND updated_at < ?",
                        )
                        .bind(tx_id)
                        .bind(&cutoff)
                        .fetch_optional(&mut *db_tx)
                        .await?;
                        if still_failed.is_none() {
                            continue;
                        }
                        sqlx::query(
                            "UPDATE outputs SET spendable = 1, spentBy = NULL \
                             WHERE spentBy = ?",
                        )
                        .bind(tx_id)
                        .execute(&mut *db_tx)
                        .await?;
                        sqlx::query(
                            "DELETE FROM output_tags_map WHERE outputId IN (\
                               SELECT outputId FROM outputs WHERE transactionId = ?\
                             )",
                        )
                        .bind(tx_id)
                        .execute(&mut *db_tx)
                        .await?;
                        sqlx::query("DELETE FROM outputs WHERE transactionId = ?")
                            .bind(tx_id)
                            .execute(&mut *db_tx)
                            .await?;
                        sqlx::query("DELETE FROM tx_labels_map WHERE transactionId = ?")
                            .bind(tx_id)
                            .execute(&mut *db_tx)
                            .await?;
                        sqlx::query("DELETE FROM commissions WHERE transactionId = ?")
                            .bind(tx_id)
                            .execute(&mut *db_tx)
                            .await?;
                        deleted_failed_txs += sqlx::query(
                            "DELETE FROM transactions WHERE transactionId = ? AND status = 'failed'",
                        )
                        .bind(tx_id)
                        .execute(&mut *db_tx)
                        .await?
                        .rows_affected();
                    }
                    db_tx.commit().await?;
                }
                summary.push(format!(
                    "purged {} failed reqs, {} failed transactions",
                    req_res.rows_affected(),
                    deleted_failed_txs
                ));
            }

            if params.purge_completed {
                // TS purgeData semantics: NEVER delete completed transactions or outputs.
                // Only scrub transient rawTx/inputBEEF blobs on already-proven transactions
                // and remove notified completed proven_tx_reqs whose proof is persisted.
                let cutoff = fmt_sqlite(
                    now - chrono::Duration::milliseconds(params.purge_completed_age as i64),
                );
                let scrubbed = sqlx::query(
                    "UPDATE transactions SET rawTx = NULL, inputBEEF = NULL \
                     WHERE status = 'completed' AND provenTxId IS NOT NULL \
                       AND updated_at < ? AND (rawTx IS NOT NULL OR inputBEEF IS NOT NULL)",
                )
                .bind(&cutoff)
                .execute(&self.write_pool)
                .await?;

                let req_res = sqlx::query(
                    "DELETE FROM proven_tx_reqs \
                     WHERE status = 'completed' AND notified = 1 \
                       AND provenTxId IS NOT NULL AND updated_at < ?",
                )
                .bind(&cutoff)
                .execute(&self.write_pool)
                .await?;

                summary.push(format!(
                    "scrubbed {} completed transactions, purged {} completed reqs",
                    scrubbed.rows_affected(),
                    req_res.rows_affected()
                ));
            }

            if params.purge_spent {
                let cutoff =
                    fmt_sqlite(now - chrono::Duration::milliseconds(params.purge_spent_age as i64));

                // Spendable outputs may depend on older wallet transactions for
                // their BEEF proofs. Keep every transaction in those proof chains.
                let mut proof_txids = HashSet::new();
                let spendable_outputs = StorageReader::find_outputs(
                    self,
                    &FindOutputsArgs {
                        partial: OutputPartial {
                            spendable: Some(true),
                            ..Default::default()
                        },
                        tx_status: Some(vec![
                            crate::status::TransactionStatus::Sending,
                            crate::status::TransactionStatus::Unproven,
                            crate::status::TransactionStatus::Completed,
                            crate::status::TransactionStatus::Nosend,
                        ]),
                        ..Default::default()
                    },
                    None,
                )
                .await?;
                // Deduplicate (user_id, txid) so transactions with multiple spendable
                // outputs are hydrated only once instead of N times.
                let mut seen_user_txids: HashSet<(i64, String)> = HashSet::new();
                for output in spendable_outputs {
                    let Some(txid) = output.txid else { continue };
                    if !seen_user_txids.insert((output.user_id, txid.clone())) {
                        continue;
                    }
                    let Some(beef) = crate::storage::beef::get_beef_for_storage_reader_for_user(
                        self,
                        output.user_id,
                        &txid,
                        crate::storage::beef::TrustSelf::No,
                        &HashSet::new(),
                    )
                    .await?
                    else {
                        continue;
                    };
                    proof_txids.extend(beef.txs.into_iter().map(|tx| tx.txid));
                }

                // A completed transaction is spent only when none of its outputs
                // remains spendable. Purging the transaction as one unit preserves
                // its history and output metadata until the final output is spent.
                let candidates = sqlx::query_as::<_, (i64, Option<String>)>(
                    "SELECT t.transactionId, t.txid \
                     FROM transactions t \
                     WHERE t.updated_at < ? AND t.status = 'completed' \
                       AND NOT EXISTS (\
                         SELECT 1 FROM outputs o \
                         WHERE o.transactionId = t.transactionId AND o.spendable = 1\
                       )",
                )
                .bind(&cutoff)
                .fetch_all(&self.write_pool)
                .await?;
                let transaction_ids: Vec<i64> = candidates
                    .into_iter()
                    .filter(|(_, txid)| {
                        txid.as_ref().is_none_or(|txid| !proof_txids.contains(txid))
                    })
                    .map(|(transaction_id, _)| transaction_id)
                    .collect();

                let mut deleted_transactions = 0u64;
                let mut db_tx = self.write_pool.begin_with("BEGIN IMMEDIATE").await?;
                for transaction_id in transaction_ids {
                    let still_purgeable: Option<(i64,)> = sqlx::query_as(
                        "SELECT t.transactionId FROM transactions t \
                         WHERE t.transactionId = ? AND t.status = 'completed' AND t.updated_at < ? \
                           AND NOT EXISTS (\
                             SELECT 1 FROM outputs o \
                             WHERE o.transactionId = t.transactionId AND o.spendable = 1\
                           )",
                    )
                    .bind(transaction_id)
                    .bind(&cutoff)
                    .fetch_optional(&mut *db_tx)
                    .await?;
                    if still_purgeable.is_none() {
                        continue;
                    }
                    sqlx::query(
                        "UPDATE outputs SET spentBy = NULL \
                         WHERE spendable = 0 AND spentBy = ?",
                    )
                    .bind(transaction_id)
                    .execute(&mut *db_tx)
                    .await?;
                    sqlx::query(
                        "DELETE FROM output_tags_map WHERE outputId IN (\
                           SELECT outputId FROM outputs WHERE transactionId = ?\
                         )",
                    )
                    .bind(transaction_id)
                    .execute(&mut *db_tx)
                    .await?;
                    sqlx::query("DELETE FROM outputs WHERE transactionId = ?")
                        .bind(transaction_id)
                        .execute(&mut *db_tx)
                        .await?;
                    sqlx::query("DELETE FROM tx_labels_map WHERE transactionId = ?")
                        .bind(transaction_id)
                        .execute(&mut *db_tx)
                        .await?;
                    sqlx::query("DELETE FROM commissions WHERE transactionId = ?")
                        .bind(transaction_id)
                        .execute(&mut *db_tx)
                        .await?;
                    deleted_transactions +=
                        sqlx::query("DELETE FROM transactions WHERE transactionId = ?")
                            .bind(transaction_id)
                            .execute(&mut *db_tx)
                            .await?
                            .rows_affected();
                }

                // Clean orphan proven_txs no longer referenced by any transaction or req
                // and not needed by any live SPV proof chain.
                let orphan_ptxs: Vec<(i64, String)> = sqlx::query_as(
                    "SELECT p.provenTxId, p.txid FROM proven_txs p \
                     WHERE p.updated_at < ? \
                       AND NOT EXISTS (SELECT 1 FROM transactions t WHERE t.provenTxId = p.provenTxId) \
                       AND NOT EXISTS (SELECT 1 FROM proven_tx_reqs r WHERE r.provenTxId = p.provenTxId)",
                )
                .bind(&cutoff)
                .fetch_all(&mut *db_tx)
                .await?;
                for (ptx_id, ptx_txid) in orphan_ptxs {
                    if !proof_txids.contains(&ptx_txid) {
                        sqlx::query("DELETE FROM proven_txs WHERE provenTxId = ?")
                            .bind(ptx_id)
                            .execute(&mut *db_tx)
                            .await?;
                    }
                }

                db_tx.commit().await?;
                summary.push(format!("purged {deleted_transactions} spent transactions"));
            }

            if params.purge_monitor_events {
                let cutoff = fmt_sqlite(
                    now - chrono::Duration::milliseconds(params.purge_monitor_events_age as i64),
                );
                let result = sqlx::query("DELETE FROM monitor_events WHERE created_at < ?")
                    .bind(&cutoff)
                    .execute(&self.write_pool)
                    .await?;
                // Also sweep abandoned PendingSignActionOptions checkpoints on a tighter 24h TTL.
                let pending_ttl_ms = params.purge_monitor_events_age.min(86_400_000);
                let pending_cutoff =
                    fmt_sqlite(now - chrono::Duration::milliseconds(pending_ttl_ms as i64));
                let pending_res = sqlx::query(
                    "DELETE FROM monitor_events \
                     WHERE event LIKE 'PendingSignActionOptions:%' AND created_at < ?",
                )
                .bind(&pending_cutoff)
                .execute(&self.write_pool)
                .await?;
                summary.push(format!(
                    "purged {} old monitor events ({} expired pending sign options)",
                    result.rows_affected(),
                    pending_res.rows_affected()
                ));
            }

            Ok(summary.join("; "))
        }

        async fn admin_stats(
            &self,
            auth_id: &str,
        ) -> WalletResult<crate::wallet::types::AdminStatsResult> {
            use sqlx::Row;

            let now = chrono::Utc::now();
            let now_naive = now.naive_utc();
            let day = (now_naive - chrono::Duration::days(1))
                .format("%Y-%m-%d %H:%M:%S%.3f")
                .to_string();
            let week = (now_naive - chrono::Duration::days(7))
                .format("%Y-%m-%d %H:%M:%S%.3f")
                .to_string();
            let month = (now_naive - chrono::Duration::days(30))
                .format("%Y-%m-%d %H:%M:%S%.3f")
                .to_string();
            let pool = self.read_pool();

            let count_table = |table: &str, since: Option<&str>| {
                let sql = match since {
                    Some(_) => format!("SELECT COUNT(*) FROM {table} WHERE created_at >= ?"),
                    None => format!("SELECT COUNT(*) FROM {table}"),
                };
                let since_owned = since.map(str::to_string);
                async move {
                    let row = match since_owned {
                        Some(s) => sqlx::query(&sql).bind(s).fetch_one(pool).await?,
                        None => sqlx::query(&sql).fetch_one(pool).await?,
                    };
                    Ok::<u64, WalletError>(row.get::<i64, _>(0).max(0) as u64)
                }
            };

            let count_tx_status = |status: &str, since: Option<&str>| {
                let sql = match since {
                    Some(_) => {
                        "SELECT COUNT(*) FROM transactions WHERE status = ? AND created_at >= ?"
                    }
                    None => "SELECT COUNT(*) FROM transactions WHERE status = ?",
                };
                let st = status.to_string();
                let since_owned = since.map(str::to_string);
                async move {
                    let row = match since_owned {
                        Some(s) => sqlx::query(sql).bind(st).bind(s).fetch_one(pool).await?,
                        None => sqlx::query(sql).bind(st).fetch_one(pool).await?,
                    };
                    Ok::<u64, WalletError>(row.get::<i64, _>(0).max(0) as u64)
                }
            };

            let sum_satoshis = |is_default: bool, since: Option<&str>| {
                let sql = match (is_default, since.is_some()) {
                    (true, true) => {
                        "SELECT CAST(COALESCE(SUM(o.satoshis), 0) AS BIGINT) \
                         FROM outputs o JOIN output_baskets b ON b.basketId = o.basketId \
                         WHERE o.spendable = 1 AND b.name = 'default' AND o.created_at >= ?"
                    }
                    (true, false) => {
                        "SELECT CAST(COALESCE(SUM(o.satoshis), 0) AS BIGINT) \
                         FROM outputs o JOIN output_baskets b ON b.basketId = o.basketId \
                         WHERE o.spendable = 1 AND b.name = 'default'"
                    }
                    (false, true) => {
                        "SELECT CAST(COALESCE(SUM(o.satoshis), 0) AS BIGINT) \
                         FROM outputs o LEFT JOIN output_baskets b ON b.basketId = o.basketId \
                         WHERE o.spendable = 1 AND (b.name IS NULL OR b.name != 'default') AND o.created_at >= ?"
                    }
                    (false, false) => {
                        "SELECT CAST(COALESCE(SUM(o.satoshis), 0) AS BIGINT) \
                         FROM outputs o LEFT JOIN output_baskets b ON b.basketId = o.basketId \
                         WHERE o.spendable = 1 AND (b.name IS NULL OR b.name != 'default')"
                    }
                };
                let since_owned = since.map(str::to_string);
                async move {
                    let row = match since_owned {
                        Some(s) => sqlx::query(sql).bind(s).fetch_one(pool).await?,
                        None => sqlx::query(sql).fetch_one(pool).await?,
                    };
                    Ok::<u64, WalletError>(row.get::<i64, _>(0).max(0) as u64)
                }
            };

            Ok(crate::wallet::types::AdminStatsResult {
                requested_by: auth_id.to_string(),
                when: now.to_rfc3339(),
                users_day: count_table("users", Some(&day)).await?,
                users_week: count_table("users", Some(&week)).await?,
                users_month: count_table("users", Some(&month)).await?,
                users_total: count_table("users", None).await?,
                transactions_day: count_table("transactions", Some(&day)).await?,
                transactions_week: count_table("transactions", Some(&week)).await?,
                transactions_month: count_table("transactions", Some(&month)).await?,
                transactions_total: count_table("transactions", None).await?,
                tx_completed_day: count_tx_status("completed", Some(&day)).await?,
                tx_completed_week: count_tx_status("completed", Some(&week)).await?,
                tx_completed_month: count_tx_status("completed", Some(&month)).await?,
                tx_completed_total: count_tx_status("completed", None).await?,
                tx_failed_day: count_tx_status("failed", Some(&day)).await?,
                tx_failed_week: count_tx_status("failed", Some(&week)).await?,
                tx_failed_month: count_tx_status("failed", Some(&month)).await?,
                tx_failed_total: count_tx_status("failed", None).await?,
                tx_unprocessed_day: count_tx_status("unprocessed", Some(&day)).await?,
                tx_unprocessed_week: count_tx_status("unprocessed", Some(&week)).await?,
                tx_unprocessed_month: count_tx_status("unprocessed", Some(&month)).await?,
                tx_unprocessed_total: count_tx_status("unprocessed", None).await?,
                tx_sending_day: count_tx_status("sending", Some(&day)).await?,
                tx_sending_week: count_tx_status("sending", Some(&week)).await?,
                tx_sending_month: count_tx_status("sending", Some(&month)).await?,
                tx_sending_total: count_tx_status("sending", None).await?,
                tx_unproven_day: count_tx_status("unproven", Some(&day)).await?,
                tx_unproven_week: count_tx_status("unproven", Some(&week)).await?,
                tx_unproven_month: count_tx_status("unproven", Some(&month)).await?,
                tx_unproven_total: count_tx_status("unproven", None).await?,
                tx_unsigned_day: count_tx_status("unsigned", Some(&day)).await?,
                tx_unsigned_week: count_tx_status("unsigned", Some(&week)).await?,
                tx_unsigned_month: count_tx_status("unsigned", Some(&month)).await?,
                tx_unsigned_total: count_tx_status("unsigned", None).await?,
                tx_nosend_day: count_tx_status("nosend", Some(&day)).await?,
                tx_nosend_week: count_tx_status("nosend", Some(&week)).await?,
                tx_nosend_month: count_tx_status("nosend", Some(&month)).await?,
                tx_nosend_total: count_tx_status("nosend", None).await?,
                tx_nonfinal_day: count_tx_status("nonfinal", Some(&day)).await?,
                tx_nonfinal_week: count_tx_status("nonfinal", Some(&week)).await?,
                tx_nonfinal_month: count_tx_status("nonfinal", Some(&month)).await?,
                tx_nonfinal_total: count_tx_status("nonfinal", None).await?,
                tx_unfail_day: count_tx_status("unfail", Some(&day)).await?,
                tx_unfail_week: count_tx_status("unfail", Some(&week)).await?,
                tx_unfail_month: count_tx_status("unfail", Some(&month)).await?,
                tx_unfail_total: count_tx_status("unfail", None).await?,
                satoshis_default_day: sum_satoshis(true, Some(&day)).await?,
                satoshis_default_week: sum_satoshis(true, Some(&week)).await?,
                satoshis_default_month: sum_satoshis(true, Some(&month)).await?,
                satoshis_default_total: sum_satoshis(true, None).await?,
                satoshis_other_day: sum_satoshis(false, Some(&day)).await?,
                satoshis_other_week: sum_satoshis(false, Some(&week)).await?,
                satoshis_other_month: sum_satoshis(false, Some(&month)).await?,
                satoshis_other_total: sum_satoshis(false, None).await?,
                baskets_day: count_table("output_baskets", Some(&day)).await?,
                baskets_week: count_table("output_baskets", Some(&week)).await?,
                baskets_month: count_table("output_baskets", Some(&month)).await?,
                baskets_total: count_table("output_baskets", None).await?,
                labels_day: count_table("tx_labels", Some(&day)).await?,
                labels_week: count_table("tx_labels", Some(&week)).await?,
                labels_month: count_table("tx_labels", Some(&month)).await?,
                labels_total: count_table("tx_labels", None).await?,
                tags_day: count_table("output_tags", Some(&day)).await?,
                tags_week: count_table("output_tags", Some(&week)).await?,
                tags_month: count_table("output_tags", Some(&month)).await?,
                tags_total: count_table("output_tags", None).await?,
            })
        }
    }

    // -----------------------------------------------------------------------
    // StorageProvider implementation
    // -----------------------------------------------------------------------

    #[async_trait]
    impl StorageProvider for StorageSqlx<Sqlite> {
        async fn migrate_database(&self) -> WalletResult<String> {
            crate::migrations::run_sqlite_migrations(&self.write_pool).await?;
            Ok("SQLite migrations completed".to_string())
        }

        async fn get_settings(&self, trx: Option<&TrxToken>) -> WalletResult<Settings> {
            // First check cache
            {
                let guard = self.settings.read().await;
                if let Some(ref s) = *guard {
                    return Ok(s.clone());
                }
            }
            // Not cached, query from DB
            let args = FindSettingsArgs::default();
            let results = StorageReader::find_settings(self, &args, trx).await?;
            let settings = crate::storage::verify_one(results)?;
            // Cache it
            {
                let mut guard = self.settings.write().await;
                *guard = Some(settings.clone());
            }
            Ok(settings)
        }

        async fn make_available(&self) -> WalletResult<Settings> {
            self.migrate_database().await?;

            // Try to load settings; if none exist, create defaults
            let args = FindSettingsArgs::default();
            let results = StorageReader::find_settings(self, &args, None).await?;
            let settings = if let Some(s) = results.into_iter().next() {
                s
            } else {
                // Generate a valid compressed secp256k1 pubkey if not configured.
                let identity_key = if self.storage_identity_key.is_empty() {
                    bsv::primitives::private_key::PrivateKey::from_random()
                        .map_err(|e| {
                            WalletError::Internal(format!(
                                "failed to generate storage identity key: {e}"
                            ))
                        })?
                        .to_public_key()
                        .to_der_hex()
                } else {
                    self.storage_identity_key.clone()
                };

                // Create default settings
                let now = chrono::Utc::now().naive_utc();
                let new_settings = Settings {
                    created_at: now,
                    updated_at: now,
                    storage_identity_key: identity_key,
                    storage_name: String::from("default"),
                    chain: self.chain.clone(),
                    dbtype: String::from("SQLite"),
                    max_output_script: 100,
                    wallet_settings_json: None,
                };
                self.insert_settings_impl(&new_settings, None).await?;
                new_settings
            };

            // Cache and activate
            {
                let mut guard = self.settings.write().await;
                *guard = Some(settings.clone());
            }
            self.active.store(true, Ordering::Relaxed);
            Ok(settings)
        }

        async fn destroy(&self) -> WalletResult<()> {
            self.active.store(false, Ordering::Relaxed);
            self.write_pool.close().await;
            if let Some(ref rp) = self.read_pool {
                rp.close().await;
            }
            Ok(())
        }

        async fn drop_all_data(&self) -> WalletResult<()> {
            // Delete from all tables in reverse dependency order
            let tables = [
                "output_tags_map",
                "tx_labels_map",
                "certificate_fields",
                "commissions",
                "outputs",
                "output_tags",
                "output_baskets",
                "tx_labels",
                "transactions",
                "proven_tx_reqs",
                "proven_txs",
                "certificates",
                "sync_states",
                "monitor_events",
                "settings",
                "users",
            ];
            for table in &tables {
                let sql = format!("DELETE FROM {table}");
                sqlx::query(&sql).execute(&self.write_pool).await?;
            }
            {
                let mut guard = self.settings.write().await;
                *guard = None;
            }
            self.active.store(false, Ordering::Relaxed);
            Ok(())
        }

        fn get_storage_identity_key(&self) -> WalletResult<String> {
            if !self.storage_identity_key.is_empty() {
                return Ok(self.storage_identity_key.clone());
            }
            if let Ok(guard) = self.settings.try_read() {
                if let Some(ref s) = *guard {
                    if !s.storage_identity_key.is_empty() {
                        return Ok(s.storage_identity_key.clone());
                    }
                }
            }
            Ok(self.storage_identity_key.clone())
        }

        fn is_available(&self) -> bool {
            self.active.load(Ordering::Relaxed)
        }

        fn get_chain(&self) -> Chain {
            self.chain.clone()
        }

        fn set_active(&self, active: bool) {
            self.active.store(active, Ordering::Relaxed);
        }

        fn is_active(&self) -> bool {
            self.active.load(Ordering::Relaxed)
        }
    }
}

// ---------------------------------------------------------------------------
// Macro for MySQL/PostgreSQL StorageReaderWriter + StorageProvider
// ---------------------------------------------------------------------------

macro_rules! impl_storage_rw_and_provider {
    (
        feature = $feature:literal,
        mod_name = $mod_name:ident,
        db = $db:ty,
        trx_inner = $trx_inner:ty,
        begin_trx = $begin_trx:ident,
        extract_trx = $extract_trx:path,
        migrate_fn = $migrate_fn:path,
        trx_name = $trx_name:literal,
        dbtype_str = $dbtype_str:literal,
        dialect = $dialect:expr
    ) => {
        #[cfg(feature = $feature)]
        mod $mod_name {
            use std::sync::atomic::Ordering;

            use async_trait::async_trait;

            use crate::error::{WalletError, WalletResult};
            use crate::storage::find_args::*;
            use crate::storage::sqlx_impl::StorageSqlx;
            use crate::storage::traits::provider::StorageProvider;
            use crate::storage::traits::reader::StorageReader;
            use crate::storage::traits::reader_writer::StorageReaderWriter;
            use crate::storage::TrxToken;
            use crate::tables::*;
            use crate::types::Chain;

            #[async_trait]
            impl StorageReaderWriter for StorageSqlx<$db> {
                async fn begin_transaction(&self) -> WalletResult<TrxToken> {
                    self.$begin_trx().await
                }

                async fn commit_transaction(&self, trx: TrxToken) -> WalletResult<()> {
                    let inner = trx.downcast::<$trx_inner>().map_err(|_| {
                        WalletError::Internal(
                            concat!("TrxToken does not contain a ", $trx_name, " transaction")
                                .to_string(),
                        )
                    })?;
                    let mut guard = inner.lock().await;
                    let tx = guard.take().ok_or_else(|| {
                        WalletError::Internal("Transaction already consumed".to_string())
                    })?;
                    tx.commit().await?;
                    Ok(())
                }

                async fn rollback_transaction(&self, trx: TrxToken) -> WalletResult<()> {
                    let inner = trx.downcast::<$trx_inner>().map_err(|_| {
                        WalletError::Internal(
                            concat!("TrxToken does not contain a ", $trx_name, " transaction")
                                .to_string(),
                        )
                    })?;
                    let mut guard = inner.lock().await;
                    let tx = guard.take().ok_or_else(|| {
                        WalletError::Internal("Transaction already consumed".to_string())
                    })?;
                    tx.rollback().await?;
                    Ok(())
                }

                // Insert methods
                async fn insert_user(
                    &self,
                    user: &User,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_user_impl(user, trx).await
                }
                async fn insert_certificate(
                    &self,
                    cert: &Certificate,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_certificate_impl(cert, trx).await
                }
                async fn insert_certificate_field(
                    &self,
                    field: &CertificateField,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<()> {
                    self.insert_certificate_field_impl(field, trx).await
                }
                async fn insert_commission(
                    &self,
                    c: &Commission,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_commission_impl(c, trx).await
                }
                async fn insert_monitor_event(
                    &self,
                    e: &MonitorEvent,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_monitor_event_impl(e, trx).await
                }
                async fn delete_monitor_events_before_id(
                    &self,
                    event_name: &str,
                    before_id: i64,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<u64> {
                    // Placeholders are dialect-specific: `?` for MySQL, `$N` for
                    // PostgreSQL. A hardcoded `?` here is a syntax error on
                    // PostgreSQL, which this macro also generates.
                    let sql = format!(
                        "DELETE FROM monitor_events WHERE {} = {} AND {} < {}",
                        $dialect.quote_column("event"),
                        crate::storage::sqlx_impl::dialect::placeholder($dialect, 1),
                        $dialect.quote_column("id"),
                        crate::storage::sqlx_impl::dialect::placeholder($dialect, 2),
                    );
                    let result = if let Some(trx_token) = trx {
                        let inner = $extract_trx(trx_token)?;
                        let mut guard = inner.lock().await;
                        let tx = guard.as_mut().ok_or_else(|| {
                            WalletError::Internal("Transaction already consumed".to_string())
                        })?;
                        sqlx::query(&sql)
                            .bind(event_name)
                            .bind(before_id)
                            .execute(&mut **tx)
                            .await?
                    } else {
                        sqlx::query(&sql)
                            .bind(event_name)
                            .bind(before_id)
                            .execute(&self.write_pool)
                            .await?
                    };
                    Ok(result.rows_affected())
                }
                async fn insert_output_basket(
                    &self,
                    b: &OutputBasket,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_output_basket_impl(b, trx).await
                }
                async fn insert_output_tag(
                    &self,
                    t: &OutputTag,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_output_tag_impl(t, trx).await
                }
                async fn insert_output_tag_map(
                    &self,
                    m: &OutputTagMap,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<()> {
                    self.insert_output_tag_map_impl(m, trx).await
                }
                async fn insert_output(
                    &self,
                    o: &Output,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_output_impl(o, trx).await
                }
                async fn insert_proven_tx(
                    &self,
                    p: &ProvenTx,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_proven_tx_impl(p, trx).await
                }
                async fn insert_proven_tx_req(
                    &self,
                    r: &ProvenTxReq,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_proven_tx_req_impl(r, trx).await
                }
                async fn insert_transaction(
                    &self,
                    t: &Transaction,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_transaction_impl(t, trx).await
                }
                async fn insert_tx_label(
                    &self,
                    l: &TxLabel,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_tx_label_impl(l, trx).await
                }
                async fn insert_tx_label_map(
                    &self,
                    m: &TxLabelMap,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<()> {
                    self.insert_tx_label_map_impl(m, trx).await
                }
                async fn insert_sync_state(
                    &self,
                    ss: &SyncState,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.insert_sync_state_impl(ss, trx).await
                }

                // Update methods
                async fn update_user(
                    &self,
                    id: i64,
                    u: &UserPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_user_impl(id, u, trx).await
                }
                async fn update_certificate(
                    &self,
                    id: i64,
                    u: &CertificatePartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_certificate_impl(id, u, trx).await
                }
                async fn update_certificate_field(
                    &self,
                    cid: i64,
                    fname: &str,
                    u: &CertificateFieldPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_certificate_field_impl(cid, fname, u, trx).await
                }
                async fn update_commission(
                    &self,
                    id: i64,
                    u: &CommissionPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_commission_impl(id, u, trx).await
                }
                async fn update_monitor_event(
                    &self,
                    id: i64,
                    u: &MonitorEventPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_monitor_event_impl(id, u, trx).await
                }
                async fn update_output_basket(
                    &self,
                    id: i64,
                    u: &OutputBasketPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_output_basket_impl(id, u, trx).await
                }
                async fn update_output_tag(
                    &self,
                    id: i64,
                    u: &OutputTagPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_output_tag_impl(id, u, trx).await
                }
                async fn update_output_tag_map(
                    &self,
                    oid: i64,
                    tid: i64,
                    u: &OutputTagMapPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_output_tag_map_impl(oid, tid, u, trx).await
                }
                async fn update_output(
                    &self,
                    id: i64,
                    u: &OutputPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_output_impl(id, u, trx).await
                }
                async fn mark_inputs_spent(
                    &self,
                    output_ids: &[i64],
                    transaction_id: i64,
                    user_id: i64,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.mark_inputs_spent_impl(output_ids, transaction_id, user_id, trx)
                        .await
                }
                async fn release_inputs_spent_by(
                    &self,
                    output_ids: &[i64],
                    transaction_id: i64,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.release_inputs_spent_by_impl(output_ids, transaction_id, trx)
                        .await
                }
                async fn update_proven_tx(
                    &self,
                    id: i64,
                    u: &ProvenTxPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_proven_tx_impl(id, u, trx).await
                }
                async fn update_proven_tx_req(
                    &self,
                    id: i64,
                    u: &ProvenTxReqPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_proven_tx_req_impl(id, u, trx).await
                }
                async fn update_settings(
                    &self,
                    u: &SettingsPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_settings_impl(u, trx).await
                }
                async fn update_transaction(
                    &self,
                    id: i64,
                    u: &TransactionPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_transaction_impl(id, u, trx).await
                }
                async fn update_tx_label(
                    &self,
                    id: i64,
                    u: &TxLabelPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_tx_label_impl(id, u, trx).await
                }
                async fn update_tx_label_map(
                    &self,
                    tid: i64,
                    lid: i64,
                    u: &TxLabelMapPartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_tx_label_map_impl(tid, lid, u, trx).await
                }
                async fn update_sync_state(
                    &self,
                    id: i64,
                    u: &SyncStatePartial,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    self.update_sync_state_impl(id, u, trx).await
                }

                async fn restore_consumed_inputs(
                    &self,
                    tx_id: i64,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<u64> {
                    let outputs = self
                        .find_outputs(
                            &FindOutputsArgs {
                                partial: OutputPartial {
                                    spent_by: Some(tx_id),
                                    ..Default::default()
                                },
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    let output_ids: Vec<i64> =
                        outputs.iter().map(|output| output.output_id).collect();
                    Ok(self
                        .release_inputs_spent_by_impl(&output_ids, tx_id, trx)
                        .await? as u64)
                }

                async fn update_transaction_status(
                    &self,
                    txid: &str,
                    new_status: crate::status::TransactionStatus,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<()> {
                    let txs = self
                        .find_transactions(
                            &FindTransactionsArgs {
                                partial: TransactionPartial {
                                    txid: Some(txid.to_string()),
                                    ..Default::default()
                                },
                                no_raw_tx: true,
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;
                    let tx = txs.first().ok_or_else(|| WalletError::InvalidParameter {
                        parameter: "txid".to_string(),
                        must_be: format!("an existing transaction, '{txid}' not found"),
                    })?;
                    self.update_transaction_impl(
                        tx.transaction_id,
                        &TransactionPartial {
                            status: Some(new_status),
                            ..Default::default()
                        },
                        trx,
                    )
                    .await?;
                    Ok(())
                }

                async fn update_transactions_status(
                    &self,
                    txids: &[String],
                    new_status: crate::status::TransactionStatus,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<()> {
                    for txid in txids {
                        self.update_transaction_status(txid, new_status.clone(), trx)
                            .await?;
                    }
                    Ok(())
                }

                async fn update_proven_tx_req_with_new_proven_tx(
                    &self,
                    req_id: i64,
                    proven_tx: &ProvenTx,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<i64> {
                    let owned_trx_token: Option<TrxToken> = if trx.is_none() {
                        Some(self.$begin_trx().await?)
                    } else {
                        None
                    };
                    let trx_ref: Option<&TrxToken> = trx.or(owned_trx_token.as_ref());

                    let result = async {
                        let existing = self
                            .find_proven_txs(
                                &FindProvenTxsArgs {
                                    partial: ProvenTxPartial {
                                        txid: Some(proven_tx.txid.clone()),
                                        ..Default::default()
                                    },
                                    ..Default::default()
                                },
                                trx_ref,
                            )
                            .await?;

                        let (proven_tx_id, is_new) = if let Some(ep) = existing.into_iter().next() {
                            if ep.merkle_path.is_empty() && !proven_tx.merkle_path.is_empty() {
                                self.update_proven_tx_impl(
                                    ep.proven_tx_id,
                                    &ProvenTxPartial {
                                        height: Some(proven_tx.height),
                                        index: Some(proven_tx.index as i64),
                                        block_hash: Some(proven_tx.block_hash.clone()),
                                        merkle_root: Some(proven_tx.merkle_root.clone()),
                                        merkle_path: Some(proven_tx.merkle_path.clone()),
                                        ..Default::default()
                                    },
                                    trx_ref,
                                )
                                .await?;
                                (ep.proven_tx_id, true)
                            } else {
                                (ep.proven_tx_id, false)
                            }
                        } else {
                            (self.insert_proven_tx_impl(proven_tx, trx_ref).await?, true)
                        };

                        self.update_proven_tx_req_impl(
                            req_id,
                            &ProvenTxReqPartial {
                                proven_tx_id: Some(proven_tx_id),
                                status: Some(crate::status::ProvenTxReqStatus::Completed),
                                ..Default::default()
                            },
                            trx_ref,
                        )
                        .await?;

                        if is_new {
                            let matching_txs = self
                                .find_transactions(
                                    &FindTransactionsArgs {
                                        partial: TransactionPartial {
                                            txid: Some(proven_tx.txid.clone()),
                                            ..Default::default()
                                        },
                                        no_raw_tx: true,
                                        ..Default::default()
                                    },
                                    trx_ref,
                                )
                                .await?;
                            for t in &matching_txs {
                                self.update_transaction_impl(
                                    t.transaction_id,
                                    &TransactionPartial {
                                        status: Some(crate::status::TransactionStatus::Completed),
                                        proven_tx_id: Some(proven_tx_id),
                                        ..Default::default()
                                    },
                                    trx_ref,
                                )
                                .await?;
                            }
                        }

                        Ok::<i64, WalletError>(proven_tx_id)
                    }
                    .await;

                    match (owned_trx_token, &result) {
                        (Some(token), Ok(_)) => {
                            StorageReaderWriter::commit_transaction(self, token).await?;
                        }
                        (Some(token), Err(_)) => {
                            let _ = StorageReaderWriter::rollback_transaction(self, token).await;
                        }
                        (None, _) => {}
                    }

                    result
                }

                async fn review_status(
                    &self,
                    aged_limit: chrono::NaiveDateTime,
                    trx: Option<&TrxToken>,
                ) -> WalletResult<String> {
                    let stale_statuses = vec![
                        crate::status::ProvenTxReqStatus::Unsent,
                        crate::status::ProvenTxReqStatus::Sending,
                    ];
                    let reqs = self
                        .find_proven_tx_reqs(
                            &FindProvenTxReqsArgs {
                                statuses: Some(stale_statuses),
                                since: None,
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;

                    let mut corrected = 0u32;
                    for req in &reqs {
                        if req.updated_at < aged_limit {
                            self.update_proven_tx_req_impl(
                                req.proven_tx_req_id,
                                &ProvenTxReqPartial {
                                    status: Some(crate::status::ProvenTxReqStatus::Unsent),
                                    ..Default::default()
                                },
                                trx,
                            )
                            .await?;
                            corrected += 1;
                        }
                    }

                    let stale_txs = self
                        .find_transactions(
                            &FindTransactionsArgs {
                                status: Some(vec![
                                    crate::status::TransactionStatus::Unsigned,
                                    crate::status::TransactionStatus::Unprocessed,
                                ]),
                                no_raw_tx: true,
                                ..Default::default()
                            },
                            trx,
                        )
                        .await?;

                    let mut failed_txs = 0u32;
                    for tx in &stale_txs {
                        if tx.created_at < aged_limit {
                            self.update_transaction_impl(
                                tx.transaction_id,
                                &TransactionPartial {
                                    status: Some(crate::status::TransactionStatus::Failed),
                                    ..Default::default()
                                },
                                trx,
                            )
                            .await?;
                            let _ = self.restore_consumed_inputs(tx.transaction_id, trx).await?;
                            failed_txs += 1;
                        }
                    }

                    Ok(format!(
                        "review_status: checked {} reqs, corrected {}, failed {} stale txs",
                        reqs.len(),
                        corrected,
                        failed_txs
                    ))
                }

                async fn purge_data(
                    &self,
                    params: &crate::storage::find_args::PurgeParams,
                    _trx: Option<&TrxToken>,
                ) -> WalletResult<String> {
                    use std::collections::HashSet;

                    use crate::storage::sqlx_impl::dialect::placeholder;

                    let d = $dialect;
                    let qc = |c: &str| d.quote_column(c);
                    let p1 = placeholder(d, 1);
                    let p2 = placeholder(d, 2);
                    let p3 = placeholder(d, 3);
                    let mut summary = Vec::new();
                    let now = chrono::Utc::now().naive_utc();

                    if params.purge_failed {
                        let cutoff =
                            now - chrono::Duration::milliseconds(params.purge_failed_age as i64);
                        let req_sql = format!(
                            "DELETE FROM proven_tx_reqs WHERE {} IN ('invalid', 'doubleSpend') AND {} < {p1}",
                            qc("status"),
                            qc("updated_at")
                        );
                        let req_res = sqlx::query(&req_sql)
                            .bind(cutoff)
                            .execute(&self.write_pool)
                            .await?;

                        let find_failed_sql = format!(
                            "SELECT {} FROM transactions WHERE {} = 'failed' AND {} < {p1}",
                            qc("transactionId"),
                            qc("status"),
                            qc("updated_at")
                        );
                        let failed_tx_ids: Vec<(i64,)> = sqlx::query_as(&find_failed_sql)
                            .bind(cutoff)
                            .fetch_all(&self.write_pool)
                            .await?;

                        let mut deleted_failed_txs = 0u64;
                        if !failed_tx_ids.is_empty() {
                            let mut db_tx = self.write_pool.begin().await?;
                            let check_failed_sql = format!(
                                "SELECT {} FROM transactions WHERE {} = {p1} AND {} = 'failed' AND {} < {p2} FOR UPDATE",
                                qc("transactionId"),
                                qc("transactionId"),
                                qc("status"),
                                qc("updated_at")
                            );
                            let restore_sql = format!(
                                "UPDATE outputs SET {} = {p1}, {} = NULL WHERE {} = {p2}",
                                qc("spendable"),
                                qc("spentBy"),
                                qc("spentBy")
                            );
                            let del_tag_map_sql = format!(
                                "DELETE FROM output_tags_map WHERE {} IN (SELECT {} FROM outputs WHERE {} = {p1})",
                                qc("outputId"),
                                qc("outputId"),
                                qc("transactionId")
                            );
                            let del_out_sql = format!(
                                "DELETE FROM outputs WHERE {} = {p1}",
                                qc("transactionId")
                            );
                            let del_lbl_sql = format!(
                                "DELETE FROM tx_labels_map WHERE {} = {p1}",
                                qc("transactionId")
                            );
                            let del_comm_sql = format!(
                                "DELETE FROM commissions WHERE {} = {p1}",
                                qc("transactionId")
                            );
                            let del_tx_sql = format!(
                                "DELETE FROM transactions WHERE {} = {p1} AND {} = 'failed'",
                                qc("transactionId"),
                                qc("status")
                            );
                            for (tx_id,) in failed_tx_ids {
                                let still_failed: Option<(i64,)> = sqlx::query_as(&check_failed_sql)
                                    .bind(tx_id)
                                    .bind(cutoff)
                                    .fetch_optional(&mut *db_tx)
                                    .await?;
                                if still_failed.is_none() {
                                    continue;
                                }
                                sqlx::query(&restore_sql)
                                    .bind(true)
                                    .bind(tx_id)
                                    .execute(&mut *db_tx)
                                    .await?;
                                sqlx::query(&del_tag_map_sql)
                                    .bind(tx_id)
                                    .execute(&mut *db_tx)
                                    .await?;
                                sqlx::query(&del_out_sql)
                                    .bind(tx_id)
                                    .execute(&mut *db_tx)
                                    .await?;
                                sqlx::query(&del_lbl_sql)
                                    .bind(tx_id)
                                    .execute(&mut *db_tx)
                                    .await?;
                                sqlx::query(&del_comm_sql)
                                    .bind(tx_id)
                                    .execute(&mut *db_tx)
                                    .await?;
                                deleted_failed_txs += sqlx::query(&del_tx_sql)
                                    .bind(tx_id)
                                    .execute(&mut *db_tx)
                                    .await?
                                    .rows_affected();
                            }
                            db_tx.commit().await?;
                        }
                        summary.push(format!(
                            "purged {} failed reqs, {} failed transactions",
                            req_res.rows_affected(),
                            deleted_failed_txs
                        ));
                    }

                    if params.purge_completed {
                        let cutoff =
                            now - chrono::Duration::milliseconds(params.purge_completed_age as i64);
                        let scrub_sql = format!(
                            "UPDATE transactions SET {} = NULL, {} = NULL \
                             WHERE {} = 'completed' AND {} IS NOT NULL AND {} < {p1} \
                               AND ({} IS NOT NULL OR {} IS NOT NULL)",
                            qc("rawTx"),
                            qc("inputBEEF"),
                            qc("status"),
                            qc("provenTxId"),
                            qc("updated_at"),
                            qc("rawTx"),
                            qc("inputBEEF"),
                        );
                        let scrubbed = sqlx::query(&scrub_sql)
                            .bind(cutoff)
                            .execute(&self.write_pool)
                            .await?;

                        let req_sql = format!(
                            "DELETE FROM proven_tx_reqs \
                             WHERE {} = 'completed' AND {} = {p1} AND {} IS NOT NULL AND {} < {p2}",
                            qc("status"),
                            qc("notified"),
                            qc("provenTxId"),
                            qc("updated_at"),
                        );
                        let req_res = sqlx::query(&req_sql)
                            .bind(true)
                            .bind(cutoff)
                            .execute(&self.write_pool)
                            .await?;
                        summary.push(format!(
                            "scrubbed {} completed transactions, purged {} completed reqs",
                            scrubbed.rows_affected(),
                            req_res.rows_affected()
                        ));
                    }

                    if params.purge_spent {
                        let cutoff =
                            now - chrono::Duration::milliseconds(params.purge_spent_age as i64);

                        let mut proof_txids = HashSet::new();
                        let spendable_outputs = StorageReader::find_outputs(
                            self,
                            &FindOutputsArgs {
                                partial: OutputPartial {
                                    spendable: Some(true),
                                    ..Default::default()
                                },
                                tx_status: Some(vec![
                                    crate::status::TransactionStatus::Sending,
                                    crate::status::TransactionStatus::Unproven,
                                    crate::status::TransactionStatus::Completed,
                                    crate::status::TransactionStatus::Nosend,
                                ]),
                                ..Default::default()
                            },
                            None,
                        )
                        .await?;
                        // Deduplicate (user_id, txid) so transactions with multiple spendable
                        // outputs are hydrated only once instead of N times.
                        let mut seen_user_txids: HashSet<(i64, String)> = HashSet::new();
                        for output in spendable_outputs {
                            let Some(txid) = output.txid else { continue };
                            if !seen_user_txids.insert((output.user_id, txid.clone())) {
                                continue;
                            }
                            let Some(beef) = crate::storage::beef::get_beef_for_storage_reader_for_user(
                                self,
                                output.user_id,
                                &txid,
                                crate::storage::beef::TrustSelf::No,
                                &HashSet::new(),
                            )
                            .await?
                            else {
                                continue;
                            };
                            proof_txids.extend(beef.txs.into_iter().map(|tx| tx.txid));
                        }

                        let cand_sql = format!(
                            "SELECT t.{tx_id}, t.{txid} FROM transactions t \
                             WHERE t.{upd} < {p1} AND t.{status} = 'completed' \
                               AND NOT EXISTS (SELECT 1 FROM outputs o WHERE o.{tx_id} = t.{tx_id} AND o.{spendable} = {p2})",
                            tx_id = qc("transactionId"),
                            txid = qc("txid"),
                            upd = qc("updated_at"),
                            status = qc("status"),
                            spendable = qc("spendable"),
                        );
                        let candidates: Vec<(i64, Option<String>)> = sqlx::query_as(&cand_sql)
                            .bind(cutoff)
                            .bind(true)
                            .fetch_all(&self.write_pool)
                            .await?;

                        let transaction_ids: Vec<i64> = candidates
                            .into_iter()
                            .filter(|(_, txid)| {
                                txid.as_ref().is_none_or(|txid| !proof_txids.contains(txid))
                            })
                            .map(|(transaction_id, _)| transaction_id)
                            .collect();

                        let mut deleted_transactions = 0u64;
                        let mut db_tx = self.write_pool.begin().await?;
                        let check_spent_sql = format!(
                            "SELECT t.{tx_id} FROM transactions t \
                             WHERE t.{tx_id} = {p1} AND t.{status} = 'completed' AND t.{upd} < {p2} \
                               AND NOT EXISTS (SELECT 1 FROM outputs o WHERE o.{tx_id} = t.{tx_id} AND o.{spendable} = {p3}) \
                             FOR UPDATE",
                            tx_id = qc("transactionId"),
                            status = qc("status"),
                            upd = qc("updated_at"),
                            spendable = qc("spendable"),
                        );
                        let clear_spent_sql = format!(
                            "UPDATE outputs SET {} = NULL WHERE {} = {p1} AND {} = {p2}",
                            qc("spentBy"),
                            qc("spendable"),
                            qc("spentBy")
                        );
                        let del_tag_map_sql = format!(
                            "DELETE FROM output_tags_map WHERE {} IN (SELECT {} FROM outputs WHERE {} = {p1})",
                            qc("outputId"),
                            qc("outputId"),
                            qc("transactionId")
                        );
                        let del_out_sql = format!(
                            "DELETE FROM outputs WHERE {} = {p1}",
                            qc("transactionId")
                        );
                        let del_lbl_sql = format!(
                            "DELETE FROM tx_labels_map WHERE {} = {p1}",
                            qc("transactionId")
                        );
                        let del_comm_sql = format!(
                            "DELETE FROM commissions WHERE {} = {p1}",
                            qc("transactionId")
                        );
                        let del_tx_sql = format!(
                            "DELETE FROM transactions WHERE {} = {p1}",
                            qc("transactionId")
                        );
                        for transaction_id in transaction_ids {
                            let still_purgeable: Option<(i64,)> = sqlx::query_as(&check_spent_sql)
                                .bind(transaction_id)
                                .bind(cutoff)
                                .bind(true)
                                .fetch_optional(&mut *db_tx)
                                .await?;
                            if still_purgeable.is_none() {
                                continue;
                            }
                            sqlx::query(&clear_spent_sql)
                                .bind(false)
                                .bind(transaction_id)
                                .execute(&mut *db_tx)
                                .await?;
                            sqlx::query(&del_tag_map_sql)
                                .bind(transaction_id)
                                .execute(&mut *db_tx)
                                .await?;
                            sqlx::query(&del_out_sql)
                                .bind(transaction_id)
                                .execute(&mut *db_tx)
                                .await?;
                            sqlx::query(&del_lbl_sql)
                                .bind(transaction_id)
                                .execute(&mut *db_tx)
                                .await?;
                            sqlx::query(&del_comm_sql)
                                .bind(transaction_id)
                                .execute(&mut *db_tx)
                                .await?;
                            deleted_transactions += sqlx::query(&del_tx_sql)
                                .bind(transaction_id)
                                .execute(&mut *db_tx)
                                .await?
                                .rows_affected();
                        }

                        let orphan_sql = format!(
                            "SELECT p.{ptx_id}, p.{txid} FROM proven_txs p \
                             WHERE p.{upd} < {p1} \
                               AND NOT EXISTS (SELECT 1 FROM transactions t WHERE t.{ptx_id} = p.{ptx_id}) \
                               AND NOT EXISTS (SELECT 1 FROM proven_tx_reqs r WHERE r.{ptx_id} = p.{ptx_id})",
                            ptx_id = qc("provenTxId"),
                            txid = qc("txid"),
                            upd = qc("updated_at"),
                        );
                        let orphan_ptxs: Vec<(i64, String)> = sqlx::query_as(&orphan_sql)
                            .bind(cutoff)
                            .fetch_all(&mut *db_tx)
                            .await?;
                        let del_ptx_sql = format!(
                            "DELETE FROM proven_txs WHERE {} = {p1}",
                            qc("provenTxId")
                        );
                        for (ptx_id, ptx_txid) in orphan_ptxs {
                            if !proof_txids.contains(&ptx_txid) {
                                sqlx::query(&del_ptx_sql)
                                    .bind(ptx_id)
                                    .execute(&mut *db_tx)
                                    .await?;
                            }
                        }

                        db_tx.commit().await?;
                        summary.push(format!("purged {deleted_transactions} spent transactions"));
                    }

                    if params.purge_monitor_events {
                        let cutoff = now
                            - chrono::Duration::milliseconds(params.purge_monitor_events_age as i64);
                        let sql = format!(
                            "DELETE FROM monitor_events WHERE {} < {p1}",
                            qc("created_at")
                        );
                        let result = sqlx::query(&sql)
                            .bind(cutoff)
                            .execute(&self.write_pool)
                            .await?;
                        // Also sweep abandoned PendingSignActionOptions checkpoints on a tighter 24h TTL.
                        let pending_ttl_ms = params.purge_monitor_events_age.min(86_400_000);
                        let pending_cutoff =
                            now - chrono::Duration::milliseconds(pending_ttl_ms as i64);
                        let pending_sql = format!(
                            "DELETE FROM monitor_events WHERE {} LIKE 'PendingSignActionOptions:%' AND {} < {p1}",
                            qc("event"),
                            qc("created_at")
                        );
                        let pending_res = sqlx::query(&pending_sql)
                            .bind(pending_cutoff)
                            .execute(&self.write_pool)
                            .await?;
                        summary.push(format!(
                            "purged {} old monitor events ({} expired pending sign options)",
                            result.rows_affected(),
                            pending_res.rows_affected()
                        ));
                    }

                    Ok(summary.join("; "))
                }

                async fn admin_stats(
                    &self,
                    auth_id: &str,
                ) -> WalletResult<crate::wallet::types::AdminStatsResult> {
                    use sqlx::Row;

                    use crate::storage::sqlx_impl::dialect::{placeholder, Dialect};

                    let d = $dialect;
                    let qc = |c: &str| d.quote_column(c);
                    let p1 = placeholder(d, 1);
                    let p2 = placeholder(d, 2);
                    let cast_type = match d {
                        Dialect::Mysql => "SIGNED",
                        Dialect::Sqlite | Dialect::Postgres => "BIGINT",
                    };
                    let now = chrono::Utc::now();
                    let now_naive = now.naive_utc();
                    let day = now_naive - chrono::Duration::days(1);
                    let week = now_naive - chrono::Duration::days(7);
                    let month = now_naive - chrono::Duration::days(30);
                    let pool = self.read_pool();

                    let count_table = |table: &str, since: Option<chrono::NaiveDateTime>| {
                        let sql = match since {
                            Some(_) => format!(
                                "SELECT COUNT(*) FROM {table} WHERE {} >= {p1}",
                                qc("created_at")
                            ),
                            None => format!("SELECT COUNT(*) FROM {table}"),
                        };
                        async move {
                            let row = match since {
                                Some(s) => sqlx::query(&sql).bind(s).fetch_one(pool).await?,
                                None => sqlx::query(&sql).fetch_one(pool).await?,
                            };
                            Ok::<u64, WalletError>(row.get::<i64, _>(0).max(0) as u64)
                        }
                    };

                    let count_tx_status = |status: &str, since: Option<chrono::NaiveDateTime>| {
                        let sql = match since {
                            Some(_) => format!(
                                "SELECT COUNT(*) FROM transactions WHERE {} = {p1} AND {} >= {p2}",
                                qc("status"),
                                qc("created_at")
                            ),
                            None => format!(
                                "SELECT COUNT(*) FROM transactions WHERE {} = {p1}",
                                qc("status")
                            ),
                        };
                        let st = status.to_string();
                        async move {
                            let row = match since {
                                Some(s) => sqlx::query(&sql).bind(st).bind(s).fetch_one(pool).await?,
                                None => sqlx::query(&sql).bind(st).fetch_one(pool).await?,
                            };
                            Ok::<u64, WalletError>(row.get::<i64, _>(0).max(0) as u64)
                        }
                    };

                    let sum_satoshis = |is_default: bool, since: Option<chrono::NaiveDateTime>| {
                        let sql = match (is_default, since.is_some()) {
                            (true, true) => format!(
                                "SELECT CAST(COALESCE(SUM(o.{sat}), 0) AS {cast_type}) \
                                 FROM outputs o JOIN output_baskets b ON b.{bid} = o.{bid} \
                                 WHERE o.{sp} = {p1} AND b.{name} = 'default' AND o.{cat} >= {p2}",
                                sat = qc("satoshis"),
                                bid = qc("basketId"),
                                sp = qc("spendable"),
                                name = qc("name"),
                                cat = qc("created_at"),
                            ),
                            (true, false) => format!(
                                "SELECT CAST(COALESCE(SUM(o.{sat}), 0) AS {cast_type}) \
                                 FROM outputs o JOIN output_baskets b ON b.{bid} = o.{bid} \
                                 WHERE o.{sp} = {p1} AND b.{name} = 'default'",
                                sat = qc("satoshis"),
                                bid = qc("basketId"),
                                sp = qc("spendable"),
                                name = qc("name"),
                            ),
                            (false, true) => format!(
                                "SELECT CAST(COALESCE(SUM(o.{sat}), 0) AS {cast_type}) \
                                 FROM outputs o LEFT JOIN output_baskets b ON b.{bid} = o.{bid} \
                                 WHERE o.{sp} = {p1} AND (b.{name} IS NULL OR b.{name} != 'default') AND o.{cat} >= {p2}",
                                sat = qc("satoshis"),
                                bid = qc("basketId"),
                                sp = qc("spendable"),
                                name = qc("name"),
                                cat = qc("created_at"),
                            ),
                            (false, false) => format!(
                                "SELECT CAST(COALESCE(SUM(o.{sat}), 0) AS {cast_type}) \
                                 FROM outputs o LEFT JOIN output_baskets b ON b.{bid} = o.{bid} \
                                 WHERE o.{sp} = {p1} AND (b.{name} IS NULL OR b.{name} != 'default')",
                                sat = qc("satoshis"),
                                bid = qc("basketId"),
                                sp = qc("spendable"),
                                name = qc("name"),
                            ),
                        };
                        async move {
                            let row = match since {
                                Some(s) => sqlx::query(&sql).bind(true).bind(s).fetch_one(pool).await?,
                                None => sqlx::query(&sql).bind(true).fetch_one(pool).await?,
                            };
                            Ok::<u64, WalletError>(row.get::<i64, _>(0).max(0) as u64)
                        }
                    };

                    Ok(crate::wallet::types::AdminStatsResult {
                        requested_by: auth_id.to_string(),
                        when: now.to_rfc3339(),
                        users_day: count_table("users", Some(day)).await?,
                        users_week: count_table("users", Some(week)).await?,
                        users_month: count_table("users", Some(month)).await?,
                        users_total: count_table("users", None).await?,
                        transactions_day: count_table("transactions", Some(day)).await?,
                        transactions_week: count_table("transactions", Some(week)).await?,
                        transactions_month: count_table("transactions", Some(month)).await?,
                        transactions_total: count_table("transactions", None).await?,
                        tx_completed_day: count_tx_status("completed", Some(day)).await?,
                        tx_completed_week: count_tx_status("completed", Some(week)).await?,
                        tx_completed_month: count_tx_status("completed", Some(month)).await?,
                        tx_completed_total: count_tx_status("completed", None).await?,
                        tx_failed_day: count_tx_status("failed", Some(day)).await?,
                        tx_failed_week: count_tx_status("failed", Some(week)).await?,
                        tx_failed_month: count_tx_status("failed", Some(month)).await?,
                        tx_failed_total: count_tx_status("failed", None).await?,
                        tx_unprocessed_day: count_tx_status("unprocessed", Some(day)).await?,
                        tx_unprocessed_week: count_tx_status("unprocessed", Some(week)).await?,
                        tx_unprocessed_month: count_tx_status("unprocessed", Some(month)).await?,
                        tx_unprocessed_total: count_tx_status("unprocessed", None).await?,
                        tx_sending_day: count_tx_status("sending", Some(day)).await?,
                        tx_sending_week: count_tx_status("sending", Some(week)).await?,
                        tx_sending_month: count_tx_status("sending", Some(month)).await?,
                        tx_sending_total: count_tx_status("sending", None).await?,
                        tx_unproven_day: count_tx_status("unproven", Some(day)).await?,
                        tx_unproven_week: count_tx_status("unproven", Some(week)).await?,
                        tx_unproven_month: count_tx_status("unproven", Some(month)).await?,
                        tx_unproven_total: count_tx_status("unproven", None).await?,
                        tx_unsigned_day: count_tx_status("unsigned", Some(day)).await?,
                        tx_unsigned_week: count_tx_status("unsigned", Some(week)).await?,
                        tx_unsigned_month: count_tx_status("unsigned", Some(month)).await?,
                        tx_unsigned_total: count_tx_status("unsigned", None).await?,
                        tx_nosend_day: count_tx_status("nosend", Some(day)).await?,
                        tx_nosend_week: count_tx_status("nosend", Some(week)).await?,
                        tx_nosend_month: count_tx_status("nosend", Some(month)).await?,
                        tx_nosend_total: count_tx_status("nosend", None).await?,
                        tx_nonfinal_day: count_tx_status("nonfinal", Some(day)).await?,
                        tx_nonfinal_week: count_tx_status("nonfinal", Some(week)).await?,
                        tx_nonfinal_month: count_tx_status("nonfinal", Some(month)).await?,
                        tx_nonfinal_total: count_tx_status("nonfinal", None).await?,
                        tx_unfail_day: count_tx_status("unfail", Some(day)).await?,
                        tx_unfail_week: count_tx_status("unfail", Some(week)).await?,
                        tx_unfail_month: count_tx_status("unfail", Some(month)).await?,
                        tx_unfail_total: count_tx_status("unfail", None).await?,
                        satoshis_default_day: sum_satoshis(true, Some(day)).await?,
                        satoshis_default_week: sum_satoshis(true, Some(week)).await?,
                        satoshis_default_month: sum_satoshis(true, Some(month)).await?,
                        satoshis_default_total: sum_satoshis(true, None).await?,
                        satoshis_other_day: sum_satoshis(false, Some(day)).await?,
                        satoshis_other_week: sum_satoshis(false, Some(week)).await?,
                        satoshis_other_month: sum_satoshis(false, Some(month)).await?,
                        satoshis_other_total: sum_satoshis(false, None).await?,
                        baskets_day: count_table("output_baskets", Some(day)).await?,
                        baskets_week: count_table("output_baskets", Some(week)).await?,
                        baskets_month: count_table("output_baskets", Some(month)).await?,
                        baskets_total: count_table("output_baskets", None).await?,
                        labels_day: count_table("tx_labels", Some(day)).await?,
                        labels_week: count_table("tx_labels", Some(week)).await?,
                        labels_month: count_table("tx_labels", Some(month)).await?,
                        labels_total: count_table("tx_labels", None).await?,
                        tags_day: count_table("output_tags", Some(day)).await?,
                        tags_week: count_table("output_tags", Some(week)).await?,
                        tags_month: count_table("output_tags", Some(month)).await?,
                        tags_total: count_table("output_tags", None).await?,
                    })
                }
            }

            #[async_trait]
            impl StorageProvider for StorageSqlx<$db> {
                async fn migrate_database(&self) -> WalletResult<String> {
                    $migrate_fn(&self.write_pool).await?;
                    Ok(concat!($trx_name, " migrations completed").to_string())
                }

                async fn get_settings(&self, trx: Option<&TrxToken>) -> WalletResult<Settings> {
                    {
                        let guard = self.settings.read().await;
                        if let Some(ref s) = *guard {
                            return Ok(s.clone());
                        }
                    }
                    let args = FindSettingsArgs::default();
                    let results = StorageReader::find_settings(self, &args, trx).await?;
                    let settings = crate::storage::verify_one(results)?;
                    {
                        let mut guard = self.settings.write().await;
                        *guard = Some(settings.clone());
                    }
                    Ok(settings)
                }

                async fn make_available(&self) -> WalletResult<Settings> {
                    self.migrate_database().await?;
                    let args = FindSettingsArgs::default();
                    let results = StorageReader::find_settings(self, &args, None).await?;
                    let settings = if let Some(s) = results.into_iter().next() {
                        s
                    } else {
                        let identity_key = if self.storage_identity_key.is_empty() {
                            bsv::primitives::private_key::PrivateKey::from_random()
                                .map_err(|e| {
                                    WalletError::Internal(format!(
                                        "failed to generate storage identity key: {e}"
                                    ))
                                })?
                                .to_public_key()
                                .to_der_hex()
                        } else {
                            self.storage_identity_key.clone()
                        };
                        let now = chrono::Utc::now().naive_utc();
                        let new_settings = Settings {
                            created_at: now,
                            updated_at: now,
                            storage_identity_key: identity_key,
                            storage_name: String::from("default"),
                            chain: self.chain.clone(),
                            dbtype: String::from($dbtype_str),
                            max_output_script: 100,
                            wallet_settings_json: None,
                        };
                        self.insert_settings_impl(&new_settings, None).await?;
                        new_settings
                    };
                    {
                        let mut guard = self.settings.write().await;
                        *guard = Some(settings.clone());
                    }
                    self.active.store(true, Ordering::Relaxed);
                    Ok(settings)
                }

                async fn destroy(&self) -> WalletResult<()> {
                    self.active.store(false, Ordering::Relaxed);
                    self.write_pool.close().await;
                    if let Some(ref rp) = self.read_pool {
                        rp.close().await;
                    }
                    Ok(())
                }

                async fn drop_all_data(&self) -> WalletResult<()> {
                    let tables = [
                        "output_tags_map",
                        "tx_labels_map",
                        "certificate_fields",
                        "commissions",
                        "outputs",
                        "output_tags",
                        "output_baskets",
                        "tx_labels",
                        "transactions",
                        "proven_tx_reqs",
                        "proven_txs",
                        "certificates",
                        "sync_states",
                        "monitor_events",
                        "settings",
                        "users",
                    ];
                    for table in &tables {
                        let sql = format!("DELETE FROM {}", table);
                        sqlx::query(&sql).execute(&self.write_pool).await?;
                    }
                    {
                        let mut guard = self.settings.write().await;
                        *guard = None;
                    }
                    self.active.store(false, Ordering::Relaxed);
                    Ok(())
                }

                fn get_storage_identity_key(&self) -> WalletResult<String> {
                    if !self.storage_identity_key.is_empty() {
                        return Ok(self.storage_identity_key.clone());
                    }
                    if let Ok(guard) = self.settings.try_read() {
                        if let Some(ref s) = *guard {
                            if !s.storage_identity_key.is_empty() {
                                return Ok(s.storage_identity_key.clone());
                            }
                        }
                    }
                    Ok(self.storage_identity_key.clone())
                }

                fn is_available(&self) -> bool {
                    self.active.load(Ordering::Relaxed)
                }

                fn get_chain(&self) -> Chain {
                    self.chain.clone()
                }

                fn set_active(&self, active: bool) {
                    self.active.store(active, Ordering::Relaxed);
                }

                fn is_active(&self) -> bool {
                    self.active.load(Ordering::Relaxed)
                }
            }
        }
    };
}

impl_storage_rw_and_provider! {
    feature = "mysql",
    mod_name = mysql_trait_impls,
    db = sqlx::MySql,
    trx_inner = crate::storage::sqlx_impl::MysqlTrxInner,
    begin_trx = begin_mysql_transaction,
    extract_trx = StorageSqlx::<sqlx::MySql>::extract_mysql_trx,
    migrate_fn = crate::migrations::run_mysql_migrations,
    trx_name = "MySQL",
    dbtype_str = "MySQL",
    dialect = crate::storage::sqlx_impl::dialect::Dialect::Mysql
}

impl_storage_rw_and_provider! {
    feature = "postgres",
    mod_name = postgres_trait_impls,
    db = sqlx::Postgres,
    trx_inner = crate::storage::sqlx_impl::PgTrxInner,
    begin_trx = begin_pg_transaction,
    extract_trx = StorageSqlx::<sqlx::Postgres>::extract_pg_trx,
    migrate_fn = crate::migrations::run_postgres_migrations,
    trx_name = "PostgreSQL",
    dbtype_str = "Postgres",
    dialect = crate::storage::sqlx_impl::dialect::Dialect::Postgres
}

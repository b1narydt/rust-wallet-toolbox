-- Widen lockTime and sequenceNumber to BIGINT so full Bitcoin u32 range (including 0xFFFFFFFF)
-- round-trips without signed 32-bit overflow, and add hot-path composite indexes.

ALTER TABLE transactions ALTER COLUMN "lockTime" TYPE BIGINT;
ALTER TABLE outputs ALTER COLUMN "sequenceNumber" TYPE BIGINT;

CREATE INDEX IF NOT EXISTS idx_outputs_user_txid_vout ON outputs("userId", txid, vout);
CREATE INDEX IF NOT EXISTS idx_outputs_txid ON outputs(txid);
CREATE INDEX IF NOT EXISTS idx_outputs_user_updated_at ON outputs("userId", updated_at);
CREATE INDEX IF NOT EXISTS idx_transactions_user_status_txid ON transactions("userId", status, "transactionId");
CREATE INDEX IF NOT EXISTS idx_transactions_user_updated_at ON transactions("userId", updated_at);
CREATE INDEX IF NOT EXISTS idx_certificate_fields_certificateId ON certificate_fields("certificateId");
CREATE INDEX IF NOT EXISTS idx_sync_states_user_storageKey ON sync_states("userId", "storageIdentityKey");
CREATE INDEX IF NOT EXISTS idx_proven_tx_reqs_status_updated_at ON proven_tx_reqs(status, updated_at);

-- Normalize legacy 'PostgreSQL' dbtype values to the canonical TypeScript/BSV
-- StorageSettings value 'Postgres' (issue #67).
UPDATE settings
SET dbtype = 'Postgres'
WHERE dbtype = 'PostgreSQL';

-- 005_host_ca.sql — the local private CA certificate of a host (docs/CONTRACTS.md §15).
--
-- The plugin signs its own IP-SAN leaf certificate with a local CA and uploads
-- the CA PEM, so phones can install it through `GET /v1/hosts/{id}/ca.pem`.
-- `IF NOT EXISTS` keeps the statement re-runnable.

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS ca_pem text;

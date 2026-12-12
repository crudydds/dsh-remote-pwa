-- 006_device_bootstrap.sql — device bootstrap public keys + per-host ciphertexts
-- (docs/CONTRACTS.md §16.2).
--
-- A phone registers a dedicated RSA-OAEP-256 device key, the plugin encrypts the
-- DSH launch token with it and uploads only the ciphertext. The server stores a
-- public key (never secret) and an opaque ciphertext; it never sees the token.
--
-- `IF NOT EXISTS` keeps both statements re-runnable.

ALTER TABLE devices ADD COLUMN IF NOT EXISTS bootstrap_public_key text;

CREATE TABLE IF NOT EXISTS device_bootstrap_ciphertexts (
  device_id  uuid        NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  host_id    uuid        NOT NULL REFERENCES hosts (id)   ON DELETE CASCADE,
  ciphertext text        NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (device_id, host_id)
);

-- The whole batch is replaced per host, so lookups by host need their own index
-- (the primary key leads with `device_id`).
CREATE INDEX IF NOT EXISTS device_bootstrap_ciphertexts_host_id_idx
  ON device_bootstrap_ciphertexts (host_id);

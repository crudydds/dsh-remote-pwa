-- 001_core.sql — invites, devices, passkeys, recovery codes, challenges, sessions.
-- Contract: docs/CONTRACTS.md §3. Secrets are stored as SHA-256 hex digests only.

CREATE TABLE IF NOT EXISTS invites (
  id            uuid PRIMARY KEY,
  code_hash     text NOT NULL UNIQUE,
  label         text,
  expires_at    timestamptz,
  used_at       timestamptz,
  used_by_device uuid,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS invites_expires_at_idx ON invites (expires_at);
CREATE INDEX IF NOT EXISTS invites_used_at_idx ON invites (used_at);

CREATE TABLE IF NOT EXISTS devices (
  id              uuid PRIMARY KEY,
  public_key_jwk  jsonb NOT NULL UNIQUE,
  name            text NOT NULL,
  platform        text NOT NULL,
  status          text NOT NULL CHECK (status IN ('active', 'revoked')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz
);

CREATE INDEX IF NOT EXISTS devices_status_idx ON devices (status);
CREATE INDEX IF NOT EXISTS devices_last_seen_at_idx ON devices (last_seen_at);

CREATE TABLE IF NOT EXISTS passkeys (
  id            uuid PRIMARY KEY,
  device_id     uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  credential_id text NOT NULL UNIQUE,
  public_key    bytea NOT NULL,
  counter       bigint NOT NULL DEFAULT 0,
  transports    text[] NOT NULL DEFAULT '{}',
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS passkeys_device_id_idx ON passkeys (device_id);

CREATE TABLE IF NOT EXISTS recovery_codes (
  id         uuid PRIMARY KEY,
  device_id  uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  code_hash  text NOT NULL,
  used_at    timestamptz
);

CREATE INDEX IF NOT EXISTS recovery_codes_device_id_idx ON recovery_codes (device_id);
CREATE INDEX IF NOT EXISTS recovery_codes_code_hash_idx ON recovery_codes (code_hash);

CREATE TABLE IF NOT EXISTS challenges (
  id         uuid PRIMARY KEY,
  device_id  uuid NOT NULL,
  challenge  text NOT NULL,
  expires_at timestamptz NOT NULL,
  used_at    timestamptz
);

CREATE INDEX IF NOT EXISTS challenges_device_id_idx ON challenges (device_id);
CREATE INDEX IF NOT EXISTS challenges_expires_at_idx ON challenges (expires_at);

CREATE TABLE IF NOT EXISTS sessions (
  id         uuid PRIMARY KEY,
  token_hash text NOT NULL UNIQUE,
  device_id  uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  stepup_at  timestamptz,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS sessions_device_id_idx ON sessions (device_id);
CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON sessions (expires_at);

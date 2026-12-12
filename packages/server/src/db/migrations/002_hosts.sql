-- 002_hosts.sql — hosts, host codes, bindings, ACME challenges.
-- Contract: docs/CONTRACTS.md §3. `hosts.ipv6` and `host_codes.source_ip` are `inet`.

CREATE TABLE IF NOT EXISTS hosts (
  id               uuid PRIMARY KEY,
  subdomain        text NOT NULL UNIQUE,
  fqdn             text NOT NULL,
  token_hash       text NOT NULL UNIQUE,
  ipv6             inet,
  port             int,
  last_seen_at     timestamptz,
  cert_not_before  timestamptz,
  cert_not_after   timestamptz,
  probe_status     jsonb,
  created_at       timestamptz NOT NULL DEFAULT now(),
  deleted_at       timestamptz
);

CREATE INDEX IF NOT EXISTS hosts_token_hash_idx ON hosts (token_hash);
CREATE INDEX IF NOT EXISTS hosts_deleted_at_idx ON hosts (deleted_at);
CREATE INDEX IF NOT EXISTS hosts_last_seen_at_idx ON hosts (last_seen_at);

CREATE TABLE IF NOT EXISTS host_codes (
  id               uuid PRIMARY KEY,
  code_hash        text NOT NULL UNIQUE,
  host_secret_hash text NOT NULL,
  host_name        text,
  status           text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'claimed')),
  device_id        uuid,
  host_id          uuid REFERENCES hosts (id) ON DELETE SET NULL,
  expires_at       timestamptz NOT NULL,
  source_ip        inet,
  created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS host_codes_device_id_idx ON host_codes (device_id);
CREATE INDEX IF NOT EXISTS host_codes_host_id_idx ON host_codes (host_id);
CREATE INDEX IF NOT EXISTS host_codes_expires_at_idx ON host_codes (expires_at);
CREATE INDEX IF NOT EXISTS host_codes_status_idx ON host_codes (status);

CREATE TABLE IF NOT EXISTS bindings (
  id         uuid PRIMARY KEY,
  device_id  uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  host_id    uuid NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
  bound_at   timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);

-- Only one live binding per (device_id, host_id) pair; revoked rows are kept.
CREATE UNIQUE INDEX IF NOT EXISTS bindings_device_host_active_uq
  ON bindings (device_id, host_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS bindings_device_id_idx ON bindings (device_id);
CREATE INDEX IF NOT EXISTS bindings_host_id_idx ON bindings (host_id);

CREATE TABLE IF NOT EXISTS acme_challenges (
  host_id    uuid NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
  value      text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (host_id, value)
);

CREATE INDEX IF NOT EXISTS acme_challenges_host_id_idx ON acme_challenges (host_id);

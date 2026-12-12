-- 003_audit.sql — append-only audit log.
-- Contract: docs/CONTRACTS.md §3. One row per audited action; `action` is one of
-- the 17 contract actions, `actor_kind` describes who performed it.

CREATE TABLE IF NOT EXISTS audit_log (
  id         bigserial PRIMARY KEY,
  actor_kind text NOT NULL,
  actor_id   uuid,
  host_id    uuid,
  action     text NOT NULL,
  detail     jsonb,
  source_ip  inet,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS audit_log_action_idx ON audit_log (action);
CREATE INDEX IF NOT EXISTS audit_log_actor_id_idx ON audit_log (actor_id);
CREATE INDEX IF NOT EXISTS audit_log_host_id_idx ON audit_log (host_id);
CREATE INDEX IF NOT EXISTS audit_log_created_at_idx ON audit_log (created_at);

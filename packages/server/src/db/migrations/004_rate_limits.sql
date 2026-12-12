-- 004_rate_limits.sql — durable rate-limit counters.
--
-- The domain layer also supports an in-memory limiter, but a table keeps limits
-- consistent across server instances. Rows are removed lazily by `reset_at`.

CREATE TABLE IF NOT EXISTS rate_limit_events (
  id         bigserial PRIMARY KEY,
  bucket     text NOT NULL,
  key        text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS rate_limit_events_bucket_key_idx
  ON rate_limit_events (bucket, key, created_at);
CREATE INDEX IF NOT EXISTS rate_limit_events_created_at_idx
  ON rate_limit_events (created_at);

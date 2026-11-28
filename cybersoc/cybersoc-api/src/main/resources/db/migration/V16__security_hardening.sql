-- Batch 8 (Phase 14/15): security hardening and multi-instance safety.
--
--   1. users.security_version: copied into every access token ("sv" claim). Any change that must end access at once
--      (roles, permissions of a held role, disable, password, sign-out, refresh-token theft) increments it, and the
--      API refuses tokens that carry an older value. Replaces "role changes take effect within 15 minutes".
--   2. scheduler_locks: time-bounded leases so each background job runs on one API instance at a time.
--   3. rate_limit_buckets: fixed-window counters shared by every API instance (login, password links, ingestion).
--   4. audit_logs becomes append-only in the database, not only by convention.
--   5. Trigram indexes for the free-text searches of the busiest queues.

-- ---------------------------------------------------------------------------
-- 1. Token security version
-- ---------------------------------------------------------------------------
ALTER TABLE users ADD COLUMN security_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE users ADD CONSTRAINT ck_users_security_version CHECK (security_version >= 0);

-- ---------------------------------------------------------------------------
-- 2. Scheduler leases (one row per job; see JobLocks)
-- ---------------------------------------------------------------------------
CREATE TABLE scheduler_locks (
    name          VARCHAR(80)  PRIMARY KEY,
    locked_until  TIMESTAMPTZ  NOT NULL,
    locked_at     TIMESTAMPTZ  NOT NULL,
    locked_by     VARCHAR(120) NOT NULL,
    last_finished_at TIMESTAMPTZ,
    last_outcome  VARCHAR(10),
    CONSTRAINT ck_scheduler_locks_outcome CHECK (last_outcome IS NULL OR last_outcome IN ('SUCCEEDED', 'FAILED'))
);

-- ---------------------------------------------------------------------------
-- 3. Shared rate-limit windows. UNLOGGED: counters are disposable (lost on a database crash, which only resets
--    the limits) and skipping the WAL keeps the per-request upsert cheap.
-- ---------------------------------------------------------------------------
CREATE UNLOGGED TABLE rate_limit_buckets (
    bucket_key    VARCHAR(160) PRIMARY KEY,
    window_start  TIMESTAMPTZ  NOT NULL,
    hits          INTEGER      NOT NULL CHECK (hits >= 0)
);
CREATE INDEX ix_rate_limit_buckets_window ON rate_limit_buckets (window_start);

-- ---------------------------------------------------------------------------
-- 4. Append-only audit log. The only permitted change is the ON DELETE SET NULL of actor_user_id (V2), so deleting a
--    user can never be blocked by, or silently rewrite, its audit history beyond dropping the reference.
-- ---------------------------------------------------------------------------
CREATE FUNCTION audit_logs_append_only() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    IF TG_OP = 'UPDATE'
       AND NEW.actor_user_id IS NULL AND OLD.actor_user_id IS NOT NULL
       AND (to_jsonb(NEW) - 'actor_user_id') = (to_jsonb(OLD) - 'actor_user_id') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit_logs is append-only (% refused)', TG_OP;
END
$fn$;
CREATE TRIGGER trg_audit_logs_append_only
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_append_only();
CREATE TRIGGER trg_audit_logs_no_truncate
    BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_append_only();

-- ---------------------------------------------------------------------------
-- 5. Search performance: ILIKE '%text%' on titles can use a trigram GIN index instead of scanning the tenant's rows.
--    pg_trgm is a trusted extension (PostgreSQL 13+): the database owner can create it, including on Amazon RDS.
-- ---------------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS pg_trgm;
-- Every branch of a search's OR needs an index, or PostgreSQL scans anyway: reference and title (trigram), and the
-- IP-prefix match on host(ip) (text_pattern_ops supports LIKE 'prefix%').
CREATE INDEX ix_alerts_title_trgm ON alerts USING gin (title gin_trgm_ops);
CREATE INDEX ix_alerts_reference_trgm ON alerts USING gin (reference gin_trgm_ops);
CREATE INDEX ix_alerts_source_host ON alerts (host(source_ip) text_pattern_ops);
CREATE INDEX ix_alerts_destination_host ON alerts (host(destination_ip) text_pattern_ops);
CREATE INDEX ix_incidents_title_trgm ON incidents USING gin (title gin_trgm_ops);
CREATE INDEX ix_incidents_reference_trgm ON incidents USING gin (reference gin_trgm_ops);
CREATE INDEX ix_investigations_title_trgm ON investigations USING gin (title gin_trgm_ops);
CREATE INDEX ix_investigations_reference_trgm ON investigations USING gin (reference gin_trgm_ops);

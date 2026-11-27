-- V9: Threat Hunting (Phase 8).
-- A hunt is a saved, hypothesis-driven query over telemetry. Each run keeps a snapshot of its results (telemetry is
-- purged after 30 days, the snapshot is the record). Findings become alerts (raised from an event) or investigations,
-- and a hunt that proves useful becomes a detection rule (hunt → rule, never the reverse).
-- Every child row references (tenant_id, hunt_id), so nothing can point into another tenant. V1–V8 are never edited.

CREATE SEQUENCE hunt_number_seq;

CREATE TABLE hunts (
    id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID         NOT NULL REFERENCES tenants (id),
    number       BIGINT       NOT NULL DEFAULT nextval('hunt_number_seq'),
    reference    VARCHAR(20)  GENERATED ALWAYS AS ('HNT-' || lpad(number::text, 6, '0')) STORED,
    title        VARCHAR(200) NOT NULL,
    hypothesis   TEXT,
    query        TEXT         NOT NULL,
    status       VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE',
    outcome      VARCHAR(20),
    conclusion   TEXT,
    owner_id     UUID,
    created_by   UUID         NOT NULL,
    last_run_at  TIMESTAMPTZ,
    concluded_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version      BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_hunts_number    UNIQUE (number),
    CONSTRAINT uq_hunts_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_hunts_owner   FOREIGN KEY (tenant_id, owner_id)   REFERENCES users (tenant_id, id),
    CONSTRAINT fk_hunts_creator FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_hunts_query   CHECK (length(query) BETWEEN 1 AND 4000),
    CONSTRAINT ck_hunts_status  CHECK (status IN ('ACTIVE', 'CONCLUDED')),
    CONSTRAINT ck_hunts_outcome CHECK (outcome IS NULL OR outcome IN ('THREAT_FOUND', 'NO_FINDINGS', 'INCONCLUSIVE')),
    -- A concluded hunt always has an outcome, a written conclusion and a date; an active one has none.
    CONSTRAINT ck_hunts_concluded CHECK (
        (status = 'CONCLUDED') = (concluded_at IS NOT NULL)
        AND (status = 'CONCLUDED') = (outcome IS NOT NULL)
        AND (status <> 'CONCLUDED' OR conclusion IS NOT NULL))
);
CREATE INDEX ix_hunts_tenant_status_updated ON hunts (tenant_id, status, updated_at DESC);

CREATE TABLE hunt_techniques (
    tenant_id    UUID       NOT NULL,
    hunt_id      UUID       NOT NULL,
    technique_id VARCHAR(9) NOT NULL REFERENCES attack_techniques (id),

    PRIMARY KEY (hunt_id, technique_id),
    CONSTRAINT fk_hunt_techniques_hunt FOREIGN KEY (tenant_id, hunt_id) REFERENCES hunts (tenant_id, id)
);
CREATE INDEX ix_hunt_techniques_technique ON hunt_techniques (technique_id);

-- ---------------------------------------------------------------------------
-- Runs: the query as it was run, the window, and a snapshot of at most 100 result rows
-- ---------------------------------------------------------------------------
CREATE TABLE hunt_runs (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID        NOT NULL,
    hunt_id     UUID        NOT NULL,
    query       TEXT        NOT NULL,
    from_at     TIMESTAMPTZ NOT NULL,
    to_at       TIMESTAMPTZ NOT NULL,
    match_count BIGINT      NOT NULL,
    aggregated  BOOLEAN     NOT NULL,
    truncated   BOOLEAN     NOT NULL,
    duration_ms INTEGER     NOT NULL,
    results     JSONB       NOT NULL DEFAULT '[]',
    run_by      UUID        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT fk_hunt_runs_hunt FOREIGN KEY (tenant_id, hunt_id) REFERENCES hunts (tenant_id, id),
    CONSTRAINT fk_hunt_runs_user FOREIGN KEY (tenant_id, run_by)  REFERENCES users (tenant_id, id),
    CONSTRAINT ck_hunt_runs_window  CHECK (from_at < to_at),
    CONSTRAINT ck_hunt_runs_results CHECK (jsonb_typeof(results) = 'array' AND jsonb_array_length(results) <= 100)
);
CREATE INDEX ix_hunt_runs_hunt_created ON hunt_runs (hunt_id, created_at DESC);
CREATE INDEX ix_hunt_runs_tenant_created ON hunt_runs (tenant_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Links: alerts (raised from a finding or linked), investigations, and rules promoted from the hunt
-- ---------------------------------------------------------------------------
CREATE TABLE hunt_alerts (
    tenant_id UUID        NOT NULL,
    hunt_id   UUID        NOT NULL,
    alert_id  UUID        NOT NULL,
    origin    VARCHAR(10) NOT NULL,
    event_id  UUID,                  -- the telemetry event the alert was raised from (events are purged later)
    linked_by UUID        NOT NULL,
    linked_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (hunt_id, alert_id),
    CONSTRAINT fk_hunt_alerts_hunt  FOREIGN KEY (tenant_id, hunt_id)   REFERENCES hunts (tenant_id, id),
    CONSTRAINT fk_hunt_alerts_alert FOREIGN KEY (tenant_id, alert_id)  REFERENCES alerts (tenant_id, id),
    CONSTRAINT fk_hunt_alerts_user  FOREIGN KEY (tenant_id, linked_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_hunt_alerts_origin CHECK (origin IN ('RAISED', 'LINKED')),
    CONSTRAINT ck_hunt_alerts_event  CHECK (origin = 'RAISED' OR event_id IS NULL)
);
CREATE INDEX ix_hunt_alerts_alert ON hunt_alerts (alert_id);

CREATE TABLE hunt_investigations (
    tenant_id        UUID        NOT NULL,
    hunt_id          UUID        NOT NULL,
    investigation_id UUID        NOT NULL,
    linked_by        UUID        NOT NULL,
    linked_at        TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (hunt_id, investigation_id),
    CONSTRAINT fk_hunt_investigations_hunt FOREIGN KEY (tenant_id, hunt_id) REFERENCES hunts (tenant_id, id),
    CONSTRAINT fk_hunt_investigations_investigation
        FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, id),
    CONSTRAINT fk_hunt_investigations_user FOREIGN KEY (tenant_id, linked_by) REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_hunt_investigations_investigation ON hunt_investigations (investigation_id);

CREATE TABLE hunt_rules (
    tenant_id  UUID        NOT NULL,
    hunt_id    UUID        NOT NULL,
    rule_id    UUID        NOT NULL,
    created_by UUID        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (hunt_id, rule_id),
    CONSTRAINT fk_hunt_rules_hunt FOREIGN KEY (tenant_id, hunt_id) REFERENCES hunts (tenant_id, id),
    CONSTRAINT fk_hunt_rules_rule FOREIGN KEY (tenant_id, rule_id) REFERENCES detection_rules (tenant_id, id),
    CONSTRAINT fk_hunt_rules_user FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_hunt_rules_rule ON hunt_rules (rule_id);

-- ---------------------------------------------------------------------------
-- Timeline (append-only)
-- ---------------------------------------------------------------------------
CREATE TABLE hunt_events (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID        NOT NULL,
    hunt_id       UUID        NOT NULL,
    event_type    VARCHAR(30) NOT NULL,
    actor_user_id UUID        NOT NULL,
    summary       TEXT        NOT NULL,
    details       JSONB,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT fk_hunt_events_hunt  FOREIGN KEY (tenant_id, hunt_id)       REFERENCES hunts (tenant_id, id),
    CONSTRAINT fk_hunt_events_actor FOREIGN KEY (tenant_id, actor_user_id) REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_hunt_events_hunt ON hunt_events (hunt_id, created_at DESC);

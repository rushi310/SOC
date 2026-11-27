-- V8: Detection Engineering (Phase 9).
-- A detection rule is a telemetry filter plus grouping, a threshold and a window. Its definition is versioned:
-- every change creates an immutable version; a deployed rule keeps running its deployed version until a newer one is
-- deployed. Test cases (synthetic events with an expected outcome) apply to every version, and a version can only be
-- deployed after a passing test run. Deployed rules are evaluated by the detection engine, which raises alerts.
-- Every child row references (tenant_id, rule_id), so nothing can point into another tenant. V1–V7 are never edited.

CREATE SEQUENCE detection_rule_number_seq;

CREATE TABLE detection_rules (
    id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID         NOT NULL REFERENCES tenants (id),
    number            BIGINT       NOT NULL DEFAULT nextval('detection_rule_number_seq'),
    reference         VARCHAR(20)  GENERATED ALWAYS AS ('DET-' || lpad(number::text, 6, '0')) STORED,
    name              VARCHAR(150) NOT NULL,
    description       TEXT,
    status            VARCHAR(20)  NOT NULL DEFAULT 'DRAFT',
    latest_version    INTEGER      NOT NULL DEFAULT 1,
    deployed_version  INTEGER,
    owner_id          UUID,
    created_by        UUID         NOT NULL,
    deployed_by       UUID,
    deployed_at       TIMESTAMPTZ,
    last_evaluated_at TIMESTAMPTZ,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version           BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_detection_rules_number    UNIQUE (number),
    CONSTRAINT uq_detection_rules_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_detection_rules_owner    FOREIGN KEY (tenant_id, owner_id)    REFERENCES users (tenant_id, id),
    CONSTRAINT fk_detection_rules_creator  FOREIGN KEY (tenant_id, created_by)  REFERENCES users (tenant_id, id),
    CONSTRAINT fk_detection_rules_deployer FOREIGN KEY (tenant_id, deployed_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_detection_rules_status CHECK (status IN ('DRAFT', 'ACTIVE', 'DISABLED', 'DEPRECATED')),
    -- A running or paused rule always has a deployed version; a draft has never been deployed.
    CONSTRAINT ck_detection_rules_deployed CHECK (
        (status NOT IN ('ACTIVE', 'DISABLED') OR (deployed_version IS NOT NULL AND deployed_at IS NOT NULL))
        AND (status <> 'DRAFT' OR deployed_version IS NULL)
        AND (deployed_version IS NULL OR deployed_version BETWEEN 1 AND latest_version))
);
CREATE UNIQUE INDEX uq_detection_rules_tenant_name ON detection_rules (tenant_id, lower(name));
CREATE INDEX ix_detection_rules_tenant_status ON detection_rules (tenant_id, status);
CREATE INDEX ix_detection_rules_active ON detection_rules (status) WHERE status = 'ACTIVE';

-- ---------------------------------------------------------------------------
-- Versions: immutable snapshots of the definition
-- ---------------------------------------------------------------------------
CREATE TABLE detection_rule_versions (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID        NOT NULL,
    rule_id        UUID        NOT NULL,
    version_no     INTEGER     NOT NULL,
    query          TEXT        NOT NULL,
    group_by       JSONB       NOT NULL DEFAULT '[]',
    threshold      INTEGER     NOT NULL DEFAULT 1,
    window_minutes INTEGER     NOT NULL DEFAULT 15,
    severity       VARCHAR(10) NOT NULL,
    change_note    TEXT,
    created_by     UUID        NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT uq_detection_rule_versions UNIQUE (rule_id, version_no),
    CONSTRAINT fk_detection_rule_versions_rule
        FOREIGN KEY (tenant_id, rule_id) REFERENCES detection_rules (tenant_id, id),
    CONSTRAINT fk_detection_rule_versions_author FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_detection_rule_versions_no        CHECK (version_no >= 1),
    CONSTRAINT ck_detection_rule_versions_query     CHECK (length(query) BETWEEN 1 AND 4000),
    CONSTRAINT ck_detection_rule_versions_group_by  CHECK (jsonb_typeof(group_by) = 'array' AND jsonb_array_length(group_by) <= 3),
    CONSTRAINT ck_detection_rule_versions_threshold CHECK (threshold BETWEEN 1 AND 10000),
    CONSTRAINT ck_detection_rule_versions_window    CHECK (window_minutes BETWEEN 1 AND 1440),
    CONSTRAINT ck_detection_rule_versions_severity  CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'))
);

-- Versions are append-only: the database refuses changes and deletes.
CREATE FUNCTION detection_rule_versions_immutable() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    RAISE EXCEPTION 'detection rule versions are immutable';
END
$fn$;
CREATE TRIGGER trg_detection_rule_versions_immutable
    BEFORE UPDATE OR DELETE ON detection_rule_versions
    FOR EACH ROW EXECUTE FUNCTION detection_rule_versions_immutable();

-- ---------------------------------------------------------------------------
-- ATT&CK mapping (per rule, not per version: changing it does not change what the rule detects)
-- ---------------------------------------------------------------------------
CREATE TABLE detection_rule_techniques (
    tenant_id    UUID       NOT NULL,
    rule_id      UUID       NOT NULL,
    technique_id VARCHAR(9) NOT NULL REFERENCES attack_techniques (id),

    PRIMARY KEY (rule_id, technique_id),
    CONSTRAINT fk_detection_rule_techniques_rule
        FOREIGN KEY (tenant_id, rule_id) REFERENCES detection_rules (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ix_detection_rule_techniques_technique ON detection_rule_techniques (technique_id);

-- ---------------------------------------------------------------------------
-- Test cases and test runs
-- ---------------------------------------------------------------------------
CREATE TABLE detection_rule_test_cases (
    id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID         NOT NULL,
    rule_id      UUID         NOT NULL,
    name         VARCHAR(150) NOT NULL,
    event        JSONB        NOT NULL,
    expect_match BOOLEAN      NOT NULL,
    created_by   UUID         NOT NULL,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT fk_detection_rule_test_cases_rule
        FOREIGN KEY (tenant_id, rule_id) REFERENCES detection_rules (tenant_id, id),
    CONSTRAINT fk_detection_rule_test_cases_author FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_detection_rule_test_cases_event CHECK (jsonb_typeof(event) = 'object')
);
CREATE INDEX ix_detection_rule_test_cases_rule ON detection_rule_test_cases (rule_id);

CREATE TABLE detection_rule_tests (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID        NOT NULL,
    rule_id          UUID        NOT NULL,
    version_no       INTEGER     NOT NULL,
    passed           BOOLEAN     NOT NULL,
    cases_total      INTEGER     NOT NULL,
    cases_passed     INTEGER     NOT NULL,
    case_results     JSONB       NOT NULL DEFAULT '[]',
    backtest_from    TIMESTAMPTZ NOT NULL,
    backtest_to      TIMESTAMPTZ NOT NULL,
    backtest_matches BIGINT      NOT NULL,
    backtest_alerts  INTEGER     NOT NULL,
    backtest_samples JSONB       NOT NULL DEFAULT '[]',
    run_by           UUID        NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT fk_detection_rule_tests_rule
        FOREIGN KEY (tenant_id, rule_id) REFERENCES detection_rules (tenant_id, id),
    CONSTRAINT fk_detection_rule_tests_version
        FOREIGN KEY (rule_id, version_no) REFERENCES detection_rule_versions (rule_id, version_no),
    CONSTRAINT fk_detection_rule_tests_user FOREIGN KEY (tenant_id, run_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_detection_rule_tests_cases CHECK (cases_passed BETWEEN 0 AND cases_total),
    -- A run only passes with at least one case, every case passing.
    CONSTRAINT ck_detection_rule_tests_passed CHECK (NOT passed OR (cases_total > 0 AND cases_passed = cases_total)),
    CONSTRAINT ck_detection_rule_tests_window CHECK (backtest_from < backtest_to)
);
CREATE INDEX ix_detection_rule_tests_rule_version ON detection_rule_tests (rule_id, version_no, created_at DESC);

-- ---------------------------------------------------------------------------
-- Alerts raised by the engine (de-duplication per rule and group within the rule's window)
-- ---------------------------------------------------------------------------
CREATE TABLE detection_alerts (
    tenant_id      UUID         NOT NULL,
    alert_id       UUID         PRIMARY KEY,
    rule_id        UUID         NOT NULL,
    version_no     INTEGER      NOT NULL,
    group_key      VARCHAR(500) NOT NULL,
    event_count    BIGINT       NOT NULL,
    window_start   TIMESTAMPTZ  NOT NULL,
    first_event_at TIMESTAMPTZ  NOT NULL,
    last_event_at  TIMESTAMPTZ  NOT NULL,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT fk_detection_alerts_alert FOREIGN KEY (tenant_id, alert_id) REFERENCES alerts (tenant_id, id),
    CONSTRAINT fk_detection_alerts_rule  FOREIGN KEY (tenant_id, rule_id)  REFERENCES detection_rules (tenant_id, id),
    CONSTRAINT fk_detection_alerts_version
        FOREIGN KEY (rule_id, version_no) REFERENCES detection_rule_versions (rule_id, version_no)
);
CREATE INDEX ix_detection_alerts_rule_group ON detection_alerts (rule_id, group_key, created_at DESC);
CREATE INDEX ix_detection_alerts_rule_created ON detection_alerts (rule_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Timeline (append-only); actor is NULL for the detection engine
-- ---------------------------------------------------------------------------
CREATE TABLE detection_rule_events (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID        NOT NULL,
    rule_id       UUID        NOT NULL,
    event_type    VARCHAR(30) NOT NULL,
    actor_user_id UUID,
    summary       TEXT        NOT NULL,
    details       JSONB,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT fk_detection_rule_events_rule
        FOREIGN KEY (tenant_id, rule_id) REFERENCES detection_rules (tenant_id, id),
    CONSTRAINT fk_detection_rule_events_actor FOREIGN KEY (tenant_id, actor_user_id) REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_detection_rule_events_rule ON detection_rule_events (rule_id, created_at DESC);

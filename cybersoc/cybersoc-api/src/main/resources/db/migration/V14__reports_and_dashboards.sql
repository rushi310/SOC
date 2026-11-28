-- V14: Reports and custom dashboards (Phase 13).
-- A report definition names a report type from the server's catalogue (alert summary, exposure posture ...), its
-- parameters and an optional schedule. Each generation stores an immutable snapshot of the result, which can be viewed
-- and exported (CSV, JSON) later. Dashboards are ordered lists of widgets that render report types live.
-- Reports only read data the person they run for may see: the type's permission is checked at every generation,
-- including scheduled ones (against the owner's current roles). V1–V13 are never edited.

CREATE SEQUENCE report_number_seq;

CREATE TABLE report_definitions (
    id            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID         NOT NULL REFERENCES tenants (id),
    number        BIGINT       NOT NULL DEFAULT nextval('report_number_seq'),
    reference     VARCHAR(20)  GENERATED ALWAYS AS ('RPT-' || lpad(number::text, 6, '0')) STORED,
    name          VARCHAR(150) NOT NULL,
    description   TEXT,
    report_type   VARCHAR(30)  NOT NULL,
    parameters    JSONB        NOT NULL DEFAULT '{}',
    schedule      VARCHAR(10)  NOT NULL DEFAULT 'NONE',
    schedule_hour SMALLINT     NOT NULL DEFAULT 6,
    schedule_day  SMALLINT,
    next_run_at   TIMESTAMPTZ,
    shared        BOOLEAN      NOT NULL DEFAULT FALSE,
    owner_id      UUID         NOT NULL,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version       BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_report_definitions_number    UNIQUE (number),
    CONSTRAINT uq_report_definitions_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_report_definitions_owner FOREIGN KEY (tenant_id, owner_id) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_report_definitions_type CHECK (report_type IN (
        'ALERT_SUMMARY', 'INCIDENT_SUMMARY', 'EXPOSURE_SUMMARY', 'ASSET_INVENTORY', 'SOC_PERFORMANCE', 'AUDIT_ACTIVITY')),
    CONSTRAINT ck_report_definitions_parameters CHECK (jsonb_typeof(parameters) = 'object'),
    CONSTRAINT ck_report_definitions_schedule CHECK (schedule IN ('NONE', 'DAILY', 'WEEKLY', 'MONTHLY')),
    CONSTRAINT ck_report_definitions_hour CHECK (schedule_hour BETWEEN 0 AND 23),
    -- Weekly: ISO day of week (1 = Monday); monthly: day 1–28, so every month has it.
    CONSTRAINT ck_report_definitions_day CHECK (
        (schedule = 'WEEKLY' AND schedule_day BETWEEN 1 AND 7)
        OR (schedule = 'MONTHLY' AND schedule_day BETWEEN 1 AND 28)
        OR (schedule IN ('NONE', 'DAILY') AND schedule_day IS NULL)),
    CONSTRAINT ck_report_definitions_next CHECK ((schedule = 'NONE') = (next_run_at IS NULL))
);
CREATE UNIQUE INDEX uq_report_definitions_name ON report_definitions (tenant_id, lower(name));
CREATE INDEX ix_report_definitions_due ON report_definitions (next_run_at) WHERE next_run_at IS NOT NULL;

CREATE SEQUENCE report_run_number_seq;

CREATE TABLE report_runs (
    id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID         NOT NULL,
    number       BIGINT       NOT NULL DEFAULT nextval('report_run_number_seq'),
    reference    VARCHAR(20)  GENERATED ALWAYS AS ('REP-' || lpad(number::text, 6, '0')) STORED,
    report_id    UUID         NOT NULL,
    report_name  VARCHAR(150) NOT NULL,
    report_type  VARCHAR(30)  NOT NULL,
    trigger_type VARCHAR(10)  NOT NULL,
    status       VARCHAR(10)  NOT NULL,
    period_from  TIMESTAMPTZ  NOT NULL,
    period_to    TIMESTAMPTZ  NOT NULL,
    parameters   JSONB        NOT NULL DEFAULT '{}',
    result       JSONB,
    row_count    INTEGER      NOT NULL DEFAULT 0,
    error        VARCHAR(500),
    generated_by UUID,                       -- NULL for scheduled runs (they run for the report's owner)
    generated_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    duration_ms  INTEGER      NOT NULL DEFAULT 0,

    CONSTRAINT uq_report_runs_number    UNIQUE (number),
    CONSTRAINT uq_report_runs_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_report_runs_report FOREIGN KEY (tenant_id, report_id) REFERENCES report_definitions (tenant_id, id)
        ON DELETE CASCADE,
    CONSTRAINT fk_report_runs_user FOREIGN KEY (tenant_id, generated_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_report_runs_trigger CHECK (trigger_type IN ('MANUAL', 'SCHEDULED')),
    CONSTRAINT ck_report_runs_status CHECK (status IN ('SUCCEEDED', 'FAILED')),
    CONSTRAINT ck_report_runs_outcome CHECK ((status = 'SUCCEEDED') = (result IS NOT NULL) AND (status = 'FAILED') = (error IS NOT NULL)),
    CONSTRAINT ck_report_runs_period CHECK (period_from < period_to),
    CONSTRAINT ck_report_runs_manual CHECK (trigger_type = 'SCHEDULED' OR generated_by IS NOT NULL)
);
CREATE INDEX ix_report_runs_report ON report_runs (report_id, generated_at DESC);

CREATE TABLE dashboards (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID         NOT NULL REFERENCES tenants (id),
    name        VARCHAR(120) NOT NULL,
    description VARCHAR(500),
    owner_id    UUID         NOT NULL,
    shared      BOOLEAN      NOT NULL DEFAULT FALSE,
    widgets     JSONB        NOT NULL DEFAULT '[]',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version     BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_dashboards_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_dashboards_owner FOREIGN KEY (tenant_id, owner_id) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_dashboards_widgets CHECK (jsonb_typeof(widgets) = 'array' AND jsonb_array_length(widgets) <= 12)
);
CREATE UNIQUE INDEX uq_dashboards_name ON dashboards (tenant_id, owner_id, lower(name));

INSERT INTO permissions (code, description) VALUES
    ('reports.read',   'View and generate reports and dashboards (only report types whose data the user may read)'),
    ('reports.manage', 'Create, edit, schedule and delete reports and dashboards');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('PLATFORM_OWNER', 'reports.read'), ('PLATFORM_OWNER', 'reports.manage'),
    ('SOC_MANAGER', 'reports.read'), ('SOC_MANAGER', 'reports.manage'),
    ('TIER1_ANALYST', 'reports.read'),
    ('TIER2_RESPONDER', 'reports.read'),
    ('THREAT_HUNTER', 'reports.read'),
    ('DETECTION_ENGINEER', 'reports.read'),
    ('THREAT_INTEL_ANALYST', 'reports.read'),
    ('AUDITOR', 'reports.read')
) AS m (role_code, permission_code)
JOIN roles r       ON r.code = m.role_code
JOIN permissions p ON p.code = m.permission_code;

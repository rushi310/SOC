-- V11: Automation and playbooks (Phase 10).
-- A playbook is an ordered list of steps: connector ACTIONs (through the integration framework, all SIMULATED),
-- APPROVAL gates (four-eyes) and NOTIFY steps (simulated). It runs manually or automatically for new alerts that match
-- its trigger. Each run keeps a snapshot of the steps it ran, the state of every step and every attempt (retries with
-- backoff, failure handling), so the history shows exactly what happened. V1–V10 are never edited.

CREATE SEQUENCE playbook_number_seq;

CREATE TABLE playbooks (
    id                 UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          UUID         NOT NULL REFERENCES tenants (id),
    number             BIGINT       NOT NULL DEFAULT nextval('playbook_number_seq'),
    reference          VARCHAR(20)  GENERATED ALWAYS AS ('PBK-' || lpad(number::text, 6, '0')) STORED,
    name               VARCHAR(150) NOT NULL,
    description        TEXT,
    status             VARCHAR(20)  NOT NULL DEFAULT 'DRAFT',
    trigger_type       VARCHAR(20)  NOT NULL DEFAULT 'MANUAL',
    trigger_conditions JSONB        NOT NULL DEFAULT '{}',
    steps              JSONB        NOT NULL DEFAULT '[]',
    max_runs_per_hour  INTEGER      NOT NULL DEFAULT 10,
    created_by         UUID         NOT NULL,
    created_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version            BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_playbooks_number    UNIQUE (number),
    CONSTRAINT uq_playbooks_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_playbooks_creator FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_playbooks_status  CHECK (status IN ('DRAFT', 'ACTIVE', 'DISABLED')),
    CONSTRAINT ck_playbooks_trigger CHECK (trigger_type IN ('MANUAL', 'ALERT')),
    CONSTRAINT ck_playbooks_conditions CHECK (jsonb_typeof(trigger_conditions) = 'object'),
    CONSTRAINT ck_playbooks_steps CHECK (jsonb_typeof(steps) = 'array' AND jsonb_array_length(steps) <= 20),
    -- An active playbook always has at least one step.
    CONSTRAINT ck_playbooks_active_steps CHECK (status <> 'ACTIVE' OR jsonb_array_length(steps) > 0),
    CONSTRAINT ck_playbooks_rate CHECK (max_runs_per_hour BETWEEN 1 AND 100)
);
CREATE UNIQUE INDEX uq_playbooks_tenant_name ON playbooks (tenant_id, lower(name));
CREATE INDEX ix_playbooks_active_alert ON playbooks (tenant_id) WHERE status = 'ACTIVE' AND trigger_type = 'ALERT';

-- ---------------------------------------------------------------------------
-- Runs
-- ---------------------------------------------------------------------------
CREATE SEQUENCE playbook_run_number_seq;

CREATE TABLE playbook_runs (
    id            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID         NOT NULL,
    number        BIGINT       NOT NULL DEFAULT nextval('playbook_run_number_seq'),
    reference     VARCHAR(20)  GENERATED ALWAYS AS ('RUN-' || lpad(number::text, 6, '0')) STORED,
    playbook_id   UUID         NOT NULL,
    playbook_name VARCHAR(150) NOT NULL,
    trigger_type  VARCHAR(20)  NOT NULL,
    alert_id      UUID,
    status        VARCHAR(20)  NOT NULL DEFAULT 'RUNNING',
    context       JSONB        NOT NULL DEFAULT '{}',
    steps         JSONB        NOT NULL,
    started_by    UUID,                          -- NULL for automatic runs
    started_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    finished_at   TIMESTAMPTZ,
    error         TEXT,
    version       BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_playbook_runs_number    UNIQUE (number),
    CONSTRAINT uq_playbook_runs_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_playbook_runs_playbook FOREIGN KEY (tenant_id, playbook_id) REFERENCES playbooks (tenant_id, id),
    CONSTRAINT fk_playbook_runs_alert    FOREIGN KEY (tenant_id, alert_id)    REFERENCES alerts (tenant_id, id),
    CONSTRAINT fk_playbook_runs_user     FOREIGN KEY (tenant_id, started_by)  REFERENCES users (tenant_id, id),
    CONSTRAINT ck_playbook_runs_trigger CHECK (trigger_type IN ('MANUAL', 'ALERT')),
    CONSTRAINT ck_playbook_runs_status CHECK (status IN (
        'RUNNING', 'WAITING_APPROVAL', 'RETRY_WAIT', 'SUCCEEDED', 'FAILED', 'REJECTED', 'CANCELLED')),
    CONSTRAINT ck_playbook_runs_finished CHECK (
        (status IN ('SUCCEEDED', 'FAILED', 'REJECTED', 'CANCELLED')) = (finished_at IS NOT NULL)),
    CONSTRAINT ck_playbook_runs_automatic CHECK (trigger_type = 'MANUAL' OR (started_by IS NULL AND alert_id IS NOT NULL))
);
CREATE INDEX ix_playbook_runs_playbook ON playbook_runs (playbook_id, started_at DESC);
CREATE INDEX ix_playbook_runs_tenant_started ON playbook_runs (tenant_id, started_at DESC);
CREATE INDEX ix_playbook_runs_alert ON playbook_runs (alert_id) WHERE alert_id IS NOT NULL;

CREATE TABLE playbook_run_steps (
    id            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID         NOT NULL,
    run_id        UUID         NOT NULL,
    step_index    INTEGER      NOT NULL,
    step_key      VARCHAR(40)  NOT NULL,
    name          VARCHAR(150) NOT NULL,
    step_type     VARCHAR(20)  NOT NULL,
    status        VARCHAR(20)  NOT NULL DEFAULT 'PENDING',
    attempts      INTEGER      NOT NULL DEFAULT 0,
    max_attempts  INTEGER      NOT NULL DEFAULT 1,
    next_attempt_at TIMESTAMPTZ,
    output        JSONB,
    error         TEXT,
    decided_by    UUID,
    decision_note TEXT,
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ,
    version       BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_playbook_run_steps UNIQUE (run_id, step_index),
    CONSTRAINT uq_playbook_run_steps_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_playbook_run_steps_run FOREIGN KEY (tenant_id, run_id) REFERENCES playbook_runs (tenant_id, id),
    CONSTRAINT fk_playbook_run_steps_decider FOREIGN KEY (tenant_id, decided_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_playbook_run_steps_type CHECK (step_type IN ('ACTION', 'APPROVAL', 'NOTIFY')),
    CONSTRAINT ck_playbook_run_steps_status CHECK (status IN (
        'PENDING', 'WAITING_APPROVAL', 'RETRY_WAIT', 'SUCCEEDED', 'FAILED', 'SKIPPED', 'REJECTED', 'CANCELLED')),
    CONSTRAINT ck_playbook_run_steps_attempts CHECK (max_attempts BETWEEN 1 AND 5 AND attempts BETWEEN 0 AND max_attempts),
    CONSTRAINT ck_playbook_run_steps_retry CHECK ((status = 'RETRY_WAIT') = (next_attempt_at IS NOT NULL)),
    -- Approval decisions are recorded with their decider.
    CONSTRAINT ck_playbook_run_steps_decision CHECK (step_type = 'APPROVAL' OR decided_by IS NULL)
);
CREATE INDEX ix_playbook_run_steps_due ON playbook_run_steps (next_attempt_at) WHERE status = 'RETRY_WAIT';

-- Every attempt of every step: the execution history, including the failures that were retried.
CREATE TABLE playbook_step_attempts (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID         NOT NULL,
    run_step_id UUID         NOT NULL,
    attempt_no  INTEGER      NOT NULL,
    success     BOOLEAN      NOT NULL,
    retryable   BOOLEAN      NOT NULL,
    message     VARCHAR(1000) NOT NULL,
    simulated   BOOLEAN      NOT NULL DEFAULT TRUE,
    started_at  TIMESTAMPTZ  NOT NULL,
    finished_at TIMESTAMPTZ  NOT NULL,

    CONSTRAINT uq_playbook_step_attempts UNIQUE (run_step_id, attempt_no),
    CONSTRAINT fk_playbook_step_attempts_step
        FOREIGN KEY (tenant_id, run_step_id) REFERENCES playbook_run_steps (tenant_id, id),
    CONSTRAINT ck_playbook_step_attempts_time CHECK (started_at <= finished_at)
);

-- ---------------------------------------------------------------------------
-- Permissions
--   playbooks.read     view playbooks and runs
--   playbooks.manage   create, edit, activate and disable playbooks
--   playbooks.run      start, cancel and retry runs
--   playbooks.approve  approve or reject approval steps (V2; never the person who started the run)
-- ---------------------------------------------------------------------------
INSERT INTO permissions (code, description) VALUES
    ('playbooks.read',   'View response playbooks and their runs'),
    ('playbooks.manage', 'Create, edit, activate and disable response playbooks'),
    ('playbooks.run',    'Start, cancel and retry playbook runs');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('PLATFORM_OWNER', 'playbooks.read'), ('PLATFORM_OWNER', 'playbooks.manage'), ('PLATFORM_OWNER', 'playbooks.run'),
    ('SOC_MANAGER', 'playbooks.read'), ('SOC_MANAGER', 'playbooks.manage'), ('SOC_MANAGER', 'playbooks.run'),
    ('TIER1_ANALYST', 'playbooks.read'),
    ('TIER2_RESPONDER', 'playbooks.read'), ('TIER2_RESPONDER', 'playbooks.run'),
    ('THREAT_HUNTER', 'playbooks.read'),
    ('AUDITOR', 'playbooks.read')
) AS m (role_code, permission_code)
JOIN roles r       ON r.code = m.role_code
JOIN permissions p ON p.code = m.permission_code;

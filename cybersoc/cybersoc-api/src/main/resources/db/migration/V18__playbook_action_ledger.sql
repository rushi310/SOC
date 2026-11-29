-- Phase 19: playbook execution outside database transactions (additive: no existing table, row or constraint changes).
-- See documentation/PLAYBOOK_EXECUTION.md.

-- ---------------------------------------------------------------------------
-- Runs the isolated executor is responsible for: who is acting, when to continue, and which worker holds the run.
-- A run without a row here belongs to the legacy executor.
-- ---------------------------------------------------------------------------
CREATE TABLE playbook_run_work (
    run_id        UUID         PRIMARY KEY,
    tenant_id     UUID         NOT NULL,
    initiated_by  UUID,                      -- who started or last retried the run; NULL for automatic runs
    actor_user_id UUID,                      -- on whose behalf the next steps run; NULL for automation
    actor_email   VARCHAR(254),
    due_at        TIMESTAMPTZ  NOT NULL,
    progress_at   TIMESTAMPTZ  NOT NULL,
    failures      INTEGER      NOT NULL DEFAULT 0 CHECK (failures >= 0),
    lease_token   UUID,
    lease_until   TIMESTAMPTZ,
    CONSTRAINT fk_playbook_run_work_run FOREIGN KEY (tenant_id, run_id) REFERENCES playbook_runs (tenant_id, id),
    CONSTRAINT fk_playbook_run_work_initiator FOREIGN KEY (tenant_id, initiated_by) REFERENCES users (tenant_id, id),
    CONSTRAINT fk_playbook_run_work_actor FOREIGN KEY (tenant_id, actor_user_id) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_playbook_run_work_lease CHECK ((lease_token IS NULL) = (lease_until IS NULL))
);
CREATE INDEX ix_playbook_run_work_due ON playbook_run_work (due_at);

-- ---------------------------------------------------------------------------
-- The action ledger: one row per attempt to change something outside, written and committed BEFORE the attempt.
--   CLAIMED    the attempt may be running, or its worker died: nobody else may try
--   SUCCEEDED  the connector confirmed success
--   FAILED     the connector confirmed that nothing was executed
--   UNKNOWN    nobody knows; never treated as success
-- ---------------------------------------------------------------------------
CREATE TABLE playbook_action_executions (
    id               UUID         PRIMARY KEY,
    tenant_id        UUID         NOT NULL,
    run_id           UUID         NOT NULL,
    run_step_id      UUID         NOT NULL,
    attempt_no       INTEGER      NOT NULL,
    generation       INTEGER      NOT NULL CHECK (generation > 0),
    integration_id   UUID         NOT NULL,
    action           VARCHAR(80)  NOT NULL,
    safety           VARCHAR(10)  NOT NULL,
    idempotency_key  VARCHAR(200) NOT NULL,
    honours_keys     BOOLEAN      NOT NULL,
    params_hash      CHAR(64)     NOT NULL,
    status           VARCHAR(10)  NOT NULL DEFAULT 'CLAIMED',
    claim_token      UUID         NOT NULL,
    claimed_by       VARCHAR(120) NOT NULL,
    claimed_at       TIMESTAMPTZ  NOT NULL,
    deadline_at      TIMESTAMPTZ  NOT NULL,
    finished_at      TIMESTAMPTZ,
    message          VARCHAR(1000),
    actor_user_id    UUID,
    actor_email      VARCHAR(254),
    -- What became of an UNKNOWN outcome.
    resolution       VARCHAR(20),
    resolved_by      UUID,
    resolved_at      TIMESTAMPTZ,
    resolution_note  VARCHAR(1000),

    CONSTRAINT uq_playbook_action_executions_attempt UNIQUE (run_step_id, attempt_no),
    CONSTRAINT fk_playbook_action_executions_run FOREIGN KEY (tenant_id, run_id) REFERENCES playbook_runs (tenant_id, id),
    CONSTRAINT fk_playbook_action_executions_step FOREIGN KEY (tenant_id, run_step_id) REFERENCES playbook_run_steps (tenant_id, id),
    CONSTRAINT fk_playbook_action_executions_actor FOREIGN KEY (tenant_id, actor_user_id) REFERENCES users (tenant_id, id),
    CONSTRAINT fk_playbook_action_executions_resolver FOREIGN KEY (tenant_id, resolved_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_playbook_action_executions_safety CHECK (safety IN ('READ_ONLY', 'SET_STATE', 'ONE_SHOT')),
    CONSTRAINT ck_playbook_action_executions_status CHECK (status IN ('CLAIMED', 'SUCCEEDED', 'FAILED', 'UNKNOWN')),
    CONSTRAINT ck_playbook_action_executions_finished CHECK ((status = 'CLAIMED') = (finished_at IS NULL)),
    CONSTRAINT ck_playbook_action_executions_resolution CHECK (
        (resolution IS NULL AND resolved_at IS NULL)
        OR (status = 'UNKNOWN' AND resolved_at IS NOT NULL
            AND resolution IN ('RETRIED', 'RETRY_APPROVED', 'CONFIRMED_EXECUTED', 'REJECTED', 'CANCELLED', 'LATE_RESULT', 'FAILED')))
);
-- At most one attempt of a step may be running, and a step can succeed only once per generation.
CREATE UNIQUE INDEX uq_playbook_action_executions_open ON playbook_action_executions (run_step_id) WHERE status = 'CLAIMED';
CREATE UNIQUE INDEX uq_playbook_action_executions_success ON playbook_action_executions (run_step_id, generation) WHERE status = 'SUCCEEDED';
CREATE INDEX ix_playbook_action_executions_deadline ON playbook_action_executions (deadline_at) WHERE status = 'CLAIMED';
CREATE INDEX ix_playbook_action_executions_run ON playbook_action_executions (run_id);

-- ---------------------------------------------------------------------------
-- Emergency stop per organisation
-- ---------------------------------------------------------------------------
CREATE TABLE playbook_automation_stops (
    tenant_id   UUID         PRIMARY KEY REFERENCES tenants (id),
    stopped     BOOLEAN      NOT NULL,
    reason      VARCHAR(500),
    changed_by  UUID         NOT NULL,
    changed_at  TIMESTAMPTZ  NOT NULL,
    CONSTRAINT fk_playbook_automation_stops_user FOREIGN KEY (tenant_id, changed_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_playbook_automation_stops_reason CHECK (NOT stopped OR reason IS NOT NULL)
);

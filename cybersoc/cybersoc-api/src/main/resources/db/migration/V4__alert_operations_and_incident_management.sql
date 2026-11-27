-- V4: Alert Operations (Phase 4) and Incident Management (Phase 5).
-- Extends the V3 core tables and adds history, tasks, evidence, timeline and containment.
-- V1–V3 are never edited; existing rows are backfilled so every new constraint holds.

-- ---------------------------------------------------------------------------
-- Tenant-consistent composite keys: child rows reference (tenant_id, id) so the database rejects
-- a link to a parent in another tenant, as a second line of defence behind the service checks.
-- ---------------------------------------------------------------------------
ALTER TABLE users     ADD CONSTRAINT uq_users_tenant_id     UNIQUE (tenant_id, id);
ALTER TABLE alerts    ADD CONSTRAINT uq_alerts_tenant_id    UNIQUE (tenant_id, id);
ALTER TABLE incidents ADD CONSTRAINT uq_incidents_tenant_id UNIQUE (tenant_id, id);

-- ---------------------------------------------------------------------------
-- Incidents: classification, ownership, resolution
-- ---------------------------------------------------------------------------
ALTER TABLE incidents
    ADD COLUMN category           VARCHAR(30) NOT NULL DEFAULT 'UNCLASSIFIED',
    ADD COLUMN created_by         UUID,
    ADD COLUMN resolution_summary TEXT,
    ADD COLUMN closed_at          TIMESTAMPTZ,
    ADD CONSTRAINT fk_incidents_created_by FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    ADD CONSTRAINT ck_incidents_category CHECK (category IN (
        'MALWARE', 'PHISHING', 'UNAUTHORIZED_ACCESS', 'DATA_EXFILTRATION', 'DENIAL_OF_SERVICE',
        'INSIDER_THREAT', 'POLICY_VIOLATION', 'OTHER', 'UNCLASSIFIED'));

UPDATE incidents
   SET closed_at = resolved_at,
       resolution_summary = 'Closed before resolution summaries were recorded (backfilled by V4).'
 WHERE status = 'CLOSED';

ALTER TABLE incidents
    ADD CONSTRAINT ck_incidents_closed CHECK (
        (status = 'CLOSED') = (closed_at IS NOT NULL)
        AND (status <> 'CLOSED' OR resolution_summary IS NOT NULL));

CREATE INDEX ix_incidents_tenant_status_created ON incidents (tenant_id, status, created_at DESC);

-- ---------------------------------------------------------------------------
-- Alerts: disposition, resolution, incident link
-- ---------------------------------------------------------------------------
ALTER TABLE alerts
    ADD COLUMN disposition     VARCHAR(20),
    ADD COLUMN resolution_note TEXT,
    ADD COLUMN incident_id     UUID,
    ADD CONSTRAINT fk_alerts_incident FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id),
    ADD CONSTRAINT ck_alerts_disposition CHECK (disposition IS NULL OR disposition IN (
        'TRUE_POSITIVE', 'BENIGN_POSITIVE', 'FALSE_POSITIVE', 'DUPLICATE', 'UNDETERMINED'));

UPDATE alerts
   SET disposition = 'UNDETERMINED',
       resolution_note = 'Closed before dispositions were recorded (backfilled by V4).'
 WHERE status = 'CLOSED';

ALTER TABLE alerts
    ADD CONSTRAINT ck_alerts_disposition_closed CHECK ((status = 'CLOSED') = (disposition IS NOT NULL));

CREATE INDEX ix_alerts_tenant_status_detected ON alerts (tenant_id, status, detected_at DESC);
CREATE INDEX ix_alerts_incident               ON alerts (incident_id) WHERE incident_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Alert history (append-only)
-- ---------------------------------------------------------------------------
CREATE TABLE alert_events (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID        NOT NULL,
    alert_id      UUID        NOT NULL,
    event_type    VARCHAR(30) NOT NULL,
    actor_user_id UUID,
    from_value    VARCHAR(100),
    to_value      VARCHAR(100),
    note          TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT fk_alert_events_alert FOREIGN KEY (tenant_id, alert_id) REFERENCES alerts (tenant_id, id),
    CONSTRAINT fk_alert_events_actor FOREIGN KEY (tenant_id, actor_user_id) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_alert_events_type CHECK (event_type IN (
        'STATUS_CHANGED', 'ASSIGNED', 'UNASSIGNED', 'COMMENT', 'LINKED_TO_INCIDENT', 'UNLINKED_FROM_INCIDENT'))
);
CREATE INDEX ix_alert_events_alert ON alert_events (alert_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Incident tasks
-- ---------------------------------------------------------------------------
CREATE TABLE incident_tasks (
    id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID         NOT NULL,
    incident_id  UUID         NOT NULL,
    title        VARCHAR(200) NOT NULL,
    description  TEXT,
    status       VARCHAR(20)  NOT NULL DEFAULT 'OPEN',
    assignee_id  UUID,
    due_at       TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_by   UUID         NOT NULL,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version      BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT fk_incident_tasks_incident FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id),
    CONSTRAINT fk_incident_tasks_assignee FOREIGN KEY (tenant_id, assignee_id) REFERENCES users (tenant_id, id),
    CONSTRAINT fk_incident_tasks_creator  FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_incident_tasks_status CHECK (status IN ('OPEN', 'IN_PROGRESS', 'DONE', 'CANCELLED')),
    CONSTRAINT ck_incident_tasks_completed CHECK ((status = 'DONE') = (completed_at IS NOT NULL))
);
CREATE INDEX ix_incident_tasks_incident ON incident_tasks (incident_id, created_at);

-- ---------------------------------------------------------------------------
-- Incident evidence (typed references and indicators; binary uploads come with object storage later)
-- ---------------------------------------------------------------------------
CREATE TABLE incident_evidence (
    id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID         NOT NULL,
    incident_id  UUID         NOT NULL,
    kind         VARCHAR(20)  NOT NULL,
    label        VARCHAR(200) NOT NULL,
    value        TEXT         NOT NULL,
    sha256       VARCHAR(64),
    collected_by UUID         NOT NULL,
    collected_at TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT fk_incident_evidence_incident FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id),
    CONSTRAINT fk_incident_evidence_collector FOREIGN KEY (tenant_id, collected_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_incident_evidence_kind CHECK (kind IN (
        'IP_ADDRESS', 'DOMAIN', 'URL', 'FILE_HASH', 'EMAIL', 'LOG_EXCERPT', 'FILE_REFERENCE', 'OTHER')),
    CONSTRAINT ck_incident_evidence_sha256 CHECK (sha256 IS NULL OR sha256 ~ '^[0-9a-f]{64}$')
);
CREATE INDEX ix_incident_evidence_incident ON incident_evidence (incident_id, collected_at);

-- ---------------------------------------------------------------------------
-- Containment actions (approval-controlled)
-- ---------------------------------------------------------------------------
CREATE TABLE containment_actions (
    id               UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID         NOT NULL,
    incident_id      UUID         NOT NULL,
    action_type      VARCHAR(30)  NOT NULL,
    target           VARCHAR(255) NOT NULL,
    reason           TEXT         NOT NULL,
    status           VARCHAR(20)  NOT NULL DEFAULT 'PENDING_APPROVAL',
    requested_by     UUID         NOT NULL,
    requested_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    decided_by       UUID,
    decided_at       TIMESTAMPTZ,
    decision_note    TEXT,
    executed_by      UUID,
    executed_at      TIMESTAMPTZ,
    execution_result TEXT,
    simulated        BOOLEAN      NOT NULL DEFAULT TRUE,
    version          BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT fk_containment_incident  FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id),
    CONSTRAINT fk_containment_requester FOREIGN KEY (tenant_id, requested_by) REFERENCES users (tenant_id, id),
    CONSTRAINT fk_containment_decider   FOREIGN KEY (tenant_id, decided_by) REFERENCES users (tenant_id, id),
    CONSTRAINT fk_containment_executor  FOREIGN KEY (tenant_id, executed_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_containment_type CHECK (action_type IN (
        'ISOLATE_HOST', 'DISABLE_ACCOUNT', 'RESET_CREDENTIALS', 'BLOCK_IP', 'BLOCK_DOMAIN', 'QUARANTINE_FILE')),
    CONSTRAINT ck_containment_status CHECK (status IN (
        'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'EXECUTED', 'CANCELLED')),
    -- Four-eyes principle: nobody approves their own request.
    CONSTRAINT ck_containment_four_eyes CHECK (decided_by IS NULL OR decided_by <> requested_by),
    CONSTRAINT ck_containment_decided CHECK (
        (status IN ('APPROVED', 'REJECTED', 'EXECUTED') AND decided_by IS NOT NULL AND decided_at IS NOT NULL)
        OR (status = 'PENDING_APPROVAL' AND decided_by IS NULL AND decided_at IS NULL)
        OR status = 'CANCELLED'),
    CONSTRAINT ck_containment_executed CHECK ((status = 'EXECUTED') = (executed_at IS NOT NULL))
);
CREATE INDEX ix_containment_incident ON containment_actions (incident_id, requested_at);

-- ---------------------------------------------------------------------------
-- Incident timeline (append-only)
-- ---------------------------------------------------------------------------
CREATE TABLE incident_events (
    id            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID         NOT NULL,
    incident_id   UUID         NOT NULL,
    event_type    VARCHAR(40)  NOT NULL,
    actor_user_id UUID,
    summary       VARCHAR(500) NOT NULL,
    details       JSONB,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT fk_incident_events_incident FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id),
    CONSTRAINT fk_incident_events_actor FOREIGN KEY (tenant_id, actor_user_id) REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_incident_events_incident ON incident_events (incident_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- New permission: approving containment (four-eyes). Managers and owners only.
-- ---------------------------------------------------------------------------
INSERT INTO permissions (code, description) VALUES
    ('containment.approve', 'Approve or reject containment actions requested by responders');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
  FROM roles r JOIN permissions p ON p.code = 'containment.approve'
 WHERE r.code IN ('PLATFORM_OWNER', 'SOC_MANAGER');

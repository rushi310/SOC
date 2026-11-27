-- V5: Investigation Workspace (Phase 6).
-- An investigation is an analytical case: a question ("is this host compromised?"), the alerts and incidents it
-- draws on, the observables found, how they relate, evidence, notes and a verdict. V1–V4 are never edited.
-- Every child row references (tenant_id, investigation_id), so a row can never point into another tenant.

CREATE SEQUENCE investigation_number_seq;

CREATE TABLE investigations (
    id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID         NOT NULL REFERENCES tenants (id),
    number       BIGINT       NOT NULL DEFAULT nextval('investigation_number_seq'),
    reference    VARCHAR(20)  GENERATED ALWAYS AS ('INV-' || lpad(number::text, 6, '0')) STORED,
    title        VARCHAR(200) NOT NULL,
    hypothesis   TEXT,
    status       VARCHAR(20)  NOT NULL DEFAULT 'OPEN',
    priority     VARCHAR(10)  NOT NULL,
    verdict      VARCHAR(20),
    conclusion   TEXT,
    owner_id     UUID,
    created_by   UUID         NOT NULL,
    concluded_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version      BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_investigations_number    UNIQUE (number),
    CONSTRAINT uq_investigations_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_investigations_owner   FOREIGN KEY (tenant_id, owner_id)   REFERENCES users (tenant_id, id),
    CONSTRAINT fk_investigations_creator FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_investigations_status   CHECK (status IN ('OPEN', 'ACTIVE', 'ON_HOLD', 'CONCLUDED')),
    CONSTRAINT ck_investigations_priority CHECK (priority IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT ck_investigations_verdict  CHECK (verdict IS NULL OR verdict IN (
        'MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'INCONCLUSIVE')),
    -- A concluded investigation always has a verdict, a written conclusion and a date; an open one has none.
    CONSTRAINT ck_investigations_concluded CHECK (
        (status = 'CONCLUDED') = (concluded_at IS NOT NULL)
        AND (status = 'CONCLUDED') = (verdict IS NOT NULL)
        AND (status <> 'CONCLUDED' OR conclusion IS NOT NULL))
);
CREATE INDEX ix_investigations_tenant_status_created ON investigations (tenant_id, status, created_at DESC);
CREATE INDEX ix_investigations_open_owner ON investigations (owner_id) WHERE status <> 'CONCLUDED';

-- ---------------------------------------------------------------------------
-- Links to alerts and incidents (many-to-many; an alert can inform several investigations)
-- ---------------------------------------------------------------------------
CREATE TABLE investigation_alerts (
    tenant_id        UUID        NOT NULL,
    investigation_id UUID        NOT NULL,
    alert_id         UUID        NOT NULL,
    linked_by        UUID        NOT NULL,
    linked_at        TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (investigation_id, alert_id),
    CONSTRAINT fk_investigation_alerts_investigation
        FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, id),
    CONSTRAINT fk_investigation_alerts_alert FOREIGN KEY (tenant_id, alert_id) REFERENCES alerts (tenant_id, id),
    CONSTRAINT fk_investigation_alerts_user  FOREIGN KEY (tenant_id, linked_by) REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_investigation_alerts_alert ON investigation_alerts (alert_id);

CREATE TABLE investigation_incidents (
    tenant_id        UUID        NOT NULL,
    investigation_id UUID        NOT NULL,
    incident_id      UUID        NOT NULL,
    linked_by        UUID        NOT NULL,
    linked_at        TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (investigation_id, incident_id),
    CONSTRAINT fk_investigation_incidents_investigation
        FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, id),
    CONSTRAINT fk_investigation_incidents_incident
        FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id),
    CONSTRAINT fk_investigation_incidents_user FOREIGN KEY (tenant_id, linked_by) REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_investigation_incidents_incident ON investigation_incidents (incident_id);

-- ---------------------------------------------------------------------------
-- Observables: the entities seen during the investigation (normalised values, unique per investigation)
-- ---------------------------------------------------------------------------
CREATE TABLE investigation_observables (
    id               UUID          PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID          NOT NULL,
    investigation_id UUID          NOT NULL,
    type             VARCHAR(20)   NOT NULL,
    value            VARCHAR(2048) NOT NULL,
    note             VARCHAR(1000),
    added_by         UUID          NOT NULL,
    added_at         TIMESTAMPTZ   NOT NULL DEFAULT now(),

    CONSTRAINT uq_investigation_observables_value UNIQUE (investigation_id, type, value),
    -- Lets relationships require both ends to belong to the same investigation.
    CONSTRAINT uq_investigation_observables_scope UNIQUE (investigation_id, id),
    CONSTRAINT fk_investigation_observables_investigation
        FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, id),
    CONSTRAINT fk_investigation_observables_user FOREIGN KEY (tenant_id, added_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_investigation_observables_type CHECK (type IN (
        'IP_ADDRESS', 'DOMAIN', 'URL', 'FILE_HASH', 'EMAIL_ADDRESS', 'HOSTNAME', 'USER_ACCOUNT'))
);
CREATE INDEX ix_investigation_observables_lookup ON investigation_observables (tenant_id, type, value);

-- ---------------------------------------------------------------------------
-- Entity relationships between observables of one investigation
-- ---------------------------------------------------------------------------
CREATE TABLE investigation_relationships (
    id               UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID         NOT NULL,
    investigation_id UUID         NOT NULL,
    source_id        UUID         NOT NULL,
    target_id        UUID         NOT NULL,
    relation         VARCHAR(30)  NOT NULL,
    note             VARCHAR(500),
    created_by       UUID         NOT NULL,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT fk_investigation_relationships_investigation
        FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, id),
    -- Both ends must be observables of THIS investigation; removing an observable removes its relationships.
    CONSTRAINT fk_investigation_relationships_source FOREIGN KEY (investigation_id, source_id)
        REFERENCES investigation_observables (investigation_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_investigation_relationships_target FOREIGN KEY (investigation_id, target_id)
        REFERENCES investigation_observables (investigation_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_investigation_relationships_user FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    CONSTRAINT uq_investigation_relationships UNIQUE (source_id, target_id, relation),
    CONSTRAINT ck_investigation_relationships_self CHECK (source_id <> target_id),
    CONSTRAINT ck_investigation_relationships_relation CHECK (relation IN (
        'COMMUNICATED_WITH', 'RESOLVES_TO', 'HOSTS', 'DOWNLOADED', 'EXECUTED', 'LOGGED_INTO', 'SENT_EMAIL_TO',
        'OWNS', 'RELATED_TO'))
);
CREATE INDEX ix_investigation_relationships_investigation ON investigation_relationships (investigation_id);

-- ---------------------------------------------------------------------------
-- Evidence, notes and timeline
-- ---------------------------------------------------------------------------
CREATE TABLE investigation_evidence (
    id               UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID         NOT NULL,
    investigation_id UUID         NOT NULL,
    kind             VARCHAR(20)  NOT NULL,
    label            VARCHAR(200) NOT NULL,
    value            TEXT         NOT NULL,
    sha256           VARCHAR(64),
    collected_by     UUID         NOT NULL,
    collected_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT fk_investigation_evidence_investigation
        FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, id),
    CONSTRAINT fk_investigation_evidence_collector
        FOREIGN KEY (tenant_id, collected_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_investigation_evidence_kind CHECK (kind IN (
        'LOG_EXCERPT', 'FILE_REFERENCE', 'SCREENSHOT_REFERENCE', 'PCAP_REFERENCE', 'MEMORY_DUMP_REFERENCE',
        'QUERY_RESULT', 'OTHER')),
    CONSTRAINT ck_investigation_evidence_sha256 CHECK (sha256 IS NULL OR sha256 ~ '^[0-9a-f]{64}$')
);
CREATE INDEX ix_investigation_evidence_investigation ON investigation_evidence (investigation_id, collected_at);

CREATE TABLE investigation_notes (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID        NOT NULL,
    investigation_id UUID        NOT NULL,
    author_id        UUID        NOT NULL,
    body             TEXT        NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT fk_investigation_notes_investigation
        FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, id),
    CONSTRAINT fk_investigation_notes_author FOREIGN KEY (tenant_id, author_id) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_investigation_notes_body CHECK (length(body) BETWEEN 1 AND 10000)
);
CREATE INDEX ix_investigation_notes_investigation ON investigation_notes (investigation_id, created_at DESC);

CREATE TABLE investigation_events (
    id               UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID         NOT NULL,
    investigation_id UUID         NOT NULL,
    event_type       VARCHAR(40)  NOT NULL,
    actor_user_id    UUID,
    summary          VARCHAR(500) NOT NULL,
    details          JSONB,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT fk_investigation_events_investigation
        FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, id),
    CONSTRAINT fk_investigation_events_actor FOREIGN KEY (tenant_id, actor_user_id) REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_investigation_events_investigation ON investigation_events (investigation_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- New permission: run investigations (create, link, record findings, conclude).
-- ---------------------------------------------------------------------------
INSERT INTO permissions (code, description) VALUES
    ('investigations.manage', 'Create and work investigations: links, observables, evidence, notes, verdicts');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
  FROM roles r JOIN permissions p ON p.code = 'investigations.manage'
 WHERE r.code IN ('PLATFORM_OWNER', 'SOC_MANAGER', 'TIER2_RESPONDER', 'THREAT_HUNTER', 'THREAT_INTEL_ANALYST');

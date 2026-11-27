-- V3: Core security-operations tables needed by the dashboard (Phase 3).
-- Columns here are the stable core; Phases 4 (alerts), 5 (incidents), 11 (integrations) and
-- 12 (assets) extend these tables with further migrations rather than replacing them.

-- ---------------------------------------------------------------------------
-- Integrations (connectors). In Batch 2 every connector is simulated.
-- ---------------------------------------------------------------------------
CREATE TABLE integrations (
    id            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID         NOT NULL REFERENCES tenants (id),
    name          VARCHAR(100) NOT NULL,
    category      VARCHAR(20)  NOT NULL,
    vendor        VARCHAR(100) NOT NULL,
    status        VARCHAR(20)  NOT NULL DEFAULT 'HEALTHY',
    simulated     BOOLEAN      NOT NULL DEFAULT TRUE,
    last_event_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT uq_integrations_tenant_name UNIQUE (tenant_id, name),
    CONSTRAINT ck_integrations_category
        CHECK (category IN ('SIEM', 'EDR', 'FIREWALL', 'IDENTITY', 'CLOUD', 'EMAIL', 'NETWORK', 'DNS')),
    CONSTRAINT ck_integrations_status CHECK (status IN ('HEALTHY', 'DEGRADED', 'DOWN', 'DISABLED'))
);

-- ---------------------------------------------------------------------------
-- Alerts
-- ---------------------------------------------------------------------------
CREATE SEQUENCE alert_number_seq;

CREATE TABLE alerts (
    id             UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID         NOT NULL REFERENCES tenants (id),
    number         BIGINT       NOT NULL DEFAULT nextval('alert_number_seq'),
    reference      VARCHAR(20)  GENERATED ALWAYS AS ('ALT-' || lpad(number::text, 6, '0')) STORED,
    title          VARCHAR(200) NOT NULL,
    description    TEXT,
    severity       VARCHAR(10)  NOT NULL,
    status         VARCHAR(20)  NOT NULL DEFAULT 'NEW',
    source         VARCHAR(50)  NOT NULL,                 -- detection source label, e.g. EDR
    integration_id UUID         REFERENCES integrations (id),
    source_ip      INET,
    destination_ip INET,
    assignee_id    UUID         REFERENCES users (id),
    risk_score     SMALLINT     NOT NULL DEFAULT 0,
    occurred_at    TIMESTAMPTZ,                           -- when the activity happened
    detected_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),   -- when the SOC detected it
    closed_at      TIMESTAMPTZ,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version        BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_alerts_number      UNIQUE (number),
    CONSTRAINT ck_alerts_severity    CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT ck_alerts_status      CHECK (status IN ('NEW', 'IN_PROGRESS', 'ESCALATED', 'CLOSED')),
    CONSTRAINT ck_alerts_risk_score  CHECK (risk_score BETWEEN 0 AND 100),
    CONSTRAINT ck_alerts_closed_at   CHECK ((status = 'CLOSED') = (closed_at IS NOT NULL)),
    CONSTRAINT ck_alerts_occurred    CHECK (occurred_at IS NULL OR occurred_at <= detected_at)
);
CREATE INDEX ix_alerts_tenant_detected          ON alerts (tenant_id, detected_at DESC);
CREATE INDEX ix_alerts_tenant_severity_detected ON alerts (tenant_id, severity, detected_at DESC);
CREATE INDEX ix_alerts_open_assignee            ON alerts (assignee_id) WHERE status <> 'CLOSED';
CREATE INDEX ix_alerts_integration_detected     ON alerts (integration_id, detected_at DESC);

-- ---------------------------------------------------------------------------
-- Incidents
-- ---------------------------------------------------------------------------
CREATE SEQUENCE incident_number_seq;

CREATE TABLE incidents (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID         NOT NULL REFERENCES tenants (id),
    number      BIGINT       NOT NULL DEFAULT nextval('incident_number_seq'),
    reference   VARCHAR(20)  GENERATED ALWAYS AS ('INC-' || lpad(number::text, 6, '0')) STORED,
    title       VARCHAR(200) NOT NULL,
    description TEXT,
    severity    VARCHAR(10)  NOT NULL,
    status      VARCHAR(20)  NOT NULL DEFAULT 'OPEN',
    assignee_id UUID         REFERENCES users (id),
    sla_due_at  TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version     BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_incidents_number   UNIQUE (number),
    CONSTRAINT ck_incidents_severity CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT ck_incidents_status
        CHECK (status IN ('OPEN', 'INVESTIGATING', 'CONTAINED', 'ERADICATED', 'RECOVERED', 'IN_REVIEW', 'CLOSED')),
    CONSTRAINT ck_incidents_resolved CHECK (status <> 'CLOSED' OR resolved_at IS NOT NULL)
);
CREATE INDEX ix_incidents_tenant_created ON incidents (tenant_id, created_at DESC);
CREATE INDEX ix_incidents_tenant_open    ON incidents (tenant_id) WHERE status <> 'CLOSED';
CREATE INDEX ix_incidents_open_assignee  ON incidents (assignee_id) WHERE status <> 'CLOSED';
CREATE INDEX ix_incidents_tenant_resolved ON incidents (tenant_id, resolved_at) WHERE resolved_at IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Assets
-- ---------------------------------------------------------------------------
CREATE TABLE assets (
    id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID         NOT NULL REFERENCES tenants (id),
    hostname     VARCHAR(253) NOT NULL,
    asset_type   VARCHAR(20)  NOT NULL,
    criticality  VARCHAR(10)  NOT NULL DEFAULT 'MEDIUM',
    ip_address   INET,
    status       VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE',
    last_seen_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT uq_assets_tenant_hostname UNIQUE (tenant_id, hostname),
    CONSTRAINT ck_assets_type        CHECK (asset_type IN ('ENDPOINT', 'SERVER', 'CLOUD', 'NETWORK', 'IDENTITY')),
    CONSTRAINT ck_assets_criticality CHECK (criticality IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT ck_assets_status      CHECK (status IN ('ACTIVE', 'RETIRED'))
);
CREATE INDEX ix_assets_tenant_status ON assets (tenant_id, status);

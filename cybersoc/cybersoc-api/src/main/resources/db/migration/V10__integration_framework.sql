-- V10: Integration framework (Phase 11).
-- The V3 `integrations` table becomes a configurable connector: a connector type from the server's catalog, non-secret
-- settings, encrypted secret settings, an ingest token (hashed), health and ingestion counters. Health checks and
-- ingestion batches are kept as history. V1–V9 are never edited.
--
-- SAFETY: only SIMULATED connectors exist. The CHECK on `simulated` refuses any other row, so no configuration can make
-- the platform contact a real external system. Allowing real connectors needs the owner's approval and a migration
-- that drops ck_integrations_simulated (and ck_telemetry_events_simulated from V7).

ALTER TABLE integrations DROP CONSTRAINT ck_integrations_category;

ALTER TABLE integrations
    ADD COLUMN connector_type       VARCHAR(40),
    ADD COLUMN enabled              BOOLEAN      NOT NULL DEFAULT TRUE,
    ADD COLUMN config               JSONB        NOT NULL DEFAULT '{}',
    ADD COLUMN secret_ciphertext    TEXT,
    ADD COLUMN secret_fields        JSONB        NOT NULL DEFAULT '[]',
    ADD COLUMN ingest_token_hash    VARCHAR(64),
    ADD COLUMN ingest_token_hint    VARCHAR(12),
    ADD COLUMN health_message       VARCHAR(500),
    ADD COLUMN health_checked_at    TIMESTAMPTZ,
    ADD COLUMN consecutive_failures INTEGER      NOT NULL DEFAULT 0,
    ADD COLUMN events_ingested      BIGINT       NOT NULL DEFAULT 0,
    ADD COLUMN alerts_ingested      BIGINT       NOT NULL DEFAULT 0,
    ADD COLUMN created_by           UUID,
    ADD COLUMN version              BIGINT       NOT NULL DEFAULT 0;

-- Existing (seeded) connectors get the simulated connector type of their category.
UPDATE integrations SET connector_type = CASE category
        WHEN 'SIEM' THEN 'SIM_SIEM'
        WHEN 'EDR' THEN 'SIM_EDR'
        WHEN 'FIREWALL' THEN 'SIM_FIREWALL'
        WHEN 'IDENTITY' THEN 'SIM_IDP'
        WHEN 'EMAIL' THEN 'SIM_EMAIL'
        ELSE 'SIM_LOG_SOURCE' END;
UPDATE integrations SET category = 'LOG_SOURCE' WHERE category IN ('CLOUD', 'NETWORK', 'DNS');

ALTER TABLE integrations
    ALTER COLUMN connector_type SET NOT NULL,
    ADD CONSTRAINT ck_integrations_category
        CHECK (category IN ('SIEM', 'EDR', 'FIREWALL', 'IDENTITY', 'EMAIL', 'THREAT_INTEL', 'LOG_SOURCE')),
    ADD CONSTRAINT ck_integrations_connector_type CHECK (connector_type ~ '^SIM_[A-Z_]+$'),
    ADD CONSTRAINT ck_integrations_simulated CHECK (simulated),
    ADD CONSTRAINT ck_integrations_config CHECK (jsonb_typeof(config) = 'object'),
    ADD CONSTRAINT ck_integrations_secret_fields CHECK (jsonb_typeof(secret_fields) = 'array'),
    ADD CONSTRAINT ck_integrations_disabled_status CHECK (enabled OR status = 'DISABLED'),
    ADD CONSTRAINT ck_integrations_failures CHECK (consecutive_failures >= 0),
    ADD CONSTRAINT fk_integrations_creator FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id);
ALTER TABLE integrations ADD CONSTRAINT uq_integrations_tenant_id UNIQUE (tenant_id, id);
CREATE UNIQUE INDEX uq_integrations_ingest_token ON integrations (ingest_token_hash) WHERE ingest_token_hash IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Health check history
-- ---------------------------------------------------------------------------
CREATE TABLE integration_health_checks (
    id             UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID         NOT NULL,
    integration_id UUID         NOT NULL,
    status         VARCHAR(20)  NOT NULL,
    latency_ms     INTEGER      NOT NULL,
    message        VARCHAR(500) NOT NULL,
    simulated      BOOLEAN      NOT NULL DEFAULT TRUE,
    checked_by     UUID,                         -- NULL for the scheduled check
    checked_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT fk_integration_health_checks_integration
        FOREIGN KEY (tenant_id, integration_id) REFERENCES integrations (tenant_id, id),
    CONSTRAINT fk_integration_health_checks_user FOREIGN KEY (tenant_id, checked_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_integration_health_checks_status CHECK (status IN ('HEALTHY', 'DEGRADED', 'DOWN')),
    CONSTRAINT ck_integration_health_checks_latency CHECK (latency_ms >= 0)
);
CREATE INDEX ix_integration_health_checks ON integration_health_checks (integration_id, checked_at DESC);

-- ---------------------------------------------------------------------------
-- Ingestion batches: one row per push (API) or pull (connector runtime)
-- ---------------------------------------------------------------------------
CREATE TABLE integration_ingest_batches (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID        NOT NULL,
    integration_id UUID        NOT NULL,
    channel        VARCHAR(10) NOT NULL,
    received       INTEGER     NOT NULL,
    events_stored  INTEGER     NOT NULL,
    alerts_raised  INTEGER     NOT NULL,
    rejected       INTEGER     NOT NULL,
    errors         JSONB       NOT NULL DEFAULT '[]',
    received_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT fk_integration_ingest_batches_integration
        FOREIGN KEY (tenant_id, integration_id) REFERENCES integrations (tenant_id, id),
    CONSTRAINT ck_integration_ingest_batches_channel CHECK (channel IN ('PUSH', 'PULL')),
    CONSTRAINT ck_integration_ingest_batches_counts CHECK (
        received >= 0 AND rejected >= 0 AND events_stored >= 0 AND alerts_raised >= 0
        AND events_stored + alerts_raised + rejected = received),
    CONSTRAINT ck_integration_ingest_batches_errors CHECK (jsonb_typeof(errors) = 'array' AND jsonb_array_length(errors) <= 20)
);
CREATE INDEX ix_integration_ingest_batches ON integration_ingest_batches (integration_id, received_at DESC);

-- Alerts raised by ingestion keep their connector in alerts.integration_id (V3); index already exists.

-- ---------------------------------------------------------------------------
-- Permissions
--   integrations.read    view connectors, health and ingestion history
--   integrations.manage  create and configure connectors, secrets, ingest tokens; run health checks
-- ---------------------------------------------------------------------------
INSERT INTO permissions (code, description) VALUES
    ('integrations.read',   'View integrations, their health and ingestion history'),
    ('integrations.manage', 'Configure integrations, their secrets and ingest tokens; run health checks');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('PLATFORM_OWNER', 'integrations.read'), ('PLATFORM_OWNER', 'integrations.manage'),
    ('SOC_MANAGER', 'integrations.read'), ('SOC_MANAGER', 'integrations.manage'),
    ('TIER2_RESPONDER', 'integrations.read'),
    ('DETECTION_ENGINEER', 'integrations.read'),
    ('AUDITOR', 'integrations.read')
) AS m (role_code, permission_code)
JOIN roles r       ON r.code = m.role_code
JOIN permissions p ON p.code = m.permission_code;

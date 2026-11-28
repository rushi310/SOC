-- V12: Asset inventory (Phase 12).
-- The V3 `assets` table becomes a managed inventory: reference, ownership, classification, environment, exposure to
-- the internet, tags, a stored risk score and a version for optimistic concurrency. Assets link to alerts, incidents
-- and investigations (manually, or automatically when an alert names the asset's IP), keep a history, and can be
-- found by SIMULATED discovery runs whose candidates an analyst accepts or ignores. V1–V11 are never edited.

CREATE SEQUENCE asset_number_seq;

ALTER TABLE assets
    ADD COLUMN number BIGINT NOT NULL DEFAULT nextval('asset_number_seq');
ALTER TABLE assets
    ADD COLUMN reference VARCHAR(20) GENERATED ALWAYS AS ('AST-' || lpad(number::text, 6, '0')) STORED;

ALTER TABLE assets
    ADD COLUMN description         TEXT,
    ADD COLUMN operating_system    VARCHAR(100),
    ADD COLUMN environment         VARCHAR(20)  NOT NULL DEFAULT 'PRODUCTION',
    ADD COLUMN data_classification VARCHAR(20)  NOT NULL DEFAULT 'INTERNAL',
    ADD COLUMN business_unit       VARCHAR(100),
    ADD COLUMN location            VARCHAR(100),
    ADD COLUMN owner_id            UUID,
    ADD COLUMN owner_team          VARCHAR(100),
    ADD COLUMN internet_facing     BOOLEAN      NOT NULL DEFAULT FALSE,
    ADD COLUMN tags                TEXT[]       NOT NULL DEFAULT '{}',
    ADD COLUMN source              VARCHAR(20)  NOT NULL DEFAULT 'MANUAL',
    ADD COLUMN first_seen_at       TIMESTAMPTZ,
    ADD COLUMN risk_score          SMALLINT     NOT NULL DEFAULT 0,
    ADD COLUMN retired_at          TIMESTAMPTZ,
    ADD COLUMN created_by          UUID,
    ADD COLUMN version             BIGINT       NOT NULL DEFAULT 0;

-- Backfill so every new constraint holds for existing rows.
UPDATE assets SET retired_at = updated_at WHERE status = 'RETIRED';
UPDATE assets SET first_seen_at = coalesce(last_seen_at, created_at);

ALTER TABLE assets DROP CONSTRAINT ck_assets_type;
ALTER TABLE assets
    ADD CONSTRAINT uq_assets_number    UNIQUE (number),
    ADD CONSTRAINT uq_assets_tenant_id UNIQUE (tenant_id, id),
    ADD CONSTRAINT fk_assets_owner   FOREIGN KEY (tenant_id, owner_id)   REFERENCES users (tenant_id, id),
    ADD CONSTRAINT fk_assets_creator FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    ADD CONSTRAINT ck_assets_type CHECK (asset_type IN ('ENDPOINT', 'SERVER', 'CLOUD', 'NETWORK', 'IDENTITY', 'APPLICATION')),
    -- Host names are stored lower-case, so the V3 unique (tenant_id, hostname) is case-insensitive.
    ADD CONSTRAINT ck_assets_hostname CHECK (hostname ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'),
    ADD CONSTRAINT ck_assets_environment CHECK (environment IN ('PRODUCTION', 'STAGING', 'DEVELOPMENT', 'CORPORATE')),
    ADD CONSTRAINT ck_assets_classification
        CHECK (data_classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED')),
    ADD CONSTRAINT ck_assets_source CHECK (source IN ('MANUAL', 'DISCOVERY')),
    ADD CONSTRAINT ck_assets_tags CHECK (cardinality(tags) <= 20),
    ADD CONSTRAINT ck_assets_risk CHECK (risk_score BETWEEN 0 AND 100),
    ADD CONSTRAINT ck_assets_retired CHECK ((status = 'RETIRED') = (retired_at IS NOT NULL));

CREATE INDEX ix_assets_tenant_ip    ON assets (tenant_id, ip_address) WHERE ip_address IS NOT NULL;
CREATE INDEX ix_assets_tenant_risk  ON assets (tenant_id, risk_score DESC) WHERE status = 'ACTIVE';
CREATE INDEX ix_assets_owner        ON assets (owner_id) WHERE owner_id IS NOT NULL;
CREATE INDEX ix_assets_tags         ON assets USING gin (tags);

-- ---------------------------------------------------------------------------
-- Links to alerts, incidents and investigations (exactly one target per row)
-- ---------------------------------------------------------------------------
CREATE TABLE asset_links (
    id               UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID         NOT NULL,
    asset_id         UUID         NOT NULL,
    alert_id         UUID,
    incident_id      UUID,
    investigation_id UUID,
    origin           VARCHAR(20)  NOT NULL,
    note             VARCHAR(500),
    linked_by        UUID,                      -- NULL for automatic links
    linked_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT fk_asset_links_asset FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id),
    CONSTRAINT fk_asset_links_alert FOREIGN KEY (tenant_id, alert_id) REFERENCES alerts (tenant_id, id),
    CONSTRAINT fk_asset_links_incident FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id),
    CONSTRAINT fk_asset_links_investigation
        FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, id),
    CONSTRAINT fk_asset_links_user FOREIGN KEY (tenant_id, linked_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_asset_links_one_target CHECK (num_nonnulls(alert_id, incident_id, investigation_id) = 1),
    CONSTRAINT ck_asset_links_origin CHECK (origin IN ('MANUAL', 'AUTOMATIC')),
    CONSTRAINT ck_asset_links_actor CHECK (origin = 'AUTOMATIC' OR linked_by IS NOT NULL)
);
CREATE UNIQUE INDEX uq_asset_links_alert         ON asset_links (asset_id, alert_id)         WHERE alert_id IS NOT NULL;
CREATE UNIQUE INDEX uq_asset_links_incident      ON asset_links (asset_id, incident_id)      WHERE incident_id IS NOT NULL;
CREATE UNIQUE INDEX uq_asset_links_investigation ON asset_links (asset_id, investigation_id) WHERE investigation_id IS NOT NULL;
CREATE INDEX ix_asset_links_alert         ON asset_links (alert_id)         WHERE alert_id IS NOT NULL;
CREATE INDEX ix_asset_links_incident      ON asset_links (incident_id)      WHERE incident_id IS NOT NULL;
CREATE INDEX ix_asset_links_investigation ON asset_links (investigation_id) WHERE investigation_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- History (append-only)
-- ---------------------------------------------------------------------------
CREATE TABLE asset_events (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID        NOT NULL,
    asset_id      UUID        NOT NULL,
    event_type    VARCHAR(30) NOT NULL,
    actor_user_id UUID,
    details       JSONB       NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT fk_asset_events_asset FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id),
    CONSTRAINT fk_asset_events_actor FOREIGN KEY (tenant_id, actor_user_id) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_asset_events_type CHECK (event_type IN (
        'CREATED', 'UPDATED', 'RETIRED', 'REACTIVATED', 'LINKED', 'UNLINKED', 'DISCOVERED', 'SEEN'))
);
CREATE INDEX ix_asset_events_asset ON asset_events (asset_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Discovery (SIMULATED: nothing is scanned; candidates are generated deterministically from the scope)
-- ---------------------------------------------------------------------------
CREATE SEQUENCE asset_discovery_number_seq;

CREATE TABLE asset_discovery_runs (
    id            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID         NOT NULL REFERENCES tenants (id),
    number        BIGINT       NOT NULL DEFAULT nextval('asset_discovery_number_seq'),
    reference     VARCHAR(20)  GENERATED ALWAYS AS ('DSC-' || lpad(number::text, 6, '0')) STORED,
    source        VARCHAR(30)  NOT NULL,
    scope         VARCHAR(100) NOT NULL,
    simulated     BOOLEAN      NOT NULL DEFAULT TRUE,
    started_by    UUID         NOT NULL,
    started_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    finished_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    found_count   INTEGER      NOT NULL DEFAULT 0,
    new_count     INTEGER      NOT NULL DEFAULT 0,
    matched_count INTEGER      NOT NULL DEFAULT 0,

    CONSTRAINT uq_asset_discovery_runs_number    UNIQUE (number),
    CONSTRAINT uq_asset_discovery_runs_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_asset_discovery_runs_user FOREIGN KEY (tenant_id, started_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_asset_discovery_runs_source
        CHECK (source IN ('SIM_NETWORK_SCAN', 'SIM_CLOUD_INVENTORY', 'SIM_EDR_INVENTORY')),
    -- Discovery never touches a real network: only simulated runs can be stored.
    CONSTRAINT ck_asset_discovery_runs_simulated CHECK (simulated),
    CONSTRAINT ck_asset_discovery_runs_counts CHECK (found_count = new_count + matched_count)
);
CREATE INDEX ix_asset_discovery_runs_tenant ON asset_discovery_runs (tenant_id, started_at DESC);

CREATE TABLE asset_discovery_results (
    id               UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID         NOT NULL,
    run_id           UUID         NOT NULL,
    hostname         VARCHAR(253) NOT NULL,
    ip_address       INET,
    asset_type       VARCHAR(20)  NOT NULL,
    operating_system VARCHAR(100),
    outcome          VARCHAR(10)  NOT NULL,
    review_status    VARCHAR(10)  NOT NULL,
    asset_id         UUID,
    reviewed_by      UUID,
    reviewed_at      TIMESTAMPTZ,

    CONSTRAINT fk_asset_discovery_results_run FOREIGN KEY (tenant_id, run_id) REFERENCES asset_discovery_runs (tenant_id, id),
    CONSTRAINT fk_asset_discovery_results_asset FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id),
    CONSTRAINT fk_asset_discovery_results_user FOREIGN KEY (tenant_id, reviewed_by) REFERENCES users (tenant_id, id),
    CONSTRAINT uq_asset_discovery_results_host UNIQUE (run_id, hostname),
    CONSTRAINT ck_asset_discovery_results_outcome CHECK (outcome IN ('NEW', 'MATCHED')),
    CONSTRAINT ck_asset_discovery_results_review CHECK (review_status IN ('PENDING', 'ACCEPTED', 'IGNORED', 'UPDATED')),
    -- A matched candidate updates its asset at once; a new one waits for review, and an accepted one created an asset.
    CONSTRAINT ck_asset_discovery_results_state CHECK (
        (outcome = 'MATCHED' AND review_status = 'UPDATED' AND asset_id IS NOT NULL)
        OR (outcome = 'NEW' AND review_status = 'PENDING' AND asset_id IS NULL AND reviewed_at IS NULL)
        OR (outcome = 'NEW' AND review_status = 'ACCEPTED' AND asset_id IS NOT NULL AND reviewed_at IS NOT NULL)
        OR (outcome = 'NEW' AND review_status = 'IGNORED' AND asset_id IS NULL AND reviewed_at IS NOT NULL))
);
CREATE INDEX ix_asset_discovery_results_run ON asset_discovery_results (run_id);

-- ---------------------------------------------------------------------------
-- Permissions
-- ---------------------------------------------------------------------------
INSERT INTO permissions (code, description) VALUES
    ('assets.read',   'View the asset inventory, relationships, history and discovery runs'),
    ('assets.manage', 'Create, edit, classify, retire and link assets; run simulated discovery');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('PLATFORM_OWNER', 'assets.read'), ('PLATFORM_OWNER', 'assets.manage'),
    ('SOC_MANAGER', 'assets.read'), ('SOC_MANAGER', 'assets.manage'),
    ('TIER1_ANALYST', 'assets.read'),
    ('TIER2_RESPONDER', 'assets.read'), ('TIER2_RESPONDER', 'assets.manage'),
    ('THREAT_HUNTER', 'assets.read'),
    ('DETECTION_ENGINEER', 'assets.read'),
    ('THREAT_INTEL_ANALYST', 'assets.read'),
    ('AUDITOR', 'assets.read')
) AS m (role_code, permission_code)
JOIN roles r       ON r.code = m.role_code
JOIN permissions p ON p.code = m.permission_code;

-- V13: Vulnerability and exposure management (Phase 12).
-- A tenant keeps a catalogue of vulnerabilities (synthetic identifiers in the demo) and tracks exposures: a
-- vulnerability, misconfiguration or exposed service on one asset. Each exposure has a risk score (computed by the
-- application from CVSS/severity, exploitation, internet exposure, asset criticality and data classification), a
-- remediation due date from its severity, a workflow (open → in remediation → remediated, risk accepted until a date,
-- false positive, reopen) and an append-only history. Scans are SIMULATED. V1–V12 are never edited.

CREATE TABLE vulnerabilities (
    id               UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID         NOT NULL REFERENCES tenants (id),
    external_id      VARCHAR(30)  NOT NULL,
    title            VARCHAR(200) NOT NULL,
    description      TEXT,
    cvss_score       NUMERIC(3,1),
    severity         VARCHAR(10)  NOT NULL,
    known_exploited  BOOLEAN      NOT NULL DEFAULT FALSE,
    affected_product VARCHAR(150),
    affected_types   TEXT[]       NOT NULL DEFAULT '{}',
    remediation      TEXT,
    published_on     DATE,
    created_by       UUID,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version          BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_vulnerabilities_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT uq_vulnerabilities_external UNIQUE (tenant_id, external_id),
    CONSTRAINT fk_vulnerabilities_creator FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    -- CVE identifiers, or SYN- identifiers for the synthetic demo catalogue.
    CONSTRAINT ck_vulnerabilities_external CHECK (external_id ~ '^(CVE|SYN)-[0-9]{4}-[0-9]{4,7}$'),
    CONSTRAINT ck_vulnerabilities_severity CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT ck_vulnerabilities_cvss CHECK (cvss_score IS NULL OR cvss_score BETWEEN 0 AND 10),
    -- With a CVSS score, the severity is its CVSS v3 band.
    CONSTRAINT ck_vulnerabilities_band CHECK (cvss_score IS NULL OR severity = CASE
        WHEN cvss_score >= 9 THEN 'CRITICAL' WHEN cvss_score >= 7 THEN 'HIGH' WHEN cvss_score >= 4 THEN 'MEDIUM' ELSE 'LOW' END),
    CONSTRAINT ck_vulnerabilities_types CHECK (affected_types <@ ARRAY['ENDPOINT', 'SERVER', 'CLOUD', 'NETWORK', 'IDENTITY', 'APPLICATION']::text[])
);

CREATE SEQUENCE exposure_number_seq;

CREATE TABLE exposures (
    id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID         NOT NULL,
    number            BIGINT       NOT NULL DEFAULT nextval('exposure_number_seq'),
    reference         VARCHAR(20)  GENERATED ALWAYS AS ('EXP-' || lpad(number::text, 6, '0')) STORED,
    asset_id          UUID         NOT NULL,
    vulnerability_id  UUID,
    kind              VARCHAR(20)  NOT NULL,
    title             VARCHAR(200) NOT NULL,
    details           TEXT,
    severity          VARCHAR(10)  NOT NULL,
    port              INTEGER,
    status            VARCHAR(20)  NOT NULL DEFAULT 'OPEN',
    risk_score        SMALLINT     NOT NULL DEFAULT 0,
    risk_factors      JSONB        NOT NULL DEFAULT '[]',
    assignee_id       UUID,
    due_at            TIMESTAMPTZ  NOT NULL,
    source            VARCHAR(20)  NOT NULL DEFAULT 'MANUAL',
    first_seen_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    last_seen_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    resolution_note   TEXT,
    resolved_at       TIMESTAMPTZ,
    accepted_until    TIMESTAMPTZ,
    accepted_by       UUID,
    acceptance_reason TEXT,
    created_by        UUID,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version           BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_exposures_number    UNIQUE (number),
    CONSTRAINT uq_exposures_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_exposures_asset FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id),
    CONSTRAINT fk_exposures_vulnerability FOREIGN KEY (tenant_id, vulnerability_id) REFERENCES vulnerabilities (tenant_id, id),
    CONSTRAINT fk_exposures_assignee FOREIGN KEY (tenant_id, assignee_id) REFERENCES users (tenant_id, id),
    CONSTRAINT fk_exposures_acceptor FOREIGN KEY (tenant_id, accepted_by) REFERENCES users (tenant_id, id),
    CONSTRAINT fk_exposures_creator FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_exposures_kind CHECK (kind IN ('VULNERABILITY', 'MISCONFIGURATION', 'EXPOSED_SERVICE')),
    CONSTRAINT ck_exposures_vulnerability CHECK ((kind = 'VULNERABILITY') = (vulnerability_id IS NOT NULL)),
    CONSTRAINT ck_exposures_port CHECK (port IS NULL OR port BETWEEN 1 AND 65535),
    CONSTRAINT ck_exposures_service_port CHECK (kind <> 'EXPOSED_SERVICE' OR port IS NOT NULL),
    CONSTRAINT ck_exposures_severity CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT ck_exposures_status CHECK (status IN ('OPEN', 'IN_REMEDIATION', 'REMEDIATED', 'RISK_ACCEPTED', 'FALSE_POSITIVE')),
    CONSTRAINT ck_exposures_risk CHECK (risk_score BETWEEN 0 AND 100),
    CONSTRAINT ck_exposures_source CHECK (source IN ('MANUAL', 'SIMULATED_SCAN')),
    -- Closed exposures carry a note and a date; open ones have neither.
    CONSTRAINT ck_exposures_resolved CHECK (
        (status IN ('REMEDIATED', 'FALSE_POSITIVE')) = (resolved_at IS NOT NULL)
        AND (status NOT IN ('REMEDIATED', 'FALSE_POSITIVE') OR resolution_note IS NOT NULL)),
    -- A risk acceptance always names who accepted it, why and until when.
    CONSTRAINT ck_exposures_accepted CHECK (
        (status = 'RISK_ACCEPTED') = (accepted_until IS NOT NULL)
        AND (status <> 'RISK_ACCEPTED' OR (accepted_by IS NOT NULL AND acceptance_reason IS NOT NULL))),
    CONSTRAINT ck_exposures_seen CHECK (first_seen_at <= last_seen_at)
);
-- One live exposure per asset and vulnerability (or per asset, kind and title for the other kinds).
CREATE UNIQUE INDEX uq_exposures_live_vulnerability ON exposures (asset_id, vulnerability_id)
    WHERE vulnerability_id IS NOT NULL AND status NOT IN ('REMEDIATED', 'FALSE_POSITIVE');
CREATE UNIQUE INDEX uq_exposures_live_other ON exposures (asset_id, kind, lower(title))
    WHERE vulnerability_id IS NULL AND status NOT IN ('REMEDIATED', 'FALSE_POSITIVE');
CREATE INDEX ix_exposures_tenant_status ON exposures (tenant_id, status, risk_score DESC);
CREATE INDEX ix_exposures_asset ON exposures (asset_id);
CREATE INDEX ix_exposures_due ON exposures (tenant_id, due_at) WHERE status IN ('OPEN', 'IN_REMEDIATION');
CREATE INDEX ix_exposures_accepted ON exposures (accepted_until) WHERE status = 'RISK_ACCEPTED';

CREATE TABLE exposure_events (
    id            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID         NOT NULL,
    exposure_id   UUID         NOT NULL,
    event_type    VARCHAR(30)  NOT NULL,
    actor_user_id UUID,
    from_value    VARCHAR(100),
    to_value      VARCHAR(100),
    note          TEXT,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT fk_exposure_events_exposure FOREIGN KEY (tenant_id, exposure_id) REFERENCES exposures (tenant_id, id),
    CONSTRAINT fk_exposure_events_actor FOREIGN KEY (tenant_id, actor_user_id) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_exposure_events_type CHECK (event_type IN (
        'CREATED', 'STATUS_CHANGED', 'ASSIGNED', 'UNASSIGNED', 'COMMENT', 'RESCORED', 'SEEN_AGAIN', 'ACCEPTANCE_EXPIRED'))
);
CREATE INDEX ix_exposure_events_exposure ON exposure_events (exposure_id, created_at DESC);

CREATE SEQUENCE exposure_scan_number_seq;

CREATE TABLE exposure_scans (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID        NOT NULL REFERENCES tenants (id),
    number         BIGINT      NOT NULL DEFAULT nextval('exposure_scan_number_seq'),
    reference      VARCHAR(20) GENERATED ALWAYS AS ('SCN-' || lpad(number::text, 6, '0')) STORED,
    asset_id       UUID,                         -- NULL: every active asset
    simulated      BOOLEAN     NOT NULL DEFAULT TRUE,
    started_by     UUID        NOT NULL,
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    assets_scanned INTEGER     NOT NULL DEFAULT 0,
    new_findings   INTEGER     NOT NULL DEFAULT 0,
    seen_again     INTEGER     NOT NULL DEFAULT 0,

    CONSTRAINT uq_exposure_scans_number UNIQUE (number),
    CONSTRAINT fk_exposure_scans_asset FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id),
    CONSTRAINT fk_exposure_scans_user FOREIGN KEY (tenant_id, started_by) REFERENCES users (tenant_id, id),
    -- Scans never touch a real system: only simulated scans can be stored.
    CONSTRAINT ck_exposure_scans_simulated CHECK (simulated)
);
CREATE INDEX ix_exposure_scans_tenant ON exposure_scans (tenant_id, started_at DESC);

-- ---------------------------------------------------------------------------
-- Permissions
-- ---------------------------------------------------------------------------
INSERT INTO permissions (code, description) VALUES
    ('exposures.read',   'View vulnerabilities, exposures, risk scores and remediation status'),
    ('exposures.manage', 'Record exposures, run simulated scans and work remediation (assign, remediate, accept risk)');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('PLATFORM_OWNER', 'exposures.read'), ('PLATFORM_OWNER', 'exposures.manage'),
    ('SOC_MANAGER', 'exposures.read'), ('SOC_MANAGER', 'exposures.manage'),
    ('TIER1_ANALYST', 'exposures.read'),
    ('TIER2_RESPONDER', 'exposures.read'), ('TIER2_RESPONDER', 'exposures.manage'),
    ('THREAT_HUNTER', 'exposures.read'),
    ('THREAT_INTEL_ANALYST', 'exposures.read'),
    ('AUDITOR', 'exposures.read')
) AS m (role_code, permission_code)
JOIN roles r       ON r.code = m.role_code
JOIN permissions p ON p.code = m.permission_code;

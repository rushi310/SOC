-- V6: Threat Intelligence (Phase 7).
-- Indicators of compromise with reputation/confidence scoring and enrichment history, threat actors, campaigns and
-- intelligence reports; links from indicators to alerts, investigations and reports. V1–V5 are never edited.
-- Every reference is (tenant_id, id), so nothing can point into another tenant.

-- ---------------------------------------------------------------------------
-- Threat actors and campaigns
-- ---------------------------------------------------------------------------
CREATE TABLE threat_actors (
    id             UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID         NOT NULL REFERENCES tenants (id),
    name           VARCHAR(120) NOT NULL,
    aliases        JSONB        NOT NULL DEFAULT '[]',
    motivation     VARCHAR(20)  NOT NULL DEFAULT 'UNKNOWN',
    sophistication VARCHAR(20)  NOT NULL DEFAULT 'UNKNOWN',
    description    TEXT,
    first_seen     DATE,
    last_seen      DATE,
    created_by     UUID         NOT NULL,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version        BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_threat_actors_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_threat_actors_creator FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_threat_actors_motivation CHECK (motivation IN (
        'FINANCIAL', 'ESPIONAGE', 'HACKTIVISM', 'DESTRUCTION', 'UNKNOWN')),
    CONSTRAINT ck_threat_actors_sophistication CHECK (sophistication IN ('LOW', 'MEDIUM', 'HIGH', 'ADVANCED', 'UNKNOWN')),
    CONSTRAINT ck_threat_actors_aliases CHECK (jsonb_typeof(aliases) = 'array'),
    CONSTRAINT ck_threat_actors_seen CHECK (first_seen IS NULL OR last_seen IS NULL OR first_seen <= last_seen)
);
CREATE UNIQUE INDEX uq_threat_actors_name ON threat_actors (tenant_id, lower(name));

CREATE TABLE campaigns (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID         NOT NULL REFERENCES tenants (id),
    name        VARCHAR(120) NOT NULL,
    actor_id    UUID,
    status      VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE',
    objective   VARCHAR(500),
    description TEXT,
    first_seen  DATE,
    last_seen   DATE,
    created_by  UUID         NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version     BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_campaigns_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_campaigns_actor   FOREIGN KEY (tenant_id, actor_id)   REFERENCES threat_actors (tenant_id, id),
    CONSTRAINT fk_campaigns_creator FOREIGN KEY (tenant_id, created_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_campaigns_status CHECK (status IN ('ACTIVE', 'DORMANT', 'CONCLUDED')),
    CONSTRAINT ck_campaigns_seen CHECK (first_seen IS NULL OR last_seen IS NULL OR first_seen <= last_seen)
);
CREATE UNIQUE INDEX uq_campaigns_name ON campaigns (tenant_id, lower(name));
CREATE INDEX ix_campaigns_actor ON campaigns (actor_id) WHERE actor_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Indicators of compromise (values normalised by the API; one row per tenant, type and value)
-- ---------------------------------------------------------------------------
CREATE TABLE indicators (
    id               UUID          PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID          NOT NULL REFERENCES tenants (id),
    type             VARCHAR(20)   NOT NULL,
    value            VARCHAR(2048) NOT NULL,
    hash_algorithm   VARCHAR(10),
    reputation       SMALLINT      NOT NULL DEFAULT 50,
    confidence       SMALLINT      NOT NULL DEFAULT 0,
    score_source     VARCHAR(20)   NOT NULL DEFAULT 'NONE',
    status           VARCHAR(20)   NOT NULL DEFAULT 'ACTIVE',
    tlp              VARCHAR(10)   NOT NULL DEFAULT 'AMBER',
    description      TEXT,
    tags             JSONB         NOT NULL DEFAULT '[]',
    source           VARCHAR(200)  NOT NULL,
    actor_id         UUID,
    campaign_id      UUID,
    first_seen       TIMESTAMPTZ,
    last_seen        TIMESTAMPTZ,
    expires_at       TIMESTAMPTZ,
    last_enriched_at TIMESTAMPTZ,
    created_by       UUID          NOT NULL,
    created_at       TIMESTAMPTZ   NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ   NOT NULL DEFAULT now(),
    version          BIGINT        NOT NULL DEFAULT 0,

    CONSTRAINT uq_indicators_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT uq_indicators_value UNIQUE (tenant_id, type, value),
    CONSTRAINT fk_indicators_actor    FOREIGN KEY (tenant_id, actor_id)    REFERENCES threat_actors (tenant_id, id),
    CONSTRAINT fk_indicators_campaign FOREIGN KEY (tenant_id, campaign_id) REFERENCES campaigns (tenant_id, id),
    CONSTRAINT fk_indicators_creator  FOREIGN KEY (tenant_id, created_by)  REFERENCES users (tenant_id, id),
    CONSTRAINT ck_indicators_type CHECK (type IN ('IP_ADDRESS', 'DOMAIN', 'URL', 'FILE_HASH')),
    CONSTRAINT ck_indicators_hash CHECK ((type = 'FILE_HASH') = (hash_algorithm IS NOT NULL)
        AND (hash_algorithm IS NULL OR hash_algorithm IN ('MD5', 'SHA1', 'SHA256'))),
    CONSTRAINT ck_indicators_reputation CHECK (reputation BETWEEN 0 AND 100),
    CONSTRAINT ck_indicators_confidence CHECK (confidence BETWEEN 0 AND 100),
    CONSTRAINT ck_indicators_score_source CHECK (score_source IN ('NONE', 'ANALYST', 'ENRICHMENT')),
    CONSTRAINT ck_indicators_status CHECK (status IN ('ACTIVE', 'EXPIRED', 'REVOKED')),
    CONSTRAINT ck_indicators_tlp CHECK (tlp IN ('CLEAR', 'GREEN', 'AMBER', 'RED')),
    CONSTRAINT ck_indicators_tags CHECK (jsonb_typeof(tags) = 'array')
);
CREATE INDEX ix_indicators_tenant_updated ON indicators (tenant_id, updated_at DESC);
CREATE INDEX ix_indicators_actor    ON indicators (actor_id)    WHERE actor_id IS NOT NULL;
CREATE INDEX ix_indicators_campaign ON indicators (campaign_id) WHERE campaign_id IS NOT NULL;

-- Enrichment history: one row per provider per run. Simulated results are flagged as such.
CREATE TABLE indicator_enrichments (
    id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID         NOT NULL,
    indicator_id UUID         NOT NULL,
    provider     VARCHAR(60)  NOT NULL,
    verdict      VARCHAR(20)  NOT NULL,
    score        SMALLINT,
    summary      VARCHAR(500) NOT NULL,
    details      JSONB,
    simulated    BOOLEAN      NOT NULL,
    requested_by UUID         NOT NULL,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT fk_indicator_enrichments_indicator
        FOREIGN KEY (tenant_id, indicator_id) REFERENCES indicators (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_indicator_enrichments_user FOREIGN KEY (tenant_id, requested_by) REFERENCES users (tenant_id, id),
    CONSTRAINT ck_indicator_enrichments_verdict CHECK (verdict IN ('MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'UNKNOWN')),
    CONSTRAINT ck_indicator_enrichments_score CHECK (score IS NULL OR score BETWEEN 0 AND 100)
);
CREATE INDEX ix_indicator_enrichments_indicator ON indicator_enrichments (indicator_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Links: indicator ↔ alert, indicator ↔ investigation
-- ---------------------------------------------------------------------------
CREATE TABLE indicator_alerts (
    tenant_id    UUID        NOT NULL,
    indicator_id UUID        NOT NULL,
    alert_id     UUID        NOT NULL,
    linked_by    UUID        NOT NULL,
    linked_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (indicator_id, alert_id),
    CONSTRAINT fk_indicator_alerts_indicator FOREIGN KEY (tenant_id, indicator_id) REFERENCES indicators (tenant_id, id),
    CONSTRAINT fk_indicator_alerts_alert     FOREIGN KEY (tenant_id, alert_id)     REFERENCES alerts (tenant_id, id),
    CONSTRAINT fk_indicator_alerts_user      FOREIGN KEY (tenant_id, linked_by)    REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_indicator_alerts_alert ON indicator_alerts (alert_id);

CREATE TABLE investigation_indicators (
    tenant_id        UUID        NOT NULL,
    investigation_id UUID        NOT NULL,
    indicator_id     UUID        NOT NULL,
    linked_by        UUID        NOT NULL,
    linked_at        TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (investigation_id, indicator_id),
    CONSTRAINT fk_investigation_indicators_investigation
        FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, id),
    CONSTRAINT fk_investigation_indicators_indicator
        FOREIGN KEY (tenant_id, indicator_id) REFERENCES indicators (tenant_id, id),
    CONSTRAINT fk_investigation_indicators_user FOREIGN KEY (tenant_id, linked_by) REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_investigation_indicators_indicator ON investigation_indicators (indicator_id);

-- Sightings: alerts whose source or destination IP equals an IP indicator.
CREATE INDEX ix_alerts_tenant_source_ip      ON alerts (tenant_id, source_ip)      WHERE source_ip IS NOT NULL;
CREATE INDEX ix_alerts_tenant_destination_ip ON alerts (tenant_id, destination_ip) WHERE destination_ip IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Intelligence reports (DRAFT → PUBLISHED; a published report is immutable)
-- ---------------------------------------------------------------------------
CREATE SEQUENCE intel_report_number_seq;

CREATE TABLE intel_reports (
    id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID         NOT NULL REFERENCES tenants (id),
    number       BIGINT       NOT NULL DEFAULT nextval('intel_report_number_seq'),
    reference    VARCHAR(20)  GENERATED ALWAYS AS ('TIR-' || lpad(number::text, 6, '0')) STORED,
    title        VARCHAR(200) NOT NULL,
    summary      VARCHAR(2000),
    body         TEXT,
    tlp          VARCHAR(10)  NOT NULL DEFAULT 'AMBER',
    status       VARCHAR(20)  NOT NULL DEFAULT 'DRAFT',
    actor_id     UUID,
    campaign_id  UUID,
    author_id    UUID         NOT NULL,
    published_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version      BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT uq_intel_reports_number UNIQUE (number),
    CONSTRAINT uq_intel_reports_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fk_intel_reports_actor    FOREIGN KEY (tenant_id, actor_id)    REFERENCES threat_actors (tenant_id, id),
    CONSTRAINT fk_intel_reports_campaign FOREIGN KEY (tenant_id, campaign_id) REFERENCES campaigns (tenant_id, id),
    CONSTRAINT fk_intel_reports_author   FOREIGN KEY (tenant_id, author_id)   REFERENCES users (tenant_id, id),
    CONSTRAINT ck_intel_reports_tlp CHECK (tlp IN ('CLEAR', 'GREEN', 'AMBER', 'RED')),
    CONSTRAINT ck_intel_reports_status CHECK (status IN ('DRAFT', 'PUBLISHED')),
    CONSTRAINT ck_intel_reports_published CHECK (
        (status = 'PUBLISHED') = (published_at IS NOT NULL)
        AND (status <> 'PUBLISHED' OR (summary IS NOT NULL AND body IS NOT NULL)))
);
CREATE INDEX ix_intel_reports_tenant_updated ON intel_reports (tenant_id, updated_at DESC);

CREATE TABLE intel_report_indicators (
    tenant_id    UUID NOT NULL,
    report_id    UUID NOT NULL,
    indicator_id UUID NOT NULL,

    PRIMARY KEY (report_id, indicator_id),
    CONSTRAINT fk_intel_report_indicators_report
        FOREIGN KEY (tenant_id, report_id) REFERENCES intel_reports (tenant_id, id),
    CONSTRAINT fk_intel_report_indicators_indicator
        FOREIGN KEY (tenant_id, indicator_id) REFERENCES indicators (tenant_id, id)
);
CREATE INDEX ix_intel_report_indicators_indicator ON intel_report_indicators (indicator_id);

-- ---------------------------------------------------------------------------
-- New permission: curate threat intelligence. Intel analysts, managers and owners.
-- ---------------------------------------------------------------------------
INSERT INTO permissions (code, description) VALUES
    ('intel.manage', 'Create and curate indicators, threat actors, campaigns and intelligence reports; run enrichment');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
  FROM roles r JOIN permissions p ON p.code = 'intel.manage'
 WHERE r.code IN ('PLATFORM_OWNER', 'SOC_MANAGER', 'THREAT_INTEL_ANALYST');

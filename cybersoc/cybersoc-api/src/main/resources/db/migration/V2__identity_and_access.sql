-- V2: Identity, role-based access control, refresh sessions and audit log.

-- ---------------------------------------------------------------------------
-- Users
-- ---------------------------------------------------------------------------
CREATE TABLE users (
    id                    UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             UUID         NOT NULL REFERENCES tenants (id),
    email                 VARCHAR(254) NOT NULL,
    display_name          VARCHAR(120) NOT NULL,
    password_hash         VARCHAR(100) NOT NULL,          -- BCrypt ($2a$12$...), never plaintext
    status                VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE',
    failed_login_attempts INTEGER      NOT NULL DEFAULT 0,
    locked_until          TIMESTAMPTZ,
    last_login_at         TIMESTAMPTZ,
    password_changed_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
    version               BIGINT       NOT NULL DEFAULT 0,

    CONSTRAINT ck_users_status          CHECK (status IN ('ACTIVE', 'DISABLED')),
    CONSTRAINT ck_users_failed_attempts CHECK (failed_login_attempts >= 0),
    CONSTRAINT ck_users_email_format    CHECK (email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$')
);

-- Login is by email across the platform, so email is unique case-insensitively.
CREATE UNIQUE INDEX uq_users_email_lower ON users (lower(email));
CREATE INDEX ix_users_tenant ON users (tenant_id);

-- ---------------------------------------------------------------------------
-- Roles and permissions (platform-wide catalogue)
-- ---------------------------------------------------------------------------
CREATE TABLE roles (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    code        VARCHAR(50)  NOT NULL,
    name        VARCHAR(100) NOT NULL,
    description VARCHAR(500) NOT NULL,
    CONSTRAINT uq_roles_code        UNIQUE (code),
    CONSTRAINT ck_roles_code_format CHECK (code ~ '^[A-Z][A-Z0-9_]*$')
);

CREATE TABLE permissions (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    code        VARCHAR(100) NOT NULL,
    description VARCHAR(500) NOT NULL,
    CONSTRAINT uq_permissions_code        UNIQUE (code),
    CONSTRAINT ck_permissions_code_format CHECK (code ~ '^[a-z]+\.[a-z]+$')
);

CREATE TABLE role_permissions (
    role_id       UUID NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions (id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE user_roles (
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles (id),
    PRIMARY KEY (user_id, role_id)
);
CREATE INDEX ix_user_roles_role ON user_roles (role_id);

-- ---------------------------------------------------------------------------
-- Refresh sessions: one row per issued refresh token (only its SHA-256 hash is stored)
-- ---------------------------------------------------------------------------
CREATE TABLE refresh_sessions (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    family_id           UUID        NOT NULL,             -- all rotations of one login share this
    token_hash          VARCHAR(64) NOT NULL,             -- hex SHA-256 of the opaque token
    expires_at          TIMESTAMPTZ NOT NULL,             -- idle expiry of this token
    absolute_expires_at TIMESTAMPTZ NOT NULL,             -- hard cap for the whole family
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at          TIMESTAMPTZ,
    revoked_reason      VARCHAR(20),
    replaced_by_id      UUID REFERENCES refresh_sessions (id),
    ip_address          VARCHAR(45),
    user_agent          VARCHAR(512),

    CONSTRAINT uq_refresh_sessions_token_hash UNIQUE (token_hash),
    CONSTRAINT ck_refresh_sessions_token_hash CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_refresh_sessions_reason
        CHECK (revoked_reason IN ('ROTATED', 'LOGOUT', 'REUSE_DETECTED', 'USER_DISABLED')),
    CONSTRAINT ck_refresh_sessions_revocation
        CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)),
    CONSTRAINT ck_refresh_sessions_expiry
        CHECK (expires_at <= absolute_expires_at)
);
CREATE INDEX ix_refresh_sessions_user   ON refresh_sessions (user_id);
CREATE INDEX ix_refresh_sessions_family ON refresh_sessions (family_id);

-- ---------------------------------------------------------------------------
-- Audit log (append-only by convention: the application never updates or deletes rows)
-- ---------------------------------------------------------------------------
CREATE TABLE audit_logs (
    id            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID         REFERENCES tenants (id),    -- null for unknown-user login failures
    actor_user_id UUID         REFERENCES users (id) ON DELETE SET NULL,
    actor_email   VARCHAR(254),
    action        VARCHAR(80)  NOT NULL,
    outcome       VARCHAR(10)  NOT NULL,
    target_type   VARCHAR(50),
    target_id     VARCHAR(100),
    ip_address    VARCHAR(45),
    user_agent    VARCHAR(512),
    trace_id      VARCHAR(64),
    details       JSONB,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT ck_audit_logs_outcome CHECK (outcome IN ('SUCCESS', 'FAILURE'))
);
CREATE INDEX ix_audit_logs_tenant_created ON audit_logs (tenant_id, created_at DESC);
CREATE INDEX ix_audit_logs_actor          ON audit_logs (actor_user_id);

-- ---------------------------------------------------------------------------
-- Role / permission catalogue (reference data, required in every environment)
-- ---------------------------------------------------------------------------
INSERT INTO roles (code, name, description) VALUES
    ('PLATFORM_OWNER',       'Platform Owner',              'Full control of the platform and all security operations.'),
    ('SOC_MANAGER',          'SOC Manager',                 'Leads the SOC: oversees alerts and incidents, approves playbooks, manages users.'),
    ('TIER1_ANALYST',        'Tier 1 Analyst',              'Triages, assigns and closes alerts.'),
    ('TIER2_RESPONDER',      'Tier 2 Incident Responder',   'Investigates escalations and runs incident response and containment.'),
    ('THREAT_HUNTER',        'Threat Hunter',               'Proactively hunts for threats across telemetry.'),
    ('DETECTION_ENGINEER',   'Detection Engineer',          'Builds, tests and deploys detection rules.'),
    ('THREAT_INTEL_ANALYST', 'Threat Intelligence Analyst', 'Curates indicators, threat actors and campaigns.'),
    ('AUDITOR',              'Read-only Auditor',           'Read-only access to security operations and the audit trail.');

INSERT INTO permissions (code, description) VALUES
    ('dashboard.read',      'View the security command center dashboard'),
    ('alerts.read',         'View alerts'),
    ('alerts.assign',       'Assign alerts to analysts'),
    ('alerts.close',        'Close or dispose alerts'),
    ('incidents.read',      'View incidents'),
    ('incidents.update',    'Update incidents'),
    ('incidents.contain',   'Request and perform containment actions'),
    ('investigations.read', 'View investigations'),
    ('intel.read',          'View threat intelligence'),
    ('playbooks.approve',   'Approve playbook executions'),
    ('detections.deploy',   'Deploy detection rules'),
    ('users.manage',        'Manage users and role assignments'),
    ('audit.read',          'Read the audit log');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('PLATFORM_OWNER', 'dashboard.read'), ('PLATFORM_OWNER', 'alerts.read'), ('PLATFORM_OWNER', 'alerts.assign'),
    ('PLATFORM_OWNER', 'alerts.close'), ('PLATFORM_OWNER', 'incidents.read'), ('PLATFORM_OWNER', 'incidents.update'),
    ('PLATFORM_OWNER', 'incidents.contain'), ('PLATFORM_OWNER', 'investigations.read'), ('PLATFORM_OWNER', 'intel.read'),
    ('PLATFORM_OWNER', 'playbooks.approve'), ('PLATFORM_OWNER', 'detections.deploy'), ('PLATFORM_OWNER', 'users.manage'),
    ('PLATFORM_OWNER', 'audit.read'),

    ('SOC_MANAGER', 'dashboard.read'), ('SOC_MANAGER', 'alerts.read'), ('SOC_MANAGER', 'alerts.assign'),
    ('SOC_MANAGER', 'alerts.close'), ('SOC_MANAGER', 'incidents.read'), ('SOC_MANAGER', 'incidents.update'),
    ('SOC_MANAGER', 'incidents.contain'), ('SOC_MANAGER', 'investigations.read'), ('SOC_MANAGER', 'intel.read'),
    ('SOC_MANAGER', 'playbooks.approve'), ('SOC_MANAGER', 'users.manage'), ('SOC_MANAGER', 'audit.read'),

    ('TIER1_ANALYST', 'dashboard.read'), ('TIER1_ANALYST', 'alerts.read'), ('TIER1_ANALYST', 'alerts.assign'),
    ('TIER1_ANALYST', 'alerts.close'), ('TIER1_ANALYST', 'incidents.read'), ('TIER1_ANALYST', 'intel.read'),

    ('TIER2_RESPONDER', 'dashboard.read'), ('TIER2_RESPONDER', 'alerts.read'), ('TIER2_RESPONDER', 'alerts.assign'),
    ('TIER2_RESPONDER', 'alerts.close'), ('TIER2_RESPONDER', 'incidents.read'), ('TIER2_RESPONDER', 'incidents.update'),
    ('TIER2_RESPONDER', 'incidents.contain'), ('TIER2_RESPONDER', 'investigations.read'), ('TIER2_RESPONDER', 'intel.read'),

    ('THREAT_HUNTER', 'dashboard.read'), ('THREAT_HUNTER', 'alerts.read'), ('THREAT_HUNTER', 'incidents.read'),
    ('THREAT_HUNTER', 'investigations.read'), ('THREAT_HUNTER', 'intel.read'),

    ('DETECTION_ENGINEER', 'dashboard.read'), ('DETECTION_ENGINEER', 'alerts.read'), ('DETECTION_ENGINEER', 'intel.read'),
    ('DETECTION_ENGINEER', 'detections.deploy'),

    ('THREAT_INTEL_ANALYST', 'dashboard.read'), ('THREAT_INTEL_ANALYST', 'alerts.read'),
    ('THREAT_INTEL_ANALYST', 'incidents.read'), ('THREAT_INTEL_ANALYST', 'investigations.read'),
    ('THREAT_INTEL_ANALYST', 'intel.read'),

    ('AUDITOR', 'dashboard.read'), ('AUDITOR', 'alerts.read'), ('AUDITOR', 'incidents.read'),
    ('AUDITOR', 'investigations.read'), ('AUDITOR', 'intel.read'), ('AUDITOR', 'audit.read')
) AS m (role_code, permission_code)
JOIN roles r       ON r.code = m.role_code
JOIN permissions p ON p.code = m.permission_code;

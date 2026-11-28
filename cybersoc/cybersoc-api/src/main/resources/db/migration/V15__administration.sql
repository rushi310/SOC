-- V15: Administration (Phase 13): invited users and one-time password links, tenant-scoped custom roles, tenant
-- settings and suspension, and the administration permissions. V1–V14 are never edited.

-- ---------------------------------------------------------------------------
-- Users: INVITED (created by an administrator, waiting for their activation link)
-- ---------------------------------------------------------------------------
ALTER TABLE users DROP CONSTRAINT ck_users_status;
ALTER TABLE users ADD CONSTRAINT ck_users_status CHECK (status IN ('ACTIVE', 'INVITED', 'DISABLED'));

-- One-time links to set a password (activation of an invited user, or a reset issued by an administrator).
-- Only the SHA-256 of the token is stored; the token itself is shown once to the administrator.
CREATE TABLE password_tokens (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID        NOT NULL,
    user_id     UUID        NOT NULL,
    purpose     VARCHAR(10) NOT NULL,
    token_hash  VARCHAR(64) NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    created_by  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT uq_password_tokens_hash UNIQUE (token_hash),
    CONSTRAINT fk_password_tokens_user FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_password_tokens_creator FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT ck_password_tokens_purpose CHECK (purpose IN ('ACTIVATION', 'RESET')),
    CONSTRAINT ck_password_tokens_hash CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_password_tokens_once CHECK (used_at IS NULL OR revoked_at IS NULL),
    CONSTRAINT ck_password_tokens_expiry CHECK (expires_at > created_at)
);
CREATE INDEX ix_password_tokens_user ON password_tokens (user_id) WHERE used_at IS NULL AND revoked_at IS NULL;

ALTER TABLE refresh_sessions DROP CONSTRAINT ck_refresh_sessions_reason;
ALTER TABLE refresh_sessions ADD CONSTRAINT ck_refresh_sessions_reason CHECK (revoked_reason IN (
    'ROTATED', 'LOGOUT', 'REUSE_DETECTED', 'USER_DISABLED', 'PASSWORD_CHANGED', 'ADMIN_REVOKED', 'TENANT_SUSPENDED'));

-- ---------------------------------------------------------------------------
-- Roles: system roles (tenant_id NULL, read-only) and custom roles of one tenant (code CUSTOM_…)
-- ---------------------------------------------------------------------------
ALTER TABLE roles
    ADD COLUMN tenant_id  UUID REFERENCES tenants (id),
    ADD COLUMN created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN version    BIGINT      NOT NULL DEFAULT 0;
ALTER TABLE roles DROP CONSTRAINT uq_roles_code;
CREATE UNIQUE INDEX uq_roles_system_code ON roles (code) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX uq_roles_tenant_code ON roles (tenant_id, code) WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX uq_roles_tenant_name ON roles (tenant_id, lower(name)) WHERE tenant_id IS NOT NULL;
ALTER TABLE roles ADD CONSTRAINT ck_roles_custom_code CHECK (tenant_id IS NULL OR code LIKE 'CUSTOM\_%');

-- A user can only hold system roles and custom roles of their own tenant (second line of defence behind the service).
CREATE FUNCTION check_user_role_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM roles r JOIN users u ON u.id = NEW.user_id
                WHERE r.id = NEW.role_id AND r.tenant_id IS NOT NULL AND r.tenant_id <> u.tenant_id) THEN
        RAISE EXCEPTION 'role % belongs to another tenant', NEW.role_id USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tr_user_roles_tenant BEFORE INSERT OR UPDATE ON user_roles
    FOR EACH ROW EXECUTE FUNCTION check_user_role_tenant();

-- ---------------------------------------------------------------------------
-- Tenants: settings, platform operator flag and suspension
-- ---------------------------------------------------------------------------
ALTER TABLE tenants
    ADD COLUMN environment         VARCHAR(20) NOT NULL DEFAULT 'PRODUCTION',
    ADD COLUMN password_min_length SMALLINT    NOT NULL DEFAULT 12,
    ADD COLUMN operator            BOOLEAN     NOT NULL DEFAULT FALSE,
    ADD COLUMN suspended_at        TIMESTAMPTZ,
    ADD COLUMN suspended_reason    VARCHAR(500),
    ADD COLUMN version             BIGINT      NOT NULL DEFAULT 0,
    ADD CONSTRAINT ck_tenants_environment CHECK (environment IN ('PRODUCTION', 'STAGING', 'DEVELOPMENT', 'DEMO')),
    ADD CONSTRAINT ck_tenants_password_length CHECK (password_min_length BETWEEN 12 AND 64),
    ADD CONSTRAINT ck_tenants_suspension CHECK (
        (status = 'SUSPENDED') = (suspended_at IS NOT NULL) AND (status <> 'SUSPENDED' OR suspended_reason IS NOT NULL)),
    -- The platform operator tenant can never be suspended (it administers the others).
    ADD CONSTRAINT ck_tenants_operator_active CHECK (NOT operator OR status = 'ACTIVE');

-- ---------------------------------------------------------------------------
-- Permissions
-- ---------------------------------------------------------------------------
INSERT INTO permissions (code, description) VALUES
    ('roles.manage',   'Create, edit and delete custom roles of the organisation'),
    ('tenant.manage',  'Change the organisation''s settings'),
    ('tenants.manage', 'Create, suspend and reactivate organisations (platform operator only)'),
    ('system.read',    'View system status: version, migrations, schedulers and data volumes');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('PLATFORM_OWNER', 'roles.manage'), ('PLATFORM_OWNER', 'tenant.manage'), ('PLATFORM_OWNER', 'tenants.manage'),
    ('PLATFORM_OWNER', 'system.read'),
    ('SOC_MANAGER', 'roles.manage'), ('SOC_MANAGER', 'system.read'),
    ('AUDITOR', 'system.read')
) AS m (role_code, permission_code)
JOIN roles r       ON r.code = m.role_code AND r.tenant_id IS NULL
JOIN permissions p ON p.code = m.permission_code;

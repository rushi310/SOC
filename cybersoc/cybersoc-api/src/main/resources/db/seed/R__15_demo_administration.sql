-- Synthetic administration data for LOCAL development and tests only. Never loaded in prod.
-- The demo tenant becomes the platform operator; a second, fully separate demo tenant (Northwind Labs) shows tenant
-- isolation in the browser; a custom role and an invited user show role and user administration.
-- Passwords come from the demo_password placeholder (only BCrypt hashes are stored). Runs once per database.

DO $$
DECLARE
    v_tenant    UUID;
    v_northwind UUID;
    v_owner     UUID;
    v_role      UUID;
    v_now       TIMESTAMPTZ := now();
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM tenants WHERE slug = 'northwind-labs') THEN
        RETURN;
    END IF;
    SELECT id INTO v_owner FROM users WHERE tenant_id = v_tenant AND email = 'owner@cybersoc.example';

    UPDATE tenants SET operator = TRUE, environment = 'DEMO' WHERE id = v_tenant;

    -- A custom role: asset stewards maintain the inventory and see exposures, nothing else.
    INSERT INTO roles (code, name, description, tenant_id)
    VALUES ('CUSTOM_ASSET_STEWARD', 'Asset steward', 'Maintains the asset inventory and follows its exposures.', v_tenant)
    RETURNING id INTO v_role;
    INSERT INTO role_permissions (role_id, permission_id)
    SELECT v_role, id FROM permissions
     WHERE code IN ('dashboard.read', 'assets.read', 'assets.manage', 'exposures.read', 'reports.read');

    -- An invited user (no usable password until an administrator issues an activation link).
    INSERT INTO users (tenant_id, email, display_name, password_hash, status)
    VALUES (v_tenant, 'new.steward@cybersoc.example', 'Robin Vale', crypt(gen_random_uuid()::text, gen_salt('bf', 12)), 'INVITED')
    ON CONFLICT ((lower(email))) DO NOTHING;
    INSERT INTO user_roles (user_id, role_id)
    SELECT id, v_role FROM users WHERE lower(email) = 'new.steward@cybersoc.example'
    ON CONFLICT DO NOTHING;

    -- Second organisation with its own users, assets and alerts.
    INSERT INTO tenants (slug, name, environment) VALUES ('northwind-labs', 'Northwind Labs (Demo)', 'STAGING')
    RETURNING id INTO v_northwind;
    INSERT INTO users (tenant_id, email, display_name, password_hash)
    VALUES (v_northwind, 'owner@northwind.example', 'Kai Northwind', crypt('${demo_password}', gen_salt('bf', 12))),
           (v_northwind, 'analyst@northwind.example', 'Lee Northwind', crypt('${demo_password}', gen_salt('bf', 12)))
    ON CONFLICT ((lower(email))) DO NOTHING;
    INSERT INTO user_roles (user_id, role_id)
    SELECT u.id, r.id FROM users u JOIN roles r ON r.tenant_id IS NULL
       AND r.code = CASE u.email WHEN 'owner@northwind.example' THEN 'PLATFORM_OWNER' ELSE 'TIER1_ANALYST' END
     WHERE u.tenant_id = v_northwind
    ON CONFLICT DO NOTHING;

    INSERT INTO assets (tenant_id, hostname, asset_type, criticality, ip_address, status, last_seen_at, environment,
                        data_classification, owner_team, tags, first_seen_at)
    VALUES (v_northwind, 'nw-web-01', 'APPLICATION', 'HIGH', '10.90.0.10', 'ACTIVE', v_now, 'STAGING', 'INTERNAL', 'Web',
            ARRAY['web'], v_now - interval '30 days'),
           (v_northwind, 'nw-db-01', 'SERVER', 'CRITICAL', '10.90.0.20', 'ACTIVE', v_now, 'STAGING', 'CONFIDENTIAL', 'Data',
            ARRAY['database'], v_now - interval '30 days'),
           (v_northwind, 'nw-ws-001', 'ENDPOINT', 'MEDIUM', '10.90.1.5', 'ACTIVE', v_now, 'CORPORATE', 'INTERNAL', 'IT',
            ARRAY['workstation'], v_now - interval '30 days');
    INSERT INTO alerts (tenant_id, title, severity, status, source, source_ip, detected_at)
    VALUES (v_northwind, 'Northwind: suspicious login', 'HIGH', 'NEW', 'SIEM', '10.90.1.5', v_now - interval '2 hours'),
           (v_northwind, 'Northwind: port scan', 'MEDIUM', 'NEW', 'FIREWALL', '198.51.100.20', v_now - interval '5 hours'),
           (v_northwind, 'Northwind: malware blocked', 'LOW', 'NEW', 'EDR', '10.90.1.5', v_now - interval '1 day');
    INSERT INTO asset_links (tenant_id, asset_id, alert_id, origin, linked_at)
    SELECT v_northwind, a.id, al.id, 'AUTOMATIC', al.detected_at
      FROM alerts al JOIN assets a ON a.tenant_id = al.tenant_id AND a.ip_address = al.source_ip
     WHERE al.tenant_id = v_northwind;

    INSERT INTO audit_logs (tenant_id, actor_user_id, actor_email, action, outcome, target_type, target_id, details, created_at)
    VALUES (v_tenant, v_owner, 'owner@cybersoc.example', 'TENANT_CREATED', 'SUCCESS', 'tenant', v_northwind::text,
            jsonb_build_object('slug', 'northwind-labs', 'seeded', true), v_now - interval '7 days'),
           (v_tenant, v_owner, 'owner@cybersoc.example', 'ROLE_CREATED', 'SUCCESS', 'role', v_role::text,
            jsonb_build_object('code', 'CUSTOM_ASSET_STEWARD', 'seeded', true), v_now - interval '6 days');
END $$;

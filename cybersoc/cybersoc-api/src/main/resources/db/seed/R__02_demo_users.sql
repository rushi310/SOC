-- Synthetic demo users for LOCAL development and tests only. Never loaded in prod.
-- Emails use the reserved .example TLD so they can never belong to a real person.
--
-- No password and no password hash is committed. The password comes from the Flyway placeholder
-- demo_password (DEMO_USER_PASSWORD in the git-ignored infrastructure/docker/.env; a random value in tests)
-- and is hashed here with BCrypt (pgcrypto, cost 12, unique salt per user), so only hashes reach the database.
-- Existing users are left untouched (DO NOTHING): changing DEMO_USER_PASSWORD affects new databases only.
--
-- The placeholder must stay inside a plain '...' literal: Flyway does not substitute placeholders inside
-- PostgreSQL dollar quotes ($tag$...$tag$). AuthenticationIT signs in as a seeded user to guard this.
-- (DEMO_USER_PASSWORD therefore must not contain a single quote; see .env.example.)

CREATE EXTENSION IF NOT EXISTS pgcrypto;

INSERT INTO users (tenant_id, email, display_name, password_hash)
SELECT t.id, u.email, u.display_name, crypt('${demo_password}', gen_salt('bf', 12))
FROM tenants t
CROSS JOIN (VALUES
    ('owner@cybersoc.example',           'Alex Morgan'),
    ('manager@cybersoc.example',         'Priya Raman'),
    ('tier1@cybersoc.example',           'Jordan Kim'),
    ('tier2@cybersoc.example',           'Sam Ortiz'),
    ('hunter@cybersoc.example',          'Taylor Brooks'),
    ('detection@cybersoc.example',       'Chris Novak'),
    ('intel@cybersoc.example',           'Riley Chen'),
    ('auditor@cybersoc.example',         'Dana Fischer'),
    ('analyst.lee@cybersoc.example',     'Casey Lee'),
    ('analyst.patel@cybersoc.example',   'Avery Patel'),
    ('responder.silva@cybersoc.example', 'Jamie Silva'),
    ('analyst.ng@cybersoc.example',      'Morgan Ng')
) AS u (email, display_name)
WHERE t.slug = 'enterprise-soc'
ON CONFLICT ((lower(email))) DO NOTHING;

INSERT INTO user_roles (user_id, role_id)
SELECT usr.id, r.id
FROM (VALUES
    ('owner@cybersoc.example',           'PLATFORM_OWNER'),
    ('manager@cybersoc.example',         'SOC_MANAGER'),
    ('tier1@cybersoc.example',           'TIER1_ANALYST'),
    ('tier2@cybersoc.example',           'TIER2_RESPONDER'),
    ('hunter@cybersoc.example',          'THREAT_HUNTER'),
    ('detection@cybersoc.example',       'DETECTION_ENGINEER'),
    ('intel@cybersoc.example',           'THREAT_INTEL_ANALYST'),
    ('auditor@cybersoc.example',         'AUDITOR'),
    ('analyst.lee@cybersoc.example',     'TIER1_ANALYST'),
    ('analyst.patel@cybersoc.example',   'TIER1_ANALYST'),
    ('responder.silva@cybersoc.example', 'TIER2_RESPONDER'),
    ('analyst.ng@cybersoc.example',      'TIER1_ANALYST')
) AS m (email, role_code)
JOIN users usr ON lower(usr.email) = m.email
JOIN roles r   ON r.code = m.role_code
ON CONFLICT DO NOTHING;

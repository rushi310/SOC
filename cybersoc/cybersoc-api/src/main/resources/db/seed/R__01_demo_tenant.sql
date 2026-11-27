-- Repeatable seed (R__): synthetic demo data for LOCAL development only.
-- Loaded only when db/seed is on spring.flyway.locations (see application-local.yml and the test profile).
-- Idempotent: safe to re-run whenever this file changes.

INSERT INTO tenants (slug, name)
VALUES ('enterprise-soc', 'Enterprise SOC (Demo)')
ON CONFLICT (slug) DO NOTHING;

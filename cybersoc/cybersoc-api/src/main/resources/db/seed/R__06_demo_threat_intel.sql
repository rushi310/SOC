-- Synthetic threat intelligence for LOCAL development and tests only. Never loaded in prod.
-- Fictional actors and campaigns; indicators use documentation values only (RFC 5737 IPs, .example domains, the
-- SHA-256 of the empty string). Scores here are demo values, not real intelligence.
-- Runs once per database: it does nothing if the demo tenant already has an indicator.

DO $$
DECLARE
    v_tenant   UUID;
    v_intel    UUID;
    v_actor1   UUID;
    v_actor2   UUID;
    v_camp1    UUID;
    v_camp2    UUID;
    v_report   UUID;
    v_inv      UUID;
    v_t0       TIMESTAMPTZ := now() - interval '10 days';
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM indicators WHERE tenant_id = v_tenant) THEN
        RETURN;
    END IF;
    SELECT id INTO v_intel FROM users WHERE tenant_id = v_tenant AND email = 'intel@cybersoc.example';
    IF v_intel IS NULL THEN
        RETURN;
    END IF;

    INSERT INTO threat_actors (tenant_id, name, aliases, motivation, sophistication, description, first_seen, last_seen,
                               created_by, created_at, updated_at)
    VALUES (v_tenant, 'Glass Heron', '["GH-01", "Paper Crane"]', 'FINANCIAL', 'HIGH',
            'Fictional demo actor. Runs invoice-themed phishing and drops a beaconing loader.',
            DATE '2025-03-01', CURRENT_DATE - 2, v_intel, v_t0, v_t0)
    RETURNING id INTO v_actor1;
    INSERT INTO threat_actors (tenant_id, name, aliases, motivation, sophistication, description, first_seen,
                               created_by, created_at, updated_at)
    VALUES (v_tenant, 'Copper Lynx', '["CL"]', 'ESPIONAGE', 'ADVANCED',
            'Fictional demo actor. Targets engineering staff with credential-harvesting pages.',
            DATE '2024-08-15', v_intel, v_t0, v_t0)
    RETURNING id INTO v_actor2;

    INSERT INTO campaigns (tenant_id, name, actor_id, status, objective, description, first_seen, created_by,
                           created_at, updated_at)
    VALUES (v_tenant, 'Operation Paper Lantern', v_actor1, 'ACTIVE', 'Initial access through fake invoices',
            'Invoice lures lead to a loader that beacons to cdn-update.example every 60 seconds.',
            CURRENT_DATE - 30, v_intel, v_t0, v_t0)
    RETURNING id INTO v_camp1;
    INSERT INTO campaigns (tenant_id, name, actor_id, status, objective, first_seen, last_seen, created_by,
                           created_at, updated_at)
    VALUES (v_tenant, 'Quiet Bridge', v_actor2, 'DORMANT', 'Credential harvesting against engineering',
            DATE '2025-01-10', DATE '2025-06-30', v_intel, v_t0, v_t0)
    RETURNING id INTO v_camp2;

    INSERT INTO indicators (tenant_id, type, value, hash_algorithm, reputation, confidence, score_source, status, tlp,
                            description, tags, source, actor_id, campaign_id, first_seen, last_seen, created_by,
                            created_at, updated_at)
    VALUES
        (v_tenant, 'IP_ADDRESS', '203.0.113.45', NULL, 88, 80, 'ANALYST', 'ACTIVE', 'AMBER',
         'Beacon destination of the Paper Lantern loader.', '["c2", "loader"]', 'Analyst', v_actor1, v_camp1,
         v_t0, now() - interval '1 day', v_intel, v_t0, v_t0),
        (v_tenant, 'DOMAIN', 'cdn-update.example', NULL, 82, 75, 'ANALYST', 'ACTIVE', 'AMBER',
         'TLS SNI used by the loader.', '["c2"]', 'Analyst', v_actor1, v_camp1, v_t0, now() - interval '1 day',
         v_intel, v_t0, v_t0),
        (v_tenant, 'URL', 'https://invoices-portal.example/view', NULL, 74, 65, 'ANALYST', 'ACTIVE', 'GREEN',
         'Landing page of the invoice lure.', '["phishing"]', 'Analyst', v_actor1, v_camp1, v_t0, NULL,
         v_intel, v_t0, v_t0),
        (v_tenant, 'FILE_HASH', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'SHA256', 50, 0,
         'NONE', 'ACTIVE', 'AMBER', 'updater.exe from the finance workstation (not yet enriched).', '["loader"]',
         'Investigation (demo data)', v_actor1, v_camp1, NULL, NULL, v_intel, v_t0, v_t0),
        (v_tenant, 'IP_ADDRESS', '198.51.100.23', NULL, 61, 55, 'ANALYST', 'ACTIVE', 'AMBER',
         'Hosting node seen with Quiet Bridge credential pages.', '["phishing", "hosting"]', 'Analyst', v_actor2,
         v_camp2, v_t0, NULL, v_intel, v_t0, v_t0),
        (v_tenant, 'DOMAIN', 'sso-login.example', NULL, 35, 60, 'ANALYST', 'REVOKED', 'GREEN',
         'Withdrawn: turned out to be a legitimate partner domain.', '[]', 'Analyst', NULL, NULL, NULL, NULL,
         v_intel, v_t0, v_t0),
        (v_tenant, 'IP_ADDRESS', '192.0.2.200', NULL, 50, 0, 'NONE', 'ACTIVE', 'CLEAR',
         'Scanner seen at the perimeter; awaiting enrichment.', '["scanner"]', 'Analyst', NULL, NULL, NULL, NULL,
         v_intel, v_t0, v_t0);

    -- Link the C2 indicators to the beaconing investigation (seeded by R__05), if it exists.
    SELECT id INTO v_inv FROM investigations
     WHERE tenant_id = v_tenant AND title = 'Beaconing from finance workstation' LIMIT 1;
    IF v_inv IS NOT NULL THEN
        INSERT INTO investigation_indicators (tenant_id, investigation_id, indicator_id, linked_by, linked_at)
        SELECT v_tenant, v_inv, id, v_intel, v_t0 + interval '9 days'
          FROM indicators WHERE tenant_id = v_tenant AND value IN ('203.0.113.45', 'cdn-update.example');
    END IF;

    INSERT INTO intel_reports (tenant_id, title, summary, body, tlp, status, actor_id, campaign_id, author_id,
                               published_at, created_at, updated_at)
    VALUES (v_tenant, 'Paper Lantern: invoice lures and a 60-second beacon',
            'Glass Heron is running an invoice-themed phishing wave that installs a loader beaconing to cdn-update.example.',
            'Summary of observed behaviour (fictional demo report).' || chr(10) || chr(10)
                || '1. Lure: e-mail from billing@invoices-portal.example linking to the invoice page.' || chr(10)
                || '2. Payload: unsigned updater.exe in %APPDATA%.' || chr(10)
                || '3. C2: HTTPS to cdn-update.example (203.0.113.45) every 60 s with under 1 s jitter.' || chr(10)
                || chr(10) || 'Recommended: block the indicators below and hunt for the beacon interval in proxy logs.',
            'AMBER', 'PUBLISHED', v_actor1, v_camp1, v_intel, now() - interval '2 days', v_t0, now() - interval '2 days')
    RETURNING id INTO v_report;
    INSERT INTO intel_report_indicators (tenant_id, report_id, indicator_id)
    SELECT v_tenant, v_report, id FROM indicators WHERE tenant_id = v_tenant AND campaign_id = v_camp1;

    INSERT INTO intel_reports (tenant_id, title, summary, tlp, status, actor_id, author_id, created_at, updated_at)
    VALUES (v_tenant, 'Copper Lynx tradecraft update (draft)', 'Work in progress.', 'RED', 'DRAFT', v_actor2, v_intel,
            now() - interval '1 day', now() - interval '1 day');
END $$;

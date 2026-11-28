-- Synthetic vulnerability and exposure data for LOCAL development and tests only. Never loaded in prod.
-- The catalogue uses SYN- identifiers: these are invented, not real CVEs. Findings on the generated inventory follow the
-- same deterministic rule as SimulatedScanner, so a SIMULATED rescan reports them as "seen again" instead of new.
-- Risk scores are computed by the application (maintenance job shortly after start-up), not here.
-- Runs once per database (guard: the demo tenant already has a catalogue).

DO $$
DECLARE
    v_tenant  UUID;
    v_manager UUID;
    v_tier2   UUID;
    v_owner   UUID;
    v_now     TIMESTAMPTZ := now();
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM vulnerabilities WHERE tenant_id = v_tenant) THEN
        RETURN;
    END IF;
    SELECT id INTO v_owner   FROM users WHERE tenant_id = v_tenant AND email = 'owner@cybersoc.example';
    SELECT id INTO v_manager FROM users WHERE tenant_id = v_tenant AND email = 'manager@cybersoc.example';
    SELECT id INTO v_tier2   FROM users WHERE tenant_id = v_tenant AND email = 'tier2@cybersoc.example';
    IF v_manager IS NULL OR v_tier2 IS NULL OR v_owner IS NULL
       OR NOT EXISTS (SELECT 1 FROM assets WHERE tenant_id = v_tenant AND hostname = 'web-portal-01') THEN
        RETURN;
    END IF;

    INSERT INTO vulnerabilities (tenant_id, external_id, title, description, cvss_score, severity, known_exploited,
                                 affected_product, affected_types, remediation, published_on, created_by, created_at, updated_at)
    VALUES
        (v_tenant, 'SYN-2026-0001', 'Remote code execution in web template engine', 'Crafted template input runs code on the server (synthetic).',
         9.8, 'CRITICAL', TRUE, 'Simulated web framework 4.x', ARRAY['APPLICATION', 'SERVER'], 'Upgrade the framework to 4.9.2 or later.', current_date - 40, v_owner, v_now - interval '40 days', v_now - interval '40 days'),
        (v_tenant, 'SYN-2026-0002', 'VPN gateway authentication bypass', 'Unauthenticated access to the management interface (synthetic).',
         9.1, 'CRITICAL', TRUE, 'Simulated VPN appliance 7.2', ARRAY['NETWORK'], 'Apply firmware 7.2.6; restrict management access.', current_date - 25, v_owner, v_now - interval '25 days', v_now - interval '25 days'),
        (v_tenant, 'SYN-2026-0003', 'Privilege escalation in print spooler service', 'A local user can gain SYSTEM rights (synthetic).',
         7.8, 'HIGH', TRUE, 'Simulated OS print service', ARRAY['ENDPOINT', 'SERVER'], 'Install the monthly security update; disable the spooler where unused.', current_date - 90, v_owner, v_now - interval '90 days', v_now - interval '90 days'),
        (v_tenant, 'SYN-2026-0004', 'Outdated TLS library with weak ciphers', 'Legacy cipher suites enabled (synthetic).',
         5.9, 'MEDIUM', FALSE, 'Simulated TLS library 1.0', ARRAY['SERVER', 'APPLICATION', 'CLOUD'], 'Upgrade the library and disable legacy suites.', current_date - 200, v_owner, v_now - interval '200 days', v_now - interval '200 days'),
        (v_tenant, 'SYN-2026-0005', 'Browser use-after-free', 'Visiting a crafted page can run code (synthetic).',
         8.8, 'HIGH', FALSE, 'Simulated browser 120', ARRAY['ENDPOINT'], 'Update the browser to the latest version.', current_date - 15, v_owner, v_now - interval '15 days', v_now - interval '15 days'),
        (v_tenant, 'SYN-2026-0006', 'Directory service delegation weakness', 'Unconstrained delegation allows ticket theft (synthetic).',
         8.1, 'HIGH', FALSE, 'Simulated directory service', ARRAY['SERVER', 'IDENTITY'], 'Remove unconstrained delegation; enable protected users.', current_date - 120, v_owner, v_now - interval '120 days', v_now - interval '120 days'),
        (v_tenant, 'SYN-2026-0007', 'Container runtime escape', 'A container can write to the host file system (synthetic).',
         8.6, 'HIGH', FALSE, 'Simulated container runtime 1.6', ARRAY['CLOUD'], 'Upgrade the runtime to 1.6.9.', current_date - 60, v_owner, v_now - interval '60 days', v_now - interval '60 days'),
        (v_tenant, 'SYN-2026-0008', 'SSH server version disclosure', 'The banner reveals an exact version (synthetic).',
         3.7, 'LOW', FALSE, 'Simulated SSH server', ARRAY['SERVER', 'NETWORK', 'CLOUD'], 'Hide the version in the banner.', current_date - 300, v_owner, v_now - interval '300 days', v_now - interval '300 days'),
        (v_tenant, 'SYN-2026-0009', 'Office macro sandbox bypass', 'A document can leave the macro sandbox (synthetic).',
         7.0, 'HIGH', FALSE, 'Simulated office suite', ARRAY['ENDPOINT'], 'Block macros from the internet; install the update.', current_date - 45, v_owner, v_now - interval '45 days', v_now - interval '45 days'),
        (v_tenant, 'SYN-2026-0010', 'SNMP default community string', 'Read access with a default community (synthetic).',
         6.5, 'MEDIUM', FALSE, 'Simulated network OS', ARRAY['NETWORK'], 'Change the community or move to SNMPv3.', current_date - 400, v_owner, v_now - interval '400 days', v_now - interval '400 days'),
        (v_tenant, 'SYN-2026-0011', 'Identity provider session fixation', 'A session identifier survives sign-in (synthetic).',
         6.1, 'MEDIUM', FALSE, 'Simulated identity provider', ARRAY['IDENTITY'], 'Enable session rotation on sign-in.', current_date - 30, v_owner, v_now - interval '30 days', v_now - interval '30 days'),
        (v_tenant, 'SYN-2026-0012', 'PDF reader heap overflow', 'A crafted PDF can crash the reader or run code (synthetic).',
         7.3, 'HIGH', FALSE, 'Simulated PDF reader 23', ARRAY['ENDPOINT'], 'Update the reader.', current_date - 70, v_owner, v_now - interval '70 days', v_now - interval '70 days');

    -- Story exposures in every workflow state -------------------------------------------------------------
    INSERT INTO exposures (tenant_id, asset_id, vulnerability_id, kind, title, details, severity, port, status, assignee_id,
                           due_at, source, first_seen_at, last_seen_at, resolution_note, resolved_at, accepted_until,
                           accepted_by, acceptance_reason, created_by, created_at, updated_at)
    SELECT v_tenant, a.id, v.id, s.kind, coalesce(s.title, v.title), s.details, coalesce(v.severity, s.severity), s.port,
           s.status, s.assignee, s.first_seen + (CASE coalesce(v.severity, s.severity) WHEN 'CRITICAL' THEN 7
               WHEN 'HIGH' THEN 30 WHEN 'MEDIUM' THEN 90 ELSE 180 END) * interval '1 day',
           s.source, s.first_seen, v_now - interval '1 day', s.note, s.resolved, s.accepted_until,
           CASE WHEN s.status = 'RISK_ACCEPTED' THEN v_manager END, s.reason, v_manager, s.first_seen, v_now - interval '1 day'
      FROM (VALUES
        ('web-portal-01', 'SYN-2026-0001', 'VULNERABILITY', NULL, NULL, NULL::varchar, NULL::int, 'OPEN', NULL::uuid,
         'SIMULATED_SCAN', v_now - interval '10 days', NULL, NULL::timestamptz, NULL::timestamptz, NULL),
        ('vpn-gw-01', 'SYN-2026-0002', 'VULNERABILITY', NULL, NULL, NULL, NULL, 'IN_REMEDIATION', v_tier2,
         'SIMULATED_SCAN', v_now - interval '4 days', NULL, NULL, NULL, NULL),
        ('dc-01', 'SYN-2026-0006', 'VULNERABILITY', NULL, NULL, NULL, NULL, 'RISK_ACCEPTED', NULL,
         'MANUAL', v_now - interval '50 days', NULL, NULL, v_now + interval '5 days',
         'Legacy application needs delegation until its migration in December.'),
        ('fin-ws-042', 'SYN-2026-0005', 'VULNERABILITY', NULL, NULL, NULL, NULL, 'OPEN', NULL,
         'SIMULATED_SCAN', v_now - interval '12 days', NULL, NULL, NULL, NULL),
        ('fin-ws-042', 'SYN-2026-0009', 'VULNERABILITY', NULL, NULL, NULL, NULL, 'REMEDIATED', v_tier2,
         'SIMULATED_SCAN', v_now - interval '40 days', 'Macro policy deployed; rescan clean.', v_now - interval '20 days', NULL, NULL),
        ('cloud-api-gw', NULL, 'MISCONFIGURATION', 'TLS 1.0 enabled on the public listener',
         'The partner listener still negotiates TLS 1.0.', 'MEDIUM', NULL, 'OPEN', NULL,
         'MANUAL', v_now - interval '20 days', NULL, NULL, NULL, NULL),
        ('mail-relay-01', NULL, 'EXPOSED_SERVICE', 'SMTP reachable from the internet without rate limiting',
         'Port 25 accepts unauthenticated connections from any address.', 'HIGH', 25, 'IN_REMEDIATION', v_tier2,
         'MANUAL', v_now - interval '35 days', NULL, NULL, NULL, NULL),
        ('hr-db-01', NULL, 'EXPOSED_SERVICE', 'Database port reachable from the user network',
         'Port 5432 was reachable from the office VLAN.', 'HIGH', 5432, 'REMEDIATED', v_tier2,
         'MANUAL', v_now - interval '60 days', 'Firewall rule restricted to the application subnet.', v_now - interval '45 days', NULL, NULL),
        ('build-01', NULL, 'MISCONFIGURATION', 'Build agent runs as administrator',
         'Expected: unprivileged service account.', 'LOW', NULL, 'FALSE_POSITIVE', NULL,
         'MANUAL', v_now - interval '25 days', 'The agent uses a constrained service account; the scanner misread the group.',
         v_now - interval '24 days', NULL, NULL)
      ) AS s (hostname, external_id, kind, title, details, severity, port, status, assignee, source, first_seen, note,
              resolved, accepted_until, reason)
      JOIN assets a ON a.tenant_id = v_tenant AND a.hostname = s.hostname
      LEFT JOIN vulnerabilities v ON v.tenant_id = v_tenant AND v.external_id = s.external_id;

    -- Generated inventory: the SimulatedScanner rule, with deterministic workflow states ---------------------
    INSERT INTO exposures (tenant_id, asset_id, vulnerability_id, kind, title, severity, status, assignee_id, due_at, source,
                           first_seen_at, last_seen_at, resolution_note, resolved_at, created_at, updated_at)
    SELECT v_tenant, x.asset_id, x.vuln_id, 'VULNERABILITY', x.title, x.severity, x.status,
           CASE WHEN x.status = 'IN_REMEDIATION' THEN v_tier2 END,
           x.first_seen + (CASE x.severity WHEN 'CRITICAL' THEN 7 WHEN 'HIGH' THEN 30 WHEN 'MEDIUM' THEN 90 ELSE 180 END) * interval '1 day',
           'SIMULATED_SCAN', x.first_seen, greatest(x.first_seen, v_now - interval '2 days'),
           CASE WHEN x.status = 'REMEDIATED' THEN 'Patched; verified by rescan.' END,
           CASE WHEN x.status = 'REMEDIATED' THEN least(v_now - interval '1 hour', x.first_seen + (3 + x.h % 25) * interval '1 day') END,
           x.first_seen, x.first_seen
      FROM (SELECT a.id AS asset_id, v.id AS vuln_id, v.title, v.severity,
                   abs(hashtext(a.hostname || v.external_id)) AS h,
                   v_now - (abs(hashtext(a.hostname || v.external_id || 'seen')) % 120) * interval '1 day' AS first_seen,
                   CASE WHEN abs(hashtext(a.hostname || v.external_id || 'st')) % 10 < 6 THEN 'OPEN'
                        WHEN abs(hashtext(a.hostname || v.external_id || 'st')) % 10 < 8 THEN 'REMEDIATED'
                        ELSE 'IN_REMEDIATION' END AS status
              FROM assets a JOIN vulnerabilities v ON v.tenant_id = a.tenant_id AND a.asset_type = ANY (v.affected_types)
             WHERE a.tenant_id = v_tenant AND a.status = 'ACTIVE'
               AND ('x' || substr(md5(a.hostname || '|' || v.external_id), 1, 4))::bit(16)::int % 100 < 12
               AND NOT EXISTS (SELECT 1 FROM exposures e WHERE e.asset_id = a.id AND e.vulnerability_id = v.id)) x;

    -- History: creation, and the status change of every exposure that is no longer open -----------------------
    INSERT INTO exposure_events (tenant_id, exposure_id, event_type, actor_user_id, to_value, note, created_at)
    SELECT v_tenant, id, 'CREATED', created_by, 'OPEN',
           CASE WHEN source = 'SIMULATED_SCAN' THEN 'Found by a SIMULATED scan' END, first_seen_at
      FROM exposures WHERE tenant_id = v_tenant;
    INSERT INTO exposure_events (tenant_id, exposure_id, event_type, actor_user_id, from_value, to_value, note, created_at)
    SELECT v_tenant, id, 'STATUS_CHANGED', coalesce(assignee_id, v_manager), 'OPEN', status,
           coalesce(resolution_note, acceptance_reason), coalesce(resolved_at, first_seen_at + interval '1 day')
      FROM exposures WHERE tenant_id = v_tenant AND status <> 'OPEN';

    INSERT INTO exposure_scans (tenant_id, asset_id, simulated, started_by, started_at, assets_scanned, new_findings, seen_again)
    SELECT v_tenant, NULL, TRUE, v_tier2, v_now - interval '2 days', count(DISTINCT a.id),
           (SELECT count(*) FROM exposures WHERE tenant_id = v_tenant AND source = 'SIMULATED_SCAN'), 0
      FROM assets a WHERE a.tenant_id = v_tenant AND a.status = 'ACTIVE';
END $$;

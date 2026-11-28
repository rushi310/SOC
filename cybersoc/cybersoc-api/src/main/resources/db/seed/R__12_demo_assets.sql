-- Synthetic asset inventory data for LOCAL development and tests only. Never loaded in prod.
-- Gives the generated V3 inventory owners, classifications and environments, adds the named assets of the demo story
-- (finance workstation, domain controller, internet-facing portal ...), links them to the seeded alerts, incident and
-- investigation, and stores one SIMULATED discovery run with candidates waiting for review.
-- All addresses are private (RFC 1918) or documentation ranges. Runs once per database (guard: fin-ws-042 exists).

DO $$
DECLARE
    v_tenant  UUID;
    v_owner   UUID;
    v_manager UUID;
    v_tier2   UUID;
    v_hunter  UUID;
    v_fin     UUID;
    v_run     UUID;
    v_inv     UUID;
    v_now     TIMESTAMPTZ := now();
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM assets WHERE tenant_id = v_tenant AND hostname = 'fin-ws-042') THEN
        RETURN;
    END IF;
    SELECT id INTO v_owner   FROM users WHERE tenant_id = v_tenant AND email = 'owner@cybersoc.example';
    SELECT id INTO v_manager FROM users WHERE tenant_id = v_tenant AND email = 'manager@cybersoc.example';
    SELECT id INTO v_tier2   FROM users WHERE tenant_id = v_tenant AND email = 'tier2@cybersoc.example';
    SELECT id INTO v_hunter  FROM users WHERE tenant_id = v_tenant AND email = 'hunter@cybersoc.example';
    IF v_manager IS NULL OR v_tier2 IS NULL OR v_hunter IS NULL OR v_owner IS NULL THEN
        RETURN;
    END IF;

    -- Generated inventory: environment, OS, owning team, classification and tags derived from the host name -----
    UPDATE assets a SET
        first_seen_at = coalesce(a.first_seen_at, a.created_at),
        environment = CASE WHEN a.hostname LIKE 'ws-%' THEN 'CORPORATE'
                           WHEN abs(hashtext(a.hostname)) % 10 = 0 THEN 'STAGING'
                           WHEN abs(hashtext(a.hostname)) % 10 = 1 THEN 'DEVELOPMENT' ELSE 'PRODUCTION' END,
        operating_system = CASE a.asset_type
                               WHEN 'ENDPOINT' THEN (ARRAY['Windows 11 Enterprise', 'Windows 10 Enterprise', 'macOS 15'])[1 + abs(hashtext(a.hostname)) % 3]
                               WHEN 'SERVER'   THEN (ARRAY['Windows Server 2022', 'Ubuntu 22.04 LTS', 'RHEL 9', 'Windows Server 2016'])[1 + abs(hashtext(a.hostname)) % 4]
                               WHEN 'CLOUD'    THEN (ARRAY['Ubuntu 24.04 LTS', 'Amazon Linux 2023', 'Container-optimised OS'])[1 + abs(hashtext(a.hostname)) % 3]
                               ELSE 'Simulated network OS 9' END,
        owner_team = CASE a.asset_type WHEN 'ENDPOINT' THEN 'Workplace IT' WHEN 'SERVER' THEN 'Infrastructure'
                                       WHEN 'CLOUD' THEN 'Cloud Platform' ELSE 'Network Operations' END,
        business_unit = (ARRAY['Finance', 'Engineering', 'Sales', 'Operations', 'Human Resources'])[1 + abs(hashtext(a.hostname || 'bu')) % 5],
        data_classification = CASE WHEN abs(hashtext(a.hostname || 'dc')) % 20 = 0 THEN 'RESTRICTED'
                                   WHEN abs(hashtext(a.hostname || 'dc')) % 5 = 0 THEN 'CONFIDENTIAL'
                                   WHEN abs(hashtext(a.hostname || 'dc')) % 7 = 0 THEN 'PUBLIC' ELSE 'INTERNAL' END,
        internet_facing = (a.asset_type IN ('CLOUD', 'NETWORK') AND abs(hashtext(a.hostname || 'if')) % 8 = 0),
        tags = CASE a.asset_type WHEN 'ENDPOINT' THEN ARRAY['workstation'] WHEN 'SERVER' THEN ARRAY['server']
                                 WHEN 'CLOUD' THEN ARRAY['cloud'] ELSE ARRAY['network'] END
     WHERE a.tenant_id = v_tenant;

    -- Story assets (named in alerts, investigations and telemetry of earlier seeds) -----------------------------
    INSERT INTO assets (tenant_id, hostname, asset_type, criticality, ip_address, status, last_seen_at, description,
                        operating_system, environment, data_classification, business_unit, location, owner_id, owner_team,
                        internet_facing, tags, source, first_seen_at, created_by, created_at, updated_at)
    VALUES
        (v_tenant, 'fin-ws-042', 'ENDPOINT', 'HIGH', '10.20.1.42', 'ACTIVE', v_now - interval '5 minutes',
         'Finance analyst workstation; processes payment files.', 'Windows 11 Enterprise', 'CORPORATE', 'CONFIDENTIAL',
         'Finance', 'HQ floor 3', v_manager, 'Finance IT', FALSE, ARRAY['finance', 'workstation'], 'MANUAL',
         v_now - interval '400 days', v_owner, v_now - interval '400 days', v_now - interval '3 days'),
        (v_tenant, 'dc-01', 'SERVER', 'CRITICAL', '10.20.0.10', 'ACTIVE', v_now - interval '2 minutes',
         'Primary Active Directory domain controller.', 'Windows Server 2022', 'PRODUCTION', 'RESTRICTED',
         'Operations', 'HQ data room', v_owner, 'Identity Services', FALSE, ARRAY['tier0', 'identity', 'server'],
         'MANUAL', v_now - interval '900 days', v_owner, v_now - interval '900 days', v_now - interval '30 days'),
        (v_tenant, 'web-portal-01', 'APPLICATION', 'CRITICAL', '10.30.0.20', 'ACTIVE', v_now - interval '1 minute',
         'Customer self-service portal (payment card data in scope).', 'Ubuntu 22.04 LTS', 'PRODUCTION', 'RESTRICTED',
         'Sales', 'DMZ', v_manager, 'Digital Channels', TRUE, ARRAY['pci', 'dmz', 'web'], 'MANUAL',
         v_now - interval '600 days', v_owner, v_now - interval '600 days', v_now - interval '10 days'),
        (v_tenant, 'vpn-gw-01', 'NETWORK', 'CRITICAL', '10.30.0.2', 'ACTIVE', v_now - interval '1 minute',
         'Remote-access VPN gateway.', 'Simulated network OS 9', 'PRODUCTION', 'CONFIDENTIAL',
         'Operations', 'DMZ', v_owner, 'Network Operations', TRUE, ARRAY['dmz', 'remote-access'], 'MANUAL',
         v_now - interval '700 days', v_owner, v_now - interval '700 days', v_now - interval '60 days'),
        (v_tenant, 'hr-db-01', 'SERVER', 'HIGH', '10.20.2.15', 'ACTIVE', v_now - interval '10 minutes',
         'HR database (employee records).', 'RHEL 9', 'PRODUCTION', 'RESTRICTED',
         'Human Resources', 'HQ data room', v_manager, 'Data Platform', FALSE, ARRAY['database', 'pii'], 'MANUAL',
         v_now - interval '500 days', v_owner, v_now - interval '500 days', v_now - interval '20 days'),
        (v_tenant, 'mail-relay-01', 'SERVER', 'HIGH', '10.30.0.25', 'ACTIVE', v_now - interval '3 minutes',
         'Outbound mail relay.', 'Ubuntu 22.04 LTS', 'PRODUCTION', 'INTERNAL',
         'Operations', 'DMZ', NULL, 'Messaging', TRUE, ARRAY['dmz', 'email'], 'MANUAL',
         v_now - interval '800 days', v_owner, v_now - interval '800 days', v_now - interval '90 days'),
        (v_tenant, 'build-01', 'SERVER', 'MEDIUM', '10.40.0.5', 'ACTIVE', v_now - interval '1 hour',
         'CI build agent.', 'Ubuntu 24.04 LTS', 'DEVELOPMENT', 'INTERNAL',
         'Engineering', 'Cloud region 1', NULL, 'Developer Productivity', FALSE, ARRAY['ci'], 'MANUAL',
         v_now - interval '200 days', v_owner, v_now - interval '200 days', v_now - interval '15 days'),
        (v_tenant, 'cloud-api-gw', 'CLOUD', 'HIGH', '10.200.4.10', 'ACTIVE', v_now - interval '2 minutes',
         'Public API gateway in front of the partner API.', 'Managed gateway', 'PRODUCTION', 'CONFIDENTIAL',
         'Engineering', 'Cloud region 1', v_manager, 'Cloud Platform', TRUE, ARRAY['cloud', 'api'], 'MANUAL',
         v_now - interval '300 days', v_owner, v_now - interval '300 days', v_now - interval '5 days'),
        (v_tenant, 'idp-corp', 'IDENTITY', 'CRITICAL', NULL, 'ACTIVE', v_now - interval '1 minute',
         'Corporate identity provider tenant (SIMULATED).', NULL, 'PRODUCTION', 'RESTRICTED',
         'Operations', 'SaaS', v_owner, 'Identity Services', TRUE, ARRAY['tier0', 'identity'], 'MANUAL',
         v_now - interval '900 days', v_owner, v_now - interval '900 days', v_now - interval '30 days')
    ON CONFLICT (tenant_id, hostname) DO NOTHING;

    INSERT INTO asset_events (tenant_id, asset_id, event_type, actor_user_id, details, created_at)
    SELECT v_tenant, id, 'CREATED', v_owner, jsonb_build_object('hostname', hostname), created_at
      FROM assets WHERE tenant_id = v_tenant AND created_by = v_owner;

    SELECT id INTO v_fin FROM assets WHERE tenant_id = v_tenant AND hostname = 'fin-ws-042';

    -- Links: the beaconing investigation, its alerts and incident -----------------------------------------------
    SELECT id INTO v_inv FROM investigations WHERE tenant_id = v_tenant AND title = 'Beaconing from finance workstation';
    IF v_inv IS NOT NULL THEN
        INSERT INTO asset_links (tenant_id, asset_id, investigation_id, origin, note, linked_by, linked_at)
        VALUES (v_tenant, v_fin, v_inv, 'MANUAL', 'Beaconing source', v_hunter, v_now - interval '3 days')
        ON CONFLICT DO NOTHING;
        INSERT INTO asset_links (tenant_id, asset_id, alert_id, origin, note, linked_by, linked_at)
        SELECT v_tenant, v_fin, ia.alert_id, 'MANUAL', 'Host named in the alert', v_hunter, v_now - interval '3 days'
          FROM investigation_alerts ia WHERE ia.investigation_id = v_inv
        ON CONFLICT DO NOTHING;
        INSERT INTO asset_links (tenant_id, asset_id, incident_id, origin, note, linked_by, linked_at)
        SELECT v_tenant, v_fin, ii.incident_id, 'MANUAL', 'Affected host', v_tier2, v_now - interval '2 days'
          FROM investigation_incidents ii WHERE ii.investigation_id = v_inv
        ON CONFLICT DO NOTHING;
        INSERT INTO asset_events (tenant_id, asset_id, event_type, actor_user_id, details, created_at)
        SELECT v_tenant, v_fin, 'LINKED', v_hunter, jsonb_build_object('type', 'INVESTIGATION', 'reference', reference),
               v_now - interval '3 days'
          FROM investigations WHERE id = v_inv;
    END IF;

    -- A few open alerts on the internet-facing portal and the domain controller
    INSERT INTO asset_links (tenant_id, asset_id, alert_id, origin, linked_by, linked_at)
    SELECT v_tenant, a.id, x.id, 'AUTOMATIC', NULL, x.detected_at
      FROM assets a
      CROSS JOIN LATERAL (SELECT al.id, al.detected_at FROM alerts al
                           WHERE al.tenant_id = v_tenant AND al.status <> 'CLOSED'
                             AND al.title IN ('Port scan detected from external host', 'Brute force activity against VPN gateway',
                                              'Privileged account used outside business hours')
                           ORDER BY abs(hashtext(al.id::text || a.hostname)) LIMIT 2) x
     WHERE a.tenant_id = v_tenant AND a.hostname IN ('web-portal-01', 'vpn-gw-01', 'dc-01')
    ON CONFLICT DO NOTHING;

    -- Alerts that name a seeded asset's address are linked automatically, as for new alerts.
    INSERT INTO asset_links (tenant_id, asset_id, alert_id, origin, linked_at)
    SELECT v_tenant, a.id, al.id, 'AUTOMATIC', al.detected_at
      FROM alerts al JOIN assets a ON a.tenant_id = al.tenant_id AND a.status = 'ACTIVE'
       AND (a.ip_address = al.source_ip OR a.ip_address = al.destination_ip)
     WHERE al.tenant_id = v_tenant
    ON CONFLICT DO NOTHING;

    -- One SIMULATED discovery run over the finance subnet ----------------------------------------------------
    INSERT INTO asset_discovery_runs (tenant_id, source, scope, simulated, started_by, started_at, finished_at,
                                      found_count, new_count, matched_count)
    VALUES (v_tenant, 'SIM_NETWORK_SCAN', '10.20.1.0/24', TRUE, v_tier2, v_now - interval '1 day',
            v_now - interval '1 day', 4, 3, 1)
    RETURNING id INTO v_run;
    INSERT INTO asset_discovery_results (tenant_id, run_id, hostname, ip_address, asset_type, operating_system, outcome,
                                         review_status, asset_id, reviewed_by, reviewed_at)
    VALUES
        (v_tenant, v_run, 'fin-ws-042', '10.20.1.42', 'ENDPOINT', 'Windows 11 Enterprise', 'MATCHED', 'UPDATED', v_fin, NULL, NULL),
        (v_tenant, v_run, 'printer-fin-01', '10.20.1.200', 'ENDPOINT', 'Embedded firmware', 'NEW', 'PENDING', NULL, NULL, NULL),
        (v_tenant, v_run, 'kiosk-lobby-02', '10.20.1.77', 'ENDPOINT', 'Windows 11 IoT', 'NEW', 'PENDING', NULL, NULL, NULL),
        (v_tenant, v_run, 'lab-srv-temp', '10.20.1.150', 'SERVER', 'Ubuntu 24.04 LTS', 'NEW', 'IGNORED', NULL, v_tier2,
         v_now - interval '20 hours');
    INSERT INTO asset_events (tenant_id, asset_id, event_type, actor_user_id, details, created_at)
    SELECT v_tenant, v_fin, 'SEEN', v_tier2, jsonb_build_object('run', reference, 'source', source), started_at
      FROM asset_discovery_runs WHERE id = v_run;
END $$;

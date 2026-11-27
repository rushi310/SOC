-- Synthetic integration configuration for LOCAL development and tests only. Never loaded in prod.
-- Gives the eight demo connectors (R__03) their SIMULATED connector settings, adds a simulated threat-intelligence
-- service for playbook lookups, and a short health history. URLs use reserved .example hosts; no secret is seeded.
-- "DNS Security" is in simulated OUTAGE (health DOWN) and "Cloud Audit Trail" TRANSIENT (health DEGRADED).
-- Runs once per database: it does nothing if the demo tenant already has a threat-intelligence connector.

DO $$
DECLARE
    v_tenant UUID;
    v_owner  UUID;
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM integrations WHERE tenant_id = v_tenant AND connector_type = 'SIM_THREAT_INTEL') THEN
        RETURN;
    END IF;
    SELECT id INTO v_owner FROM users WHERE tenant_id = v_tenant AND email = 'owner@cybersoc.example';

    UPDATE integrations SET config = jsonb_build_object('baseUrl', 'https://siem.corp.example', 'index', 'soc-alerts',
               'failureMode', 'NONE', 'latencyMs', '140')
     WHERE tenant_id = v_tenant AND connector_type = 'SIM_SIEM';
    UPDATE integrations SET config = jsonb_build_object('baseUrl', 'https://edr.corp.example', 'tenantName', 'corp',
               'failureMode', 'NONE', 'latencyMs', '95')
     WHERE tenant_id = v_tenant AND connector_type = 'SIM_EDR';
    UPDATE integrations SET config = jsonb_build_object('baseUrl', 'https://ngfw.corp.example', 'policyName', 'soc-quarantine',
               'failureMode', 'NONE', 'latencyMs', '60')
     WHERE tenant_id = v_tenant AND connector_type = 'SIM_FIREWALL';
    UPDATE integrations SET config = jsonb_build_object('baseUrl', 'https://idp.corp.example', 'domain', 'corp.example',
               'failureMode', 'NONE', 'latencyMs', '110')
     WHERE tenant_id = v_tenant AND connector_type = 'SIM_IDP';
    UPDATE integrations SET config = jsonb_build_object('baseUrl', 'https://mailgw.corp.example', 'failureMode', 'NONE',
               'latencyMs', '180')
     WHERE tenant_id = v_tenant AND connector_type = 'SIM_EMAIL';
    UPDATE integrations SET config = jsonb_build_object('baseUrl', 'https://cloudlogs.corp.example', 'format', 'CLOUD',
               'failureMode', 'TRANSIENT', 'latencyMs', '300')
     WHERE tenant_id = v_tenant AND name = 'Cloud Audit Trail';
    UPDATE integrations SET config = jsonb_build_object('baseUrl', 'https://ids.corp.example', 'format', 'NETWORK',
               'failureMode', 'NONE', 'latencyMs', '75')
     WHERE tenant_id = v_tenant AND name = 'Network IDS';
    UPDATE integrations SET config = jsonb_build_object('baseUrl', 'https://dnsfilter.corp.example', 'format', 'DNS',
               'failureMode', 'OUTAGE', 'latencyMs', '120'),
           health_message = 'SIMULATED: https://dnsfilter.corp.example did not respond (simulated outage).',
           consecutive_failures = 12, health_checked_at = now() - interval '4 minutes'
     WHERE tenant_id = v_tenant AND name = 'DNS Security';
    UPDATE integrations SET health_message = 'SIMULATED: connection test passed (no real system was contacted).',
           health_checked_at = now() - interval '4 minutes'
     WHERE tenant_id = v_tenant AND health_checked_at IS NULL AND status = 'HEALTHY';
    UPDATE integrations SET health_message = 'SIMULATED: intermittent timeouts; 1 of 3 test requests failed.',
           health_checked_at = now() - interval '4 minutes'
     WHERE tenant_id = v_tenant AND name = 'Cloud Audit Trail';

    INSERT INTO integrations (tenant_id, name, category, connector_type, vendor, status, simulated, config,
                              health_message, health_checked_at, created_by)
    VALUES (v_tenant, 'Threat Intel Service', 'THREAT_INTEL', 'SIM_THREAT_INTEL', 'Threat intelligence service (simulated)',
            'HEALTHY', TRUE, jsonb_build_object('baseUrl', 'https://ti.example', 'feedName', 'community',
            'failureMode', 'NONE', 'latencyMs', '200'),
            'SIMULATED: connection test passed (no real system was contacted).', now() - interval '4 minutes', v_owner)
    ON CONFLICT (tenant_id, name) DO NOTHING;

    -- Health history: one check every 5 minutes for the last hour
    INSERT INTO integration_health_checks (tenant_id, integration_id, status, latency_ms, message, simulated, checked_at)
    SELECT i.tenant_id, i.id,
           CASE WHEN i.status = 'DISABLED' THEN 'DOWN' ELSE i.status END,
           CASE i.status WHEN 'DEGRADED' THEN 1200 + (n * 37) % 400 WHEN 'DOWN' THEN 5000 ELSE 60 + (n * 13) % 90 END,
           coalesce(i.health_message, 'SIMULATED health check'), TRUE, now() - (n * interval '5 minutes')
      FROM integrations i, generate_series(1, 12) AS n
     WHERE i.tenant_id = v_tenant;
END $$;

-- Synthetic reports and dashboards for LOCAL development and tests only. Never loaded in prod.
-- Scheduled reports run in the local profile; "Daily critical alerts" is due at start-up, so a scheduled run appears
-- within a minute. Runs once per database (guard: the demo tenant already has a report).

DO $$
DECLARE
    v_tenant  UUID;
    v_manager UUID;
    v_auditor UUID;
    v_now     TIMESTAMPTZ := now();
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM report_definitions WHERE tenant_id = v_tenant) THEN
        RETURN;
    END IF;
    SELECT id INTO v_manager FROM users WHERE tenant_id = v_tenant AND email = 'manager@cybersoc.example';
    SELECT id INTO v_auditor FROM users WHERE tenant_id = v_tenant AND email = 'owner@cybersoc.example';
    IF v_manager IS NULL OR v_auditor IS NULL THEN
        RETURN;
    END IF;

    INSERT INTO report_definitions (tenant_id, name, description, report_type, parameters, schedule, schedule_hour,
                                    schedule_day, next_run_at, shared, owner_id, created_at, updated_at)
    VALUES
        (v_tenant, 'Daily critical alerts', 'Critical and high alerts of the last day, by source.', 'ALERT_SUMMARY',
         '{"periodDays": 1, "severities": ["CRITICAL", "HIGH"], "limit": 50}', 'DAILY', 6, NULL, v_now - interval '1 minute',
         TRUE, v_manager, v_now - interval '30 days', v_now - interval '30 days'),
        (v_tenant, 'Weekly SOC performance', 'Detection and response times, SLA and analyst workload.', 'SOC_PERFORMANCE',
         '{"periodDays": 7, "limit": 50}', 'WEEKLY', 7, 1,
         date_trunc('week', v_now) + interval '1 week' + interval '7 hours', TRUE, v_manager, v_now - interval '60 days',
         v_now - interval '60 days'),
        (v_tenant, 'Monthly exposure posture', 'Open exposures, SLA breaches and the riskiest assets.', 'EXPOSURE_SUMMARY',
         '{"periodDays": 30, "limit": 25}', 'MONTHLY', 6, 1,
         date_trunc('month', v_now) + interval '1 month' + interval '6 hours', TRUE, v_manager, v_now - interval '90 days',
         v_now - interval '90 days'),
        (v_tenant, 'Asset inventory export', 'Every active asset with owner, classification and risk.', 'ASSET_INVENTORY',
         '{"periodDays": 30, "limit": 500}', 'NONE', 6, NULL, NULL, TRUE, v_manager, v_now - interval '20 days',
         v_now - interval '20 days'),
        (v_tenant, 'Audit activity review', 'Monthly review of audited actions (owner only).', 'AUDIT_ACTIVITY',
         '{"periodDays": 30, "limit": 50}', 'NONE', 6, NULL, NULL, FALSE, v_auditor, v_now - interval '10 days',
         v_now - interval '10 days');

    INSERT INTO dashboards (tenant_id, name, description, owner_id, shared, widgets, created_at, updated_at)
    VALUES (v_tenant, 'SOC manager overview', 'Alerts, incidents, exposure and audit at a glance.', v_manager, TRUE, '[
        {"key": "alerts", "title": "Alerts this week", "reportType": "ALERT_SUMMARY", "periodDays": 7, "severities": [], "view": "METRICS", "wide": true},
        {"key": "alert-severity", "title": "Alerts by severity (7 d)", "reportType": "ALERT_SUMMARY", "periodDays": 7, "severities": [], "view": "CHART", "wide": false},
        {"key": "exposure", "title": "Open exposures by severity", "reportType": "EXPOSURE_SUMMARY", "periodDays": 30, "severities": [], "view": "CHART", "wide": false},
        {"key": "risky-assets", "title": "Riskiest assets", "reportType": "EXPOSURE_SUMMARY", "periodDays": 30, "severities": [], "view": "TABLE", "wide": false},
        {"key": "incidents", "title": "Incidents (30 d)", "reportType": "INCIDENT_SUMMARY", "periodDays": 30, "severities": [], "view": "METRICS", "wide": false},
        {"key": "audit", "title": "Audit activity (7 d)", "reportType": "AUDIT_ACTIVITY", "periodDays": 7, "severities": [], "view": "CHART", "wide": true}
    ]', v_now - interval '14 days', v_now - interval '14 days');
END $$;

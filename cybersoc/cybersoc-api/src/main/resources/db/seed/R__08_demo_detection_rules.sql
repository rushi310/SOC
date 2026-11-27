-- Synthetic detection-engineering data for LOCAL development and tests only. Never loaded in prod.
-- Six rules in every lifecycle state, with versions, ATT&CK mapping, test cases, test runs and a timeline:
--   DET-1 Encoded PowerShell          ACTIVE, version 2 deployed (version 1 was too narrow)
--   DET-2 Password spray               ACTIVE
--   DET-3 Known C2 domain lookup        ACTIVE (matches the Batch 4 beaconing investigation)
--   DET-4 Rundll32 from a temp folder   DRAFT, not tested yet
--   DET-5 Large outbound transfer      DISABLED (too noisy)
--   DET-6 LSASS dump                   DRAFT, tested and ready to deploy
-- Runs once per database: it does nothing if the demo tenant already has a detection rule.

DO $$
DECLARE
    v_tenant   UUID;
    v_engineer UUID;
    v_hunter   UUID;
    v_rule     UUID;
    v_t0       TIMESTAMPTZ := now() - interval '10 days';
    v_from     TIMESTAMPTZ;
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM detection_rules WHERE tenant_id = v_tenant) THEN
        RETURN;
    END IF;
    SELECT id INTO v_engineer FROM users WHERE tenant_id = v_tenant AND email = 'detection@cybersoc.example';
    SELECT id INTO v_hunter   FROM users WHERE tenant_id = v_tenant AND email = 'hunter@cybersoc.example';
    IF v_engineer IS NULL OR v_hunter IS NULL THEN
        RETURN;
    END IF;
    v_from := now() - interval '7 days';

    -- DET-1 Encoded PowerShell: ACTIVE, version 2 deployed -------------------------------------------------
    INSERT INTO detection_rules (tenant_id, name, description, status, latest_version, deployed_version, owner_id,
                                 created_by, deployed_by, deployed_at, created_at, updated_at)
    VALUES (v_tenant, 'Encoded PowerShell command line',
            'PowerShell started with an encoded command, a common way to hide a payload. Scheduled inventory scripts '
            || 'use -File and are not matched.',
            'ACTIVE', 2, 2, v_engineer, v_engineer, v_engineer, v_t0 + interval '2 days', v_t0, v_t0 + interval '2 days')
    RETURNING id INTO v_rule;
    INSERT INTO detection_rule_versions (tenant_id, rule_id, version_no, query, group_by, threshold, window_minutes,
                                         severity, change_note, created_by, created_at)
    VALUES (v_tenant, v_rule, 1, 'event.type = process and process.name = powershell.exe and process.command_line contains "-encodedcommand"',
            '["host.name"]', 1, 15, 'HIGH', 'Initial version', v_engineer, v_t0),
           (v_tenant, v_rule, 2, 'event.type = process and process.name in (powershell.exe, pwsh.exe) and (process.command_line contains "-enc" or process.command_line contains "-encodedcommand")',
            '["host.name"]', 1, 15, 'HIGH', 'Also match the -enc abbreviation and PowerShell 7 (pwsh.exe)', v_engineer,
            v_t0 + interval '1 day');
    INSERT INTO detection_rule_techniques (tenant_id, rule_id, technique_id)
    VALUES (v_tenant, v_rule, 'T1059.001'), (v_tenant, v_rule, 'T1027');
    INSERT INTO detection_rule_test_cases (tenant_id, rule_id, name, event, expect_match, created_by, created_at)
    VALUES (v_tenant, v_rule, 'Office launches hidden encoded PowerShell',
            '{"event.type": "process", "process.name": "powershell.exe", "process.parent_name": "winword.exe", "process.command_line": "powershell.exe -nop -w hidden -enc SQBFAFgA"}',
            TRUE, v_engineer, v_t0),
           (v_tenant, v_rule, 'PowerShell 7 with -EncodedCommand',
            '{"event.type": "process", "process.name": "pwsh.exe", "process.command_line": "pwsh.exe -EncodedCommand RwBlAHQA"}',
            TRUE, v_engineer, v_t0 + interval '1 day'),
           (v_tenant, v_rule, 'Scheduled inventory script is not matched',
            '{"event.type": "process", "process.name": "powershell.exe", "process.command_line": "powershell.exe -File C:\\Scripts\\inventory.ps1"}',
            FALSE, v_engineer, v_t0);
    INSERT INTO detection_rule_tests (tenant_id, rule_id, version_no, passed, cases_total, cases_passed, case_results,
                                      backtest_from, backtest_to, backtest_matches, backtest_alerts, run_by, created_at)
    VALUES (v_tenant, v_rule, 1, FALSE, 3, 2, '[]', v_from, now(), 2, 2, v_engineer, v_t0 + interval '12 hours'),
           (v_tenant, v_rule, 2, TRUE, 3, 3, '[]', v_from, now(),
            (SELECT count(*) FROM telemetry_events WHERE tenant_id = v_tenant AND event_type = 'PROCESS'
                AND process_name IN ('powershell.exe', 'pwsh.exe') AND lower(command_line) LIKE '%-enc%'),
            3, v_engineer, v_t0 + interval '1 day 2 hours');
    INSERT INTO detection_rule_events (tenant_id, rule_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_rule, 'CREATED', v_engineer, 'Rule created: Encoded PowerShell command line', v_t0),
           (v_tenant, v_rule, 'TESTED', v_engineer, 'Version 1 failed: 2/3 test case(s)', v_t0 + interval '12 hours'),
           (v_tenant, v_rule, 'VERSION_CREATED', v_engineer, 'Version 2 saved: Also match the -enc abbreviation and PowerShell 7 (pwsh.exe)', v_t0 + interval '1 day'),
           (v_tenant, v_rule, 'TESTED', v_engineer, 'Version 2 passed: 3/3 test case(s)', v_t0 + interval '1 day 2 hours'),
           (v_tenant, v_rule, 'DEPLOYED', v_engineer, 'Version 2 deployed', v_t0 + interval '2 days');

    -- DET-2 Password spray: ACTIVE --------------------------------------------------------------------------
    INSERT INTO detection_rules (tenant_id, name, description, status, latest_version, deployed_version, owner_id,
                                 created_by, deployed_by, deployed_at, created_at, updated_at)
    VALUES (v_tenant, 'Password spray from a single source',
            'Ten or more failed password sign-ins from one address within ten minutes.',
            'ACTIVE', 1, 1, v_engineer, v_engineer, v_engineer, v_t0 + interval '3 days', v_t0 + interval '2 days',
            v_t0 + interval '3 days')
    RETURNING id INTO v_rule;
    INSERT INTO detection_rule_versions (tenant_id, rule_id, version_no, query, group_by, threshold, window_minutes,
                                         severity, change_note, created_by, created_at)
    VALUES (v_tenant, v_rule, 1, 'event.type = authentication and auth.outcome = failure and auth.method = password',
            '["source.ip"]', 10, 10, 'HIGH', 'Initial version', v_engineer, v_t0 + interval '2 days');
    INSERT INTO detection_rule_techniques (tenant_id, rule_id, technique_id) VALUES (v_tenant, v_rule, 'T1110.003');
    INSERT INTO detection_rule_test_cases (tenant_id, rule_id, name, event, expect_match, created_by, created_at)
    VALUES (v_tenant, v_rule, 'Failed password sign-in counts',
            '{"event.type": "authentication", "auth.outcome": "failure", "auth.method": "password", "source.ip": "203.0.113.77"}',
            TRUE, v_engineer, v_t0 + interval '2 days'),
           (v_tenant, v_rule, 'Successful sign-in does not count',
            '{"event.type": "authentication", "auth.outcome": "success", "auth.method": "password", "source.ip": "10.20.0.15"}',
            FALSE, v_engineer, v_t0 + interval '2 days');
    INSERT INTO detection_rule_tests (tenant_id, rule_id, version_no, passed, cases_total, cases_passed, case_results,
                                      backtest_from, backtest_to, backtest_matches, backtest_alerts, run_by, created_at)
    VALUES (v_tenant, v_rule, 1, TRUE, 2, 2, '[]', v_from, now(),
            (SELECT count(*) FROM telemetry_events WHERE tenant_id = v_tenant AND event_type = 'AUTHENTICATION'
                AND auth_outcome = 'FAILURE' AND lower(auth_method) = 'password'),
            2, v_engineer, v_t0 + interval '2 days 3 hours');
    INSERT INTO detection_rule_events (tenant_id, rule_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_rule, 'CREATED', v_engineer, 'Rule created: Password spray from a single source', v_t0 + interval '2 days'),
           (v_tenant, v_rule, 'TESTED', v_engineer, 'Version 1 passed: 2/2 test case(s)', v_t0 + interval '2 days 3 hours'),
           (v_tenant, v_rule, 'DEPLOYED', v_engineer, 'Version 1 deployed', v_t0 + interval '3 days');

    -- DET-3 Known C2 domain lookup: ACTIVE ----------------------------------------------------------------------
    INSERT INTO detection_rules (tenant_id, name, description, status, latest_version, deployed_version, owner_id,
                                 created_by, deployed_by, deployed_at, created_at, updated_at)
    VALUES (v_tenant, 'DNS lookup of a known C2 domain',
            'A host resolves a domain that threat intelligence attributes to command-and-control (Glass Heron).',
            'ACTIVE', 1, 1, v_engineer, v_engineer, v_engineer, v_t0 + interval '6 days', v_t0 + interval '5 days',
            v_t0 + interval '6 days')
    RETURNING id INTO v_rule;
    INSERT INTO detection_rule_versions (tenant_id, rule_id, version_no, query, group_by, threshold, window_minutes,
                                         severity, change_note, created_by, created_at)
    VALUES (v_tenant, v_rule, 1, 'event.type = dns and dns.query in (cdn-update.example, invoices-portal.example)',
            '["host.name"]', 1, 1440, 'CRITICAL', 'Initial version', v_engineer, v_t0 + interval '5 days');
    INSERT INTO detection_rule_techniques (tenant_id, rule_id, technique_id) VALUES (v_tenant, v_rule, 'T1071.004');
    INSERT INTO detection_rule_test_cases (tenant_id, rule_id, name, event, expect_match, created_by, created_at)
    VALUES (v_tenant, v_rule, 'Lookup of the C2 domain',
            '{"event.type": "dns", "dns.query": "cdn-update.example", "host.name": "fin-ws-042"}', TRUE, v_engineer,
            v_t0 + interval '5 days'),
           (v_tenant, v_rule, 'Lookup of a corporate domain',
            '{"event.type": "dns", "dns.query": "intranet.corp.example", "host.name": "fin-ws-042"}', FALSE, v_engineer,
            v_t0 + interval '5 days');
    INSERT INTO detection_rule_tests (tenant_id, rule_id, version_no, passed, cases_total, cases_passed, case_results,
                                      backtest_from, backtest_to, backtest_matches, backtest_alerts, run_by, created_at)
    VALUES (v_tenant, v_rule, 1, TRUE, 2, 2, '[]', v_from, now(),
            (SELECT count(*) FROM telemetry_events WHERE tenant_id = v_tenant AND event_type = 'DNS'
                AND dns_query IN ('cdn-update.example', 'invoices-portal.example')),
            5, v_engineer, v_t0 + interval '5 days 4 hours');
    INSERT INTO detection_rule_events (tenant_id, rule_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_rule, 'CREATED', v_engineer, 'Rule created: DNS lookup of a known C2 domain', v_t0 + interval '5 days'),
           (v_tenant, v_rule, 'TESTED', v_engineer, 'Version 1 passed: 2/2 test case(s)', v_t0 + interval '5 days 4 hours'),
           (v_tenant, v_rule, 'DEPLOYED', v_engineer, 'Version 1 deployed', v_t0 + interval '6 days');

    -- DET-4 Rundll32 from a temp folder: DRAFT, not tested ------------------------------------------------------
    INSERT INTO detection_rules (tenant_id, name, description, status, latest_version, owner_id, created_by,
                                 created_at, updated_at)
    VALUES (v_tenant, 'Rundll32 loading a DLL from a temp folder',
            'rundll32.exe executing a library from a user or Windows temp folder.',
            'DRAFT', 1, v_hunter, v_hunter, v_t0 + interval '8 days', v_t0 + interval '8 days')
    RETURNING id INTO v_rule;
    INSERT INTO detection_rule_versions (tenant_id, rule_id, version_no, query, group_by, threshold, window_minutes,
                                         severity, change_note, created_by, created_at)
    VALUES (v_tenant, v_rule, 1, 'event.type = process and process.name = rundll32.exe and process.command_line contains "\\temp\\"',
            '["host.name"]', 1, 60, 'MEDIUM', 'Initial version', v_hunter, v_t0 + interval '8 days');
    INSERT INTO detection_rule_techniques (tenant_id, rule_id, technique_id) VALUES (v_tenant, v_rule, 'T1218.011');
    INSERT INTO detection_rule_events (tenant_id, rule_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_rule, 'CREATED', v_hunter, 'Rule created: Rundll32 loading a DLL from a temp folder', v_t0 + interval '8 days');

    -- DET-5 Large outbound transfer: DISABLED -------------------------------------------------------------------
    INSERT INTO detection_rules (tenant_id, name, description, status, latest_version, deployed_version, owner_id,
                                 created_by, deployed_by, deployed_at, created_at, updated_at)
    VALUES (v_tenant, 'Large outbound transfer to the internet',
            'More than 500 MB sent to an external address in one connection.',
            'DISABLED', 1, 1, v_engineer, v_engineer, v_engineer, v_t0 + interval '1 day', v_t0, v_t0 + interval '4 days')
    RETURNING id INTO v_rule;
    INSERT INTO detection_rule_versions (tenant_id, rule_id, version_no, query, group_by, threshold, window_minutes,
                                         severity, change_note, created_by, created_at)
    VALUES (v_tenant, v_rule, 1, 'event.type = network and network.bytes_out > 500000000 and not destination.ip cidr 10.0.0.0/8',
            '["host.name"]', 1, 60, 'HIGH', 'Initial version', v_engineer, v_t0);
    INSERT INTO detection_rule_techniques (tenant_id, rule_id, technique_id)
    VALUES (v_tenant, v_rule, 'T1048'), (v_tenant, v_rule, 'T1567.002');
    INSERT INTO detection_rule_test_cases (tenant_id, rule_id, name, event, expect_match, created_by, created_at)
    VALUES (v_tenant, v_rule, '750 MB upload to an external address',
            '{"event.type": "network", "network.bytes_out": "786432000", "destination.ip": "192.0.2.80"}', TRUE,
            v_engineer, v_t0);
    INSERT INTO detection_rule_tests (tenant_id, rule_id, version_no, passed, cases_total, cases_passed, case_results,
                                      backtest_from, backtest_to, backtest_matches, backtest_alerts, run_by, created_at)
    VALUES (v_tenant, v_rule, 1, TRUE, 1, 1, '[]', v_from, now(), 1, 1, v_engineer, v_t0 + interval '20 hours');
    INSERT INTO detection_rule_events (tenant_id, rule_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_rule, 'CREATED', v_engineer, 'Rule created: Large outbound transfer to the internet', v_t0),
           (v_tenant, v_rule, 'TESTED', v_engineer, 'Version 1 passed: 1/1 test case(s)', v_t0 + interval '20 hours'),
           (v_tenant, v_rule, 'DEPLOYED', v_engineer, 'Version 1 deployed', v_t0 + interval '1 day'),
           (v_tenant, v_rule, 'DISABLED', v_engineer, 'ACTIVE → DISABLED: backups to the offsite provider trigger it; needs an allow-list',
            v_t0 + interval '4 days');

    -- DET-6 LSASS dump: DRAFT, tested, ready to deploy ----------------------------------------------------------
    INSERT INTO detection_rules (tenant_id, name, description, status, latest_version, owner_id, created_by,
                                 created_at, updated_at)
    VALUES (v_tenant, 'LSASS memory dump',
            'A dumping tool reads the memory of lsass.exe to steal credentials.',
            'DRAFT', 1, v_engineer, v_engineer, v_t0 + interval '9 days', v_t0 + interval '9 days')
    RETURNING id INTO v_rule;
    INSERT INTO detection_rule_versions (tenant_id, rule_id, version_no, query, group_by, threshold, window_minutes,
                                         severity, change_note, created_by, created_at)
    VALUES (v_tenant, v_rule, 1, 'event.type = process and process.command_line contains lsass and process.name in (procdump.exe, procdump64.exe, rundll32.exe)',
            '["host.name"]', 1, 60, 'CRITICAL', 'Initial version', v_engineer, v_t0 + interval '9 days');
    INSERT INTO detection_rule_techniques (tenant_id, rule_id, technique_id) VALUES (v_tenant, v_rule, 'T1003.001');
    INSERT INTO detection_rule_test_cases (tenant_id, rule_id, name, event, expect_match, created_by, created_at)
    VALUES (v_tenant, v_rule, 'procdump of lsass.exe',
            '{"event.type": "process", "process.name": "procdump.exe", "process.command_line": "procdump.exe -ma lsass.exe out.dmp"}',
            TRUE, v_engineer, v_t0 + interval '9 days'),
           (v_tenant, v_rule, 'procdump of another process',
            '{"event.type": "process", "process.name": "procdump.exe", "process.command_line": "procdump.exe -ma w3wp.exe"}',
            FALSE, v_engineer, v_t0 + interval '9 days');
    INSERT INTO detection_rule_tests (tenant_id, rule_id, version_no, passed, cases_total, cases_passed, case_results,
                                      backtest_from, backtest_to, backtest_matches, backtest_alerts, run_by, created_at)
    VALUES (v_tenant, v_rule, 1, TRUE, 2, 2, '[]', v_from, now(), 1, 1, v_engineer, v_t0 + interval '9 days 1 hour');
    INSERT INTO detection_rule_events (tenant_id, rule_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_rule, 'CREATED', v_engineer, 'Rule created: LSASS memory dump', v_t0 + interval '9 days'),
           (v_tenant, v_rule, 'TESTED', v_engineer, 'Version 1 passed: 2/2 test case(s)', v_t0 + interval '9 days 1 hour');
END $$;

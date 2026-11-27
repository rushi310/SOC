-- Synthetic threat-hunting data for LOCAL development and tests only. Never loaded in prod.
-- Five hunts in both states, mapped to ATT&CK, with runs whose result snapshots come from the synthetic telemetry
-- (R__07), links to the Batch 4 beaconing investigation and to detection rules promoted from hunts (R__08).
-- Runs once per database: it does nothing if the demo tenant already has a hunt.

DO $$
DECLARE
    v_tenant   UUID;
    v_hunter   UUID;
    v_manager  UUID;
    v_hunt     UUID;
    v_inv      UUID;
    v_rule     UUID;
    v_t0       TIMESTAMPTZ := now() - interval '5 days';
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM hunts WHERE tenant_id = v_tenant) THEN
        RETURN;
    END IF;
    SELECT id INTO v_hunter  FROM users WHERE tenant_id = v_tenant AND email = 'hunter@cybersoc.example';
    SELECT id INTO v_manager FROM users WHERE tenant_id = v_tenant AND email = 'manager@cybersoc.example';
    IF v_hunter IS NULL OR v_manager IS NULL THEN
        RETURN;
    END IF;

    -- Snapshot helpers: rows shaped like the API's EventRow / GroupRow --------------------------------------
    CREATE TEMP TABLE seed_event_json ON COMMIT DROP AS
    SELECT e.id, e.occurred_at, jsonb_build_object(
               'id', e.id, 'occurredAt', to_char(e.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
               'eventType', e.event_type, 'sensor', e.sensor, 'action', e.action, 'hostName', e.host_name,
               'userName', e.user_name, 'sourceIp', host(e.source_ip), 'destinationIp', host(e.destination_ip),
               'destinationPort', e.destination_port, 'protocol', e.protocol, 'bytesOut', e.bytes_out,
               'processName', e.process_name, 'commandLine', e.command_line, 'parentProcess', e.parent_process,
               'filePath', e.file_path, 'fileHash', e.file_hash, 'dnsQuery', e.dns_query,
               'authOutcome', e.auth_outcome, 'authMethod', e.auth_method, 'simulated', e.simulated) AS row,
           e.event_type, e.process_name, e.parent_process, e.dns_query, e.host_name, e.command_line, e.user_name,
           e.auth_method, e.auth_outcome
      FROM telemetry_events e WHERE e.tenant_id = v_tenant;

    -- 1. Concluded, threat found: beaconing to cdn-update.example -------------------------------------------
    INSERT INTO hunts (tenant_id, title, hypothesis, query, status, outcome, conclusion, owner_id, created_by,
                       last_run_at, concluded_at, created_at, updated_at)
    VALUES (v_tenant, 'Beaconing to cdn-update.example',
            'Glass Heron''s loader beacons to cdn-update.example. Which hosts resolve it, and how often?',
            'event.type = dns and dns.query = cdn-update.example | count by host.name',
            'CONCLUDED', 'THREAT_FOUND',
            'Only fin-ws-042 resolves the domain, hourly since the phishing e-mail. Opened an investigation and '
                || 'promoted the query to a detection rule.',
            v_hunter, v_hunter, v_t0 + interval '1 hour', v_t0 + interval '1 day', v_t0, v_t0 + interval '1 day')
    RETURNING id INTO v_hunt;
    INSERT INTO hunt_techniques (tenant_id, hunt_id, technique_id)
    VALUES (v_tenant, v_hunt, 'T1071.004'), (v_tenant, v_hunt, 'T1573');
    INSERT INTO hunt_runs (tenant_id, hunt_id, query, from_at, to_at, match_count, aggregated, truncated, duration_ms,
                           results, run_by, created_at)
    SELECT v_tenant, v_hunt, 'event.type = dns and dns.query = cdn-update.example | count by host.name',
           v_t0 - interval '7 days', v_t0 + interval '1 hour', coalesce(sum(n), 0), TRUE, FALSE, 14,
           coalesce(jsonb_agg(jsonb_build_object('keys', jsonb_build_object('host.name', host_name), 'count', n,
                    'firstSeen', to_char(first_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                    'lastSeen', to_char(last_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))), '[]'),
           v_hunter, v_t0 + interval '1 hour'
      FROM (SELECT host_name, count(*) AS n, min(occurred_at) AS first_seen, max(occurred_at) AS last_seen
              FROM seed_event_json WHERE event_type = 'DNS' AND dns_query = 'cdn-update.example'
             GROUP BY host_name) g;
    SELECT id INTO v_inv FROM investigations
     WHERE tenant_id = v_tenant AND title = 'Beaconing from finance workstation' LIMIT 1;
    IF v_inv IS NOT NULL THEN
        INSERT INTO hunt_investigations (tenant_id, hunt_id, investigation_id, linked_by, linked_at)
        VALUES (v_tenant, v_hunt, v_inv, v_hunter, v_t0 + interval '2 hours');
    END IF;
    SELECT id INTO v_rule FROM detection_rules WHERE tenant_id = v_tenant AND name = 'DNS lookup of a known C2 domain';
    IF v_rule IS NOT NULL THEN
        INSERT INTO hunt_rules (tenant_id, hunt_id, rule_id, created_by, created_at)
        VALUES (v_tenant, v_hunt, v_rule, v_hunter, v_t0 + interval '3 hours');
    END IF;
    INSERT INTO hunt_events (tenant_id, hunt_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_hunt, 'CREATED', v_hunter, 'Hunt created: Beaconing to cdn-update.example', v_t0),
           (v_tenant, v_hunt, 'RUN', v_hunter, 'Run: hourly lookups from one host', v_t0 + interval '1 hour'),
           (v_tenant, v_hunt, 'INVESTIGATIONS_LINKED', v_hunter, '1 investigation(s) linked', v_t0 + interval '2 hours'),
           (v_tenant, v_hunt, 'PROMOTED_TO_RULE', v_hunter, 'Promoted to a detection rule', v_t0 + interval '3 hours'),
           (v_tenant, v_hunt, 'CONCLUDED', v_hunter, 'Concluded: threat found', v_t0 + interval '1 day');

    -- 2. Active: Office applications spawning PowerShell --------------------------------------------------------
    INSERT INTO hunts (tenant_id, title, hypothesis, query, status, owner_id, created_by, last_run_at, created_at,
                       updated_at)
    VALUES (v_tenant, 'Office applications spawning PowerShell',
            'Macro-enabled documents start PowerShell. Any Office process with a PowerShell child is worth a look.',
            'event.type = process and process.parent_name in (winword.exe, excel.exe, outlook.exe) and process.name in (powershell.exe, pwsh.exe)',
            'ACTIVE', v_hunter, v_hunter, now() - interval '6 hours', v_t0 + interval '2 days', now() - interval '6 hours')
    RETURNING id INTO v_hunt;
    INSERT INTO hunt_techniques (tenant_id, hunt_id, technique_id)
    VALUES (v_tenant, v_hunt, 'T1059.001'), (v_tenant, v_hunt, 'T1204.002');
    INSERT INTO hunt_runs (tenant_id, hunt_id, query, from_at, to_at, match_count, aggregated, truncated, duration_ms,
                           results, run_by, created_at)
    SELECT v_tenant, v_hunt,
           'event.type = process and process.parent_name in (winword.exe, excel.exe, outlook.exe) and process.name in (powershell.exe, pwsh.exe)',
           now() - interval '7 days 6 hours', now() - interval '6 hours', count(*), FALSE, FALSE, 9,
           coalesce(jsonb_agg(row ORDER BY occurred_at DESC), '[]'), v_hunter, now() - interval '6 hours'
      FROM seed_event_json
     WHERE event_type = 'PROCESS' AND parent_process IN ('winword.exe', 'excel.exe', 'outlook.exe')
       AND process_name IN ('powershell.exe', 'pwsh.exe');
    INSERT INTO hunt_events (tenant_id, hunt_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_hunt, 'CREATED', v_hunter, 'Hunt created: Office applications spawning PowerShell', v_t0 + interval '2 days'),
           (v_tenant, v_hunt, 'RUN', v_hunter, 'Run: Office-spawned PowerShell found', now() - interval '6 hours');

    -- 3. Active: rundll32 from temp folders (promoted to the draft rule) ----------------------------------------
    INSERT INTO hunts (tenant_id, title, hypothesis, query, status, owner_id, created_by, last_run_at, created_at,
                       updated_at)
    VALUES (v_tenant, 'Rundll32 loading DLLs from temp folders',
            'Loaders drop a DLL in a temp folder and start it with rundll32. Group by host and command line to spot outliers.',
            'event.type = process and process.name = rundll32.exe | count by host.name, process.command_line',
            'ACTIVE', v_hunter, v_hunter, v_t0 + interval '3 days', v_t0 + interval '3 days', v_t0 + interval '3 days')
    RETURNING id INTO v_hunt;
    INSERT INTO hunt_techniques (tenant_id, hunt_id, technique_id) VALUES (v_tenant, v_hunt, 'T1218.011');
    INSERT INTO hunt_runs (tenant_id, hunt_id, query, from_at, to_at, match_count, aggregated, truncated, duration_ms,
                           results, run_by, created_at)
    SELECT v_tenant, v_hunt, 'event.type = process and process.name = rundll32.exe | count by host.name, process.command_line',
           v_t0 - interval '4 days', v_t0 + interval '3 days', coalesce(sum(n), 0), TRUE, FALSE, 11,
           coalesce(jsonb_agg(jsonb_build_object('keys', jsonb_build_object('host.name', host_name,
                    'process.command_line', command_line), 'count', n,
                    'firstSeen', to_char(first_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                    'lastSeen', to_char(last_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))), '[]'),
           v_hunter, v_t0 + interval '3 days'
      FROM (SELECT host_name, command_line, count(*) AS n, min(occurred_at) AS first_seen, max(occurred_at) AS last_seen
              FROM seed_event_json WHERE event_type = 'PROCESS' AND process_name = 'rundll32.exe'
             GROUP BY host_name, command_line) g;
    SELECT id INTO v_rule FROM detection_rules WHERE tenant_id = v_tenant AND name = 'Rundll32 loading a DLL from a temp folder';
    IF v_rule IS NOT NULL THEN
        INSERT INTO hunt_rules (tenant_id, hunt_id, rule_id, created_by, created_at)
        VALUES (v_tenant, v_hunt, v_rule, v_hunter, v_t0 + interval '3 days 1 hour');
    END IF;
    INSERT INTO hunt_events (tenant_id, hunt_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_hunt, 'CREATED', v_hunter, 'Hunt created: Rundll32 loading DLLs from temp folders', v_t0 + interval '3 days'),
           (v_tenant, v_hunt, 'RUN', v_hunter, 'Run: rundll32 from temp on one engineering workstation', v_t0 + interval '3 days'),
           (v_tenant, v_hunt, 'PROMOTED_TO_RULE', v_hunter, 'Promoted to a detection rule (draft)', v_t0 + interval '3 days 1 hour');

    -- 4. Active, not run yet: large uploads from servers ------------------------------------------------------
    INSERT INTO hunts (tenant_id, title, hypothesis, query, status, owner_id, created_by, created_at, updated_at)
    VALUES (v_tenant, 'Large uploads from servers',
            'Data staged on a server and sent out in bulk. Which hosts send more than 100 MB in one connection, and where to?',
            'event.type = network and network.bytes_out > 100000000 and not destination.ip cidr 10.0.0.0/8 | count by host.name, destination.ip',
            'ACTIVE', v_manager, v_manager, now() - interval '1 day', now() - interval '1 day')
    RETURNING id INTO v_hunt;
    INSERT INTO hunt_techniques (tenant_id, hunt_id, technique_id)
    VALUES (v_tenant, v_hunt, 'T1048'), (v_tenant, v_hunt, 'T1567.002');
    INSERT INTO hunt_events (tenant_id, hunt_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_hunt, 'CREATED', v_manager, 'Hunt created: Large uploads from servers', now() - interval '1 day');

    -- 5. Concluded, no findings: Kerberoasting ----------------------------------------------------------------
    INSERT INTO hunts (tenant_id, title, hypothesis, query, status, outcome, conclusion, owner_id, created_by,
                       last_run_at, concluded_at, created_at, updated_at)
    VALUES (v_tenant, 'Kerberoasting of service accounts',
            'An attacker requests service tickets for many accounts to crack them offline.',
            'event.type = authentication and auth.method = kerberos and auth.outcome = failure | count by user.name',
            'CONCLUDED', 'NO_FINDINGS', 'No account shows more Kerberos failures than the usual background.',
            v_hunter, v_hunter, v_t0 - interval '2 days', v_t0 - interval '2 days', v_t0 - interval '3 days',
            v_t0 - interval '2 days')
    RETURNING id INTO v_hunt;
    INSERT INTO hunt_techniques (tenant_id, hunt_id, technique_id) VALUES (v_tenant, v_hunt, 'T1558.003');
    INSERT INTO hunt_runs (tenant_id, hunt_id, query, from_at, to_at, match_count, aggregated, truncated, duration_ms,
                           results, run_by, created_at)
    SELECT v_tenant, v_hunt, 'event.type = authentication and auth.method = kerberos and auth.outcome = failure | count by user.name',
           v_t0 - interval '9 days', v_t0 - interval '2 days', coalesce(sum(n), 0), TRUE, FALSE, 12,
           coalesce(jsonb_agg(jsonb_build_object('keys', jsonb_build_object('user.name', user_name), 'count', n,
                    'firstSeen', to_char(first_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                    'lastSeen', to_char(last_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))), '[]'),
           v_hunter, v_t0 - interval '2 days'
      FROM (SELECT user_name, count(*) AS n, min(occurred_at) AS first_seen, max(occurred_at) AS last_seen
              FROM seed_event_json WHERE event_type = 'AUTHENTICATION' AND auth_method = 'KERBEROS'
               AND auth_outcome = 'FAILURE' GROUP BY user_name) g;
    INSERT INTO hunt_events (tenant_id, hunt_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_hunt, 'CREATED', v_hunter, 'Hunt created: Kerberoasting of service accounts', v_t0 - interval '3 days'),
           (v_tenant, v_hunt, 'RUN', v_hunter, 'Run: background noise only', v_t0 - interval '2 days'),
           (v_tenant, v_hunt, 'CONCLUDED', v_hunter, 'Concluded: no findings', v_t0 - interval '2 days');
END $$;

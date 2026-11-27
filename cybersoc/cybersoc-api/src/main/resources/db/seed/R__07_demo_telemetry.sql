-- SYNTHETIC telemetry for LOCAL development and tests only. Never loaded in prod.
-- 14 days of deterministic background events (processes, network, DNS, sign-ins) plus planted activity that the demo
-- hunts and detection rules find: beaconing from fin-ws-042 to cdn-update.example / 203.0.113.45 (the Batch 4
-- investigation), encoded PowerShell, password sprays, rundll32 from a temp folder, LSASS dumping and a large upload.
-- Only documentation values are used (RFC 5737 addresses, .example domains). Every row is simulated (CHECK in V7).
-- Runs once per database: it does nothing if the demo tenant already has telemetry.

DO $$
DECLARE
    v_tenant  UUID;
    v_now     TIMESTAMPTZ := date_trunc('minute', now());
    v_hosts   TEXT[] := ARRAY['fin-ws-042', 'fin-ws-017', 'eng-ws-101', 'eng-ws-115', 'hr-ws-008', 'srv-web-01',
                              'srv-db-01', 'dc-01'];
    v_users   TEXT[] := ARRAY['corp\j.alvarez', 'corp\m.chen', 'corp\s.patel', 'corp\a.okafor', 'corp\l.novak',
                              'corp\svc-backup'];
    v_domains TEXT[] := ARRAY['updates.vendor.example', 'intranet.corp.example', 'mail.corp.example',
                              'cdn.office.example', 'time.corp.example'];
    v_procs   TEXT[] := ARRAY['chrome.exe', 'outlook.exe', 'svchost.exe', 'powershell.exe', 'teams.exe'];
    v_parents TEXT[] := ARRAY['explorer.exe', 'explorer.exe', 'services.exe', 'explorer.exe', 'explorer.exe'];
    v_cmds    TEXT[] := ARRAY['"C:\Program Files\Google\Chrome\chrome.exe"',
                              '"C:\Program Files\Microsoft Office\OUTLOOK.EXE"',
                              'C:\Windows\system32\svchost.exe -k netsvcs',
                              'powershell.exe -File C:\Scripts\inventory.ps1',
                              '"C:\Users\Public\Teams\teams.exe" --system-initiated'];
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM telemetry_events WHERE tenant_id = v_tenant) THEN
        RETURN;
    END IF;

    -- Background: 2 800 events spread over 14 days -------------------------------------------------------
    INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, action, host_name, user_name, source_ip,
                                  destination_ip, destination_port, protocol, bytes_out, process_name, command_line,
                                  parent_process, dns_query, auth_outcome, auth_method)
    SELECT v_tenant,
           v_now - interval '14 days' + (i * interval '432 seconds'),
           CASE i % 4 WHEN 0 THEN 'PROCESS' WHEN 1 THEN 'NETWORK' WHEN 2 THEN 'DNS' ELSE 'AUTHENTICATION' END,
           CASE i % 4 WHEN 0 THEN 'SIM-EDR' WHEN 1 THEN 'SIM-Firewall' WHEN 2 THEN 'SIM-DNS' ELSE 'SIM-IdP' END,
           CASE WHEN i % 4 IN (1, 2) THEN 'ALLOWED' END,
           CASE WHEN i % 4 = 3 THEN 'dc-01' ELSE v_hosts[1 + (i * 7) % 8] END,
           CASE WHEN i % 4 IN (0, 3) THEN v_users[1 + (i * 5) % 6] END,
           CASE WHEN i % 4 <> 0 THEN ('10.20.' || (i % 4) || '.' || (10 + (i * 13) % 200))::inet END,
           CASE WHEN i % 4 = 1 THEN ('198.51.100.' || (1 + i % 20))::inet END,
           CASE WHEN i % 4 = 1 THEN 443 END,
           CASE i % 4 WHEN 1 THEN 'TCP' WHEN 2 THEN 'DNS' END,
           CASE WHEN i % 4 = 1 THEN 2000 + (i * 977) % 80000 END,
           CASE WHEN i % 4 = 0 THEN v_procs[1 + (i / 4) % 5] END,
           CASE WHEN i % 4 = 0 THEN v_cmds[1 + (i / 4) % 5] END,
           CASE WHEN i % 4 = 0 THEN v_parents[1 + (i / 4) % 5] END,
           CASE WHEN i % 4 = 2 THEN v_domains[1 + (i / 4) % 5] END,
           CASE WHEN i % 4 = 3 THEN CASE WHEN i % 37 = 3 THEN 'FAILURE' ELSE 'SUCCESS' END END,
           CASE WHEN i % 4 = 3 THEN CASE WHEN i % 2 = 0 THEN 'KERBEROS' ELSE 'PASSWORD' END END
      FROM generate_series(1, 2800) AS i;

    -- Beaconing: fin-ws-042 resolves cdn-update.example and connects to 203.0.113.45 every hour (last 4 days) --
    INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, action, host_name, source_ip, dns_query,
                                  protocol)
    SELECT v_tenant, v_now - interval '4 days' + (h * interval '1 hour'), 'DNS', 'SIM-DNS', 'ALLOWED', 'fin-ws-042',
           '10.20.1.42'::inet, 'cdn-update.example', 'DNS'
      FROM generate_series(0, 95) AS h;
    INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, action, host_name, source_ip,
                                  destination_ip, destination_port, protocol, bytes_out, process_name)
    SELECT v_tenant, v_now - interval '4 days' + (h * interval '1 hour') + interval '2 seconds', 'NETWORK',
           'SIM-Firewall', 'ALLOWED', 'fin-ws-042', '10.20.1.42'::inet, '203.0.113.45'::inet, 443, 'TCP',
           1200 + (h * 37) % 300, 'updater.exe'
      FROM generate_series(0, 95) AS h;
    INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, host_name, user_name, process_name,
                                  command_line, parent_process, file_path, file_hash)
    VALUES (v_tenant, v_now - interval '4 days' - interval '5 minutes', 'PROCESS', 'SIM-EDR', 'fin-ws-042',
            'corp\j.alvarez', 'updater.exe', '"C:\Users\j.alvarez\AppData\Roaming\updater.exe" --silent', 'winword.exe',
            'C:\Users\j.alvarez\AppData\Roaming\updater.exe',
            'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');

    -- Encoded PowerShell launched by Office ---------------------------------------------------------------
    INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, host_name, user_name, process_name,
                                  command_line, parent_process)
    VALUES
        (v_tenant, v_now - interval '4 days' - interval '6 minutes', 'PROCESS', 'SIM-EDR', 'fin-ws-042',
         'corp\j.alvarez', 'powershell.exe',
         'powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AA==', 'winword.exe'),
        (v_tenant, v_now - interval '30 hours', 'PROCESS', 'SIM-EDR', 'hr-ws-008', 'corp\a.okafor', 'powershell.exe',
         'powershell.exe -nop -w hidden -enc JABjAGwAaQBlAG4AdAA=', 'excel.exe'),
        (v_tenant, v_now - interval '9 hours', 'PROCESS', 'SIM-EDR', 'eng-ws-101', 'corp\s.patel', 'pwsh.exe',
         'pwsh.exe -EncodedCommand RwBlAHQALQBQAHIAbwBjAGUAcwBzAA==', 'cmd.exe');

    -- Password sprays: 15 failed sign-ins for different accounts from one external address --------------------
    INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, host_name, user_name, source_ip,
                                  auth_outcome, auth_method)
    SELECT v_tenant, burst.at + (n * interval '7 seconds'), 'AUTHENTICATION', 'SIM-IdP', 'dc-01',
           'corp\user' || (100 + n), burst.ip, 'FAILURE', 'PASSWORD'
      FROM (VALUES (v_now - interval '5 days' - interval '3 hours', '203.0.113.77'::inet),
                   (v_now - interval '20 hours', '203.0.113.77'::inet)) AS burst (at, ip),
           generate_series(1, 15) AS n;

    -- Rundll32 loading a DLL from a temp folder ---------------------------------------------------------------
    INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, host_name, user_name, process_name,
                                  command_line, parent_process, file_path)
    VALUES
        (v_tenant, v_now - interval '3 days' - interval '2 hours', 'PROCESS', 'SIM-EDR', 'eng-ws-115', 'corp\l.novak',
         'rundll32.exe', 'rundll32.exe C:\Users\l.novak\AppData\Local\Temp\msupd.dll,Start', 'explorer.exe',
         'C:\Users\l.novak\AppData\Local\Temp\msupd.dll'),
        (v_tenant, v_now - interval '12 hours', 'PROCESS', 'SIM-EDR', 'eng-ws-115', 'corp\l.novak', 'rundll32.exe',
         'rundll32.exe C:\Windows\Temp\cache.dll,DllRegisterServer', 'svchost.exe', 'C:\Windows\Temp\cache.dll');

    -- LSASS dump and a large upload from the database server --------------------------------------------------
    INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, host_name, user_name, process_name,
                                  command_line, parent_process)
    VALUES (v_tenant, v_now - interval '6 days', 'PROCESS', 'SIM-EDR', 'srv-web-01', 'corp\svc-backup', 'procdump.exe',
            'procdump.exe -accepteula -ma lsass.exe C:\ProgramData\l.dmp', 'cmd.exe');
    INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, action, host_name, source_ip,
                                  destination_ip, destination_port, protocol, bytes_out, process_name)
    VALUES (v_tenant, v_now - interval '2 days', 'NETWORK', 'SIM-Firewall', 'ALLOWED', 'srv-db-01', '10.20.3.15',
            '192.0.2.80', 443, 'TCP', 786432000, 'rclone.exe');
END $$;

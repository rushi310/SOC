-- Synthetic investigation data for LOCAL development and tests only. Never loaded in prod.
-- Three investigations with links to demo alerts/incidents, observables, relationships, evidence, notes and a
-- timeline. All network values use documentation ranges (RFC 5737 IPs, .example domains).
-- Runs once per database: it does nothing if the demo tenant already has an investigation.

DO $$
DECLARE
    v_tenant  UUID;
    v_hunter  UUID;
    v_tier2   UUID;
    v_manager UUID;
    v_inv     UUID;
    v_host    UUID;
    v_ip      UUID;
    v_domain  UUID;
    v_hash    UUID;
    v_user    UUID;
    v_t0      TIMESTAMPTZ := now() - interval '3 days';
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM investigations WHERE tenant_id = v_tenant) THEN
        RETURN;
    END IF;
    SELECT id INTO v_hunter  FROM users WHERE tenant_id = v_tenant AND email = 'hunter@cybersoc.example';
    SELECT id INTO v_tier2   FROM users WHERE tenant_id = v_tenant AND email = 'tier2@cybersoc.example';
    SELECT id INTO v_manager FROM users WHERE tenant_id = v_tenant AND email = 'manager@cybersoc.example';
    IF v_hunter IS NULL OR v_tier2 IS NULL OR v_manager IS NULL THEN
        RETURN;
    END IF;

    -- 1. Active: suspected command-and-control beaconing ------------------------------------------------
    INSERT INTO investigations (tenant_id, title, hypothesis, status, priority, owner_id, created_by, created_at,
                                updated_at)
    VALUES (v_tenant, 'Beaconing from finance workstation',
            'FIN-WS-042 contacts the same external host every 60 seconds. Is this C2 traffic or a misbehaving updater?',
            'ACTIVE', 'HIGH', v_hunter, v_hunter, v_t0, v_t0 + interval '6 hours')
    RETURNING id INTO v_inv;

    INSERT INTO investigation_alerts (tenant_id, investigation_id, alert_id, linked_by, linked_at)
    SELECT v_tenant, v_inv, id, v_hunter, v_t0 + interval '5 minutes'
      FROM alerts WHERE tenant_id = v_tenant AND source_ip IS NOT NULL ORDER BY detected_at DESC LIMIT 2;
    INSERT INTO investigation_incidents (tenant_id, investigation_id, incident_id, linked_by, linked_at)
    SELECT v_tenant, v_inv, id, v_hunter, v_t0 + interval '6 minutes'
      FROM incidents WHERE tenant_id = v_tenant AND status <> 'CLOSED' ORDER BY created_at DESC LIMIT 1;

    INSERT INTO investigation_observables (tenant_id, investigation_id, type, value, note, added_by, added_at)
    VALUES (v_tenant, v_inv, 'HOSTNAME', 'fin-ws-042', 'Finance workstation, Windows 11', v_hunter, v_t0 + interval '10 minutes')
    RETURNING id INTO v_host;
    INSERT INTO investigation_observables (tenant_id, investigation_id, type, value, note, added_by, added_at)
    VALUES (v_tenant, v_inv, 'IP_ADDRESS', '203.0.113.45', 'Beacon destination, port 443', v_hunter, v_t0 + interval '11 minutes')
    RETURNING id INTO v_ip;
    INSERT INTO investigation_observables (tenant_id, investigation_id, type, value, note, added_by, added_at)
    VALUES (v_tenant, v_inv, 'DOMAIN', 'cdn-update.example', 'SNI of the beacon TLS sessions', v_hunter, v_t0 + interval '12 minutes')
    RETURNING id INTO v_domain;
    INSERT INTO investigation_observables (tenant_id, investigation_id, type, value, note, added_by, added_at)
    VALUES (v_tenant, v_inv, 'FILE_HASH', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            'SHA-256 of updater.exe found in %APPDATA%', v_hunter, v_t0 + interval '2 hours')
    RETURNING id INTO v_hash;
    INSERT INTO investigation_observables (tenant_id, investigation_id, type, value, note, added_by, added_at)
    VALUES (v_tenant, v_inv, 'USER_ACCOUNT', 'corp\j.alvarez', 'Logged-in user during the activity', v_hunter, v_t0 + interval '2 hours')
    RETURNING id INTO v_user;

    INSERT INTO investigation_relationships (tenant_id, investigation_id, source_id, target_id, relation, note,
                                             created_by, created_at)
    VALUES (v_tenant, v_inv, v_host, v_ip, 'COMMUNICATED_WITH', '1,412 sessions in 24 h', v_hunter, v_t0 + interval '15 minutes'),
           (v_tenant, v_inv, v_domain, v_ip, 'RESOLVES_TO', 'Passive DNS', v_hunter, v_t0 + interval '16 minutes'),
           (v_tenant, v_inv, v_host, v_hash, 'EXECUTED', 'Process start at user logon', v_hunter, v_t0 + interval '2 hours'),
           (v_tenant, v_inv, v_user, v_host, 'LOGGED_INTO', NULL, v_hunter, v_t0 + interval '2 hours');

    INSERT INTO investigation_evidence (tenant_id, investigation_id, kind, label, value, collected_by, collected_at)
    VALUES (v_tenant, v_inv, 'QUERY_RESULT', 'Proxy log query (24 h)',
            'dst=203.0.113.45 src=fin-ws-042 count=1412 interval_avg=60.2s', v_hunter, v_t0 + interval '20 minutes'),
           (v_tenant, v_inv, 'FILE_REFERENCE', 'updater.exe sample', 'evidence-store://inv-demo/updater.exe', v_hunter,
            v_t0 + interval '2 hours');

    INSERT INTO investigation_notes (tenant_id, investigation_id, author_id, body, created_at)
    VALUES (v_tenant, v_inv, v_hunter,
            'Interval jitter is under 1 s, which is unusual for a legitimate updater. Requested the binary from EDR.',
            v_t0 + interval '30 minutes'),
           (v_tenant, v_inv, v_hunter, 'Binary is unsigned and not in the software inventory.', v_t0 + interval '3 hours');

    INSERT INTO investigation_events (tenant_id, investigation_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_inv, 'CREATED', v_hunter, 'Investigation opened (demo data)', v_t0),
           (v_tenant, v_inv, 'STATUS_CHANGED', v_hunter, 'OPEN → ACTIVE', v_t0 + interval '1 minute'),
           (v_tenant, v_inv, 'OBSERVABLE_ADDED', v_hunter, '5 observables recorded (demo data)', v_t0 + interval '2 hours'),
           (v_tenant, v_inv, 'NOTE_ADDED', v_hunter, 'Note: Binary is unsigned and not in the software inventory.',
            v_t0 + interval '3 hours');

    -- 2. Open, unassigned: phishing campaign triage -----------------------------------------------------
    INSERT INTO investigations (tenant_id, title, hypothesis, status, priority, created_by, created_at, updated_at)
    VALUES (v_tenant, 'Invoice-themed phishing wave',
            'Twelve users reported similar invoice e-mails. Do they share infrastructure with earlier campaigns?',
            'OPEN', 'MEDIUM', v_tier2, v_t0 + interval '1 day', v_t0 + interval '1 day')
    RETURNING id INTO v_inv;
    INSERT INTO investigation_observables (tenant_id, investigation_id, type, value, added_by, added_at)
    VALUES (v_tenant, v_inv, 'EMAIL_ADDRESS', 'billing@invoices-portal.example', v_tier2, v_t0 + interval '1 day'),
           (v_tenant, v_inv, 'URL', 'https://invoices-portal.example/view?id=7731', v_tier2, v_t0 + interval '1 day');
    INSERT INTO investigation_events (tenant_id, investigation_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_inv, 'CREATED', v_tier2, 'Investigation opened (demo data)', v_t0 + interval '1 day');

    -- 3. Concluded benign -------------------------------------------------------------------------------
    INSERT INTO investigations (tenant_id, title, hypothesis, status, priority, verdict, conclusion, owner_id,
                                created_by, concluded_at, created_at, updated_at)
    VALUES (v_tenant, 'Unusual admin logins after hours',
            'Domain admin logins at 02:00 on three nights. Compromised credentials?',
            'CONCLUDED', 'HIGH', 'BENIGN',
            'Logins were the approved maintenance window (change CHG-2291). Credentials were used from the jump host only.',
            v_manager, v_manager, v_t0 + interval '2 days', v_t0 - interval '2 days', v_t0 + interval '2 days')
    RETURNING id INTO v_inv;
    INSERT INTO investigation_events (tenant_id, investigation_id, event_type, actor_user_id, summary, created_at)
    VALUES (v_tenant, v_inv, 'CREATED', v_manager, 'Investigation opened (demo data)', v_t0 - interval '2 days'),
           (v_tenant, v_inv, 'STATUS_CHANGED', v_manager, 'ACTIVE → CONCLUDED (verdict: BENIGN)', v_t0 + interval '2 days');
END $$;

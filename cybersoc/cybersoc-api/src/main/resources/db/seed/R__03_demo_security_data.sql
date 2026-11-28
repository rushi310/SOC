-- Synthetic security telemetry for LOCAL development and tests only. Never loaded in prod.
-- Every integration is SIMULATED (integrations.simulated = true). No real systems are contacted.
-- Runs once per database: it does nothing if the demo tenant already has alerts.
-- setseed() makes the "random" data identical on every fresh database.

DO $$
DECLARE
    v_tenant      UUID;
    v_integ_ids   UUID[];
    v_integ_cats  TEXT[];
    v_analysts    UUID[];
    v_responders  UUID[];
    v_now         TIMESTAMPTZ := now();
    v_i           INT;
    v_pick        INT;
    v_rand        DOUBLE PRECISION;
    v_severity    TEXT;
    v_status      TEXT;
    v_category    TEXT;
    v_detected    TIMESTAMPTZ;
    v_closed      TIMESTAMPTZ;
    v_assignee    UUID;
    v_titles      TEXT[];
    v_sla_hours   INT;
    v_created     TIMESTAMPTZ;
    v_resolved    TIMESTAMPTZ;
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM alerts WHERE tenant_id = v_tenant) THEN
        RETURN;
    END IF;

    PERFORM setseed(0.4242);

    -- Integrations (all simulated) ------------------------------------------------------
    -- Shape of V10 (connector types; cloud, network and DNS sources are LOG_SOURCE connectors).
    INSERT INTO integrations (tenant_id, name, category, connector_type, vendor, status, simulated) VALUES
        (v_tenant, 'Core SIEM',              'SIEM',       'SIM_SIEM',       'Simulated SIEM',          'HEALTHY',  TRUE),
        (v_tenant, 'Endpoint Detection',     'EDR',        'SIM_EDR',        'Simulated EDR',           'HEALTHY',  TRUE),
        (v_tenant, 'Perimeter Firewall',     'FIREWALL',   'SIM_FIREWALL',   'Simulated NGFW',          'HEALTHY',  TRUE),
        (v_tenant, 'Identity Provider',      'IDENTITY',   'SIM_IDP',        'Simulated IdP',           'HEALTHY',  TRUE),
        (v_tenant, 'Cloud Audit Trail',      'LOG_SOURCE', 'SIM_LOG_SOURCE', 'Simulated Cloud Logs',    'DEGRADED', TRUE),
        (v_tenant, 'Email Security Gateway', 'EMAIL',      'SIM_EMAIL',      'Simulated Email Gateway', 'HEALTHY',  TRUE),
        (v_tenant, 'Network IDS',            'LOG_SOURCE', 'SIM_LOG_SOURCE', 'Simulated IDS',           'HEALTHY',  TRUE),
        (v_tenant, 'DNS Security',           'LOG_SOURCE', 'SIM_LOG_SOURCE', 'Simulated DNS Filter',    'DOWN',     TRUE)
    ON CONFLICT (tenant_id, name) DO NOTHING;

    -- The DOWN connector produces no alerts. The alert titles below depend on the kind of source.
    SELECT array_agg(id ORDER BY name), array_agg(CASE name WHEN 'Cloud Audit Trail' THEN 'CLOUD'
                                                            WHEN 'Network IDS' THEN 'NETWORK' ELSE category END ORDER BY name)
      INTO v_integ_ids, v_integ_cats
      FROM integrations WHERE tenant_id = v_tenant AND status <> 'DOWN';

    SELECT array_agg(DISTINCT u.id) INTO v_analysts
      FROM users u JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id
     WHERE u.tenant_id = v_tenant AND r.code IN ('TIER1_ANALYST', 'TIER2_RESPONDER');

    SELECT array_agg(DISTINCT u.id) INTO v_responders
      FROM users u JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id
     WHERE u.tenant_id = v_tenant AND r.code IN ('TIER2_RESPONDER', 'SOC_MANAGER');

    -- Assets --------------------------------------------------------------------------
    INSERT INTO assets (tenant_id, hostname, asset_type, criticality, ip_address, status, last_seen_at, retired_at)
    SELECT v_tenant,
           CASE WHEN g <= 900  THEN 'ws-'  || lpad(g::text, 4, '0')
                WHEN g <= 1150 THEN 'srv-' || lpad((g - 900)::text, 4, '0')
                WHEN g <= 1260 THEN 'cloud-vm-' || lpad((g - 1150)::text, 3, '0')
                ELSE 'net-' || lpad((g - 1260)::text, 3, '0') END,
           CASE WHEN g <= 900 THEN 'ENDPOINT' WHEN g <= 1150 THEN 'SERVER'
                WHEN g <= 1260 THEN 'CLOUD' ELSE 'NETWORK' END,
           (ARRAY['CRITICAL', 'HIGH', 'MEDIUM', 'MEDIUM', 'LOW'])[1 + floor(random() * 5)::int],
           ('10.' || (g / 250) || '.' || (g % 250) || '.' || (1 + floor(random() * 250)::int))::inet,
           CASE WHEN g % 97 = 0 THEN 'RETIRED' ELSE 'ACTIVE' END,
           v_now - random() * interval '3 days',
           CASE WHEN g % 97 = 0 THEN v_now - interval '60 days' END   -- shape of V12: retired assets have a date
      FROM generate_series(1, 1310) AS g;

    -- Alerts (~1,800 over 30 days) -----------------------------------------------------
    FOR v_i IN 1..1800 LOOP
        v_pick     := 1 + floor(random() * array_length(v_integ_ids, 1))::int;
        v_category := v_integ_cats[v_pick];
        v_detected := v_now - random() * interval '30 days';
        v_rand     := random();
        v_severity := CASE WHEN v_rand < 0.07 THEN 'CRITICAL' WHEN v_rand < 0.27 THEN 'HIGH'
                           WHEN v_rand < 0.67 THEN 'MEDIUM' ELSE 'LOW' END;

        v_titles := CASE v_category
            WHEN 'SIEM'     THEN ARRAY['Multiple failed login attempts detected', 'Privileged account used outside business hours', 'Brute force activity against VPN gateway']
            WHEN 'EDR'      THEN ARRAY['Suspicious PowerShell execution', 'Credential dumping tool detected', 'Unsigned binary executed from temp directory', 'Ransomware-like file encryption behaviour']
            WHEN 'FIREWALL' THEN ARRAY['Outbound connection to known malicious IP', 'Port scan detected from external host']
            WHEN 'IDENTITY' THEN ARRAY['Impossible travel sign-in', 'MFA fatigue attack suspected', 'New administrator account created']
            WHEN 'CLOUD'    THEN ARRAY['Public storage bucket created', 'Root account API call', 'Security group opened to the internet']
            WHEN 'EMAIL'    THEN ARRAY['Phishing email delivered to multiple users', 'Malicious attachment quarantined']
            ELSE                 ARRAY['Unusual outbound network traffic', 'Lateral movement over SMB']
        END;

        -- Older alerts are mostly closed; recent ones are still being worked.
        v_rand := random();
        IF v_detected < v_now - interval '2 days' THEN
            v_status := CASE WHEN v_rand < 0.92 THEN 'CLOSED' WHEN v_rand < 0.97 THEN 'IN_PROGRESS' ELSE 'ESCALATED' END;
        ELSE
            v_status := CASE WHEN v_rand < 0.35 THEN 'NEW' WHEN v_rand < 0.65 THEN 'IN_PROGRESS'
                             WHEN v_rand < 0.75 THEN 'ESCALATED' ELSE 'CLOSED' END;
        END IF;

        v_assignee := CASE WHEN v_status = 'NEW' THEN NULL
                           ELSE v_analysts[1 + floor(random() * array_length(v_analysts, 1))::int] END;
        v_closed   := CASE WHEN v_status = 'CLOSED'
                           THEN least(v_now, v_detected + random() * interval '20 hours') END;

        INSERT INTO alerts (tenant_id, title, description, severity, status, source, integration_id,
                            source_ip, destination_ip, assignee_id, risk_score,
                            occurred_at, detected_at, closed_at, created_at, updated_at,
                            disposition, resolution_note)
        VALUES (v_tenant,
                v_titles[1 + floor(random() * array_length(v_titles, 1))::int],
                'Synthetic alert generated for the CyberSOC demo environment.',
                v_severity, v_status,
                CASE v_category WHEN 'FIREWALL' THEN 'Firewall' WHEN 'IDENTITY' THEN 'Identity' WHEN 'CLOUD' THEN 'Cloud'
                                WHEN 'EMAIL' THEN 'Email' WHEN 'NETWORK' THEN 'Network IDS' ELSE v_category END,
                v_integ_ids[v_pick],
                ('192.168.' || floor(random() * 20)::int || '.' || (1 + floor(random() * 250)::int))::inet,
                ('10.0.' || floor(random() * 10)::int || '.' || (1 + floor(random() * 250)::int))::inet,
                v_assignee,
                CASE v_severity WHEN 'CRITICAL' THEN 85 WHEN 'HIGH' THEN 65 WHEN 'MEDIUM' THEN 40 ELSE 15 END
                    + floor(random() * 15)::int,
                v_detected - random() * interval '20 minutes',
                v_detected, v_closed, v_detected, coalesce(v_closed, v_detected),
                CASE WHEN v_status = 'CLOSED' THEN
                    (ARRAY['FALSE_POSITIVE', 'FALSE_POSITIVE', 'BENIGN_POSITIVE', 'TRUE_POSITIVE', 'DUPLICATE'])
                        [1 + floor(random() * 5)::int] END,
                CASE WHEN v_status = 'CLOSED' THEN 'Synthetic triage outcome (demo data).' END);
    END LOOP;

    UPDATE integrations i
       SET last_event_at = (SELECT max(a.detected_at) FROM alerts a WHERE a.integration_id = i.id)
     WHERE i.tenant_id = v_tenant AND i.status <> 'DOWN';
    UPDATE integrations SET last_event_at = v_now - interval '6 hours'
     WHERE tenant_id = v_tenant AND status = 'DOWN';

    -- Incidents (~60 over 30 days) -----------------------------------------------------
    v_titles := ARRAY['Ransomware outbreak on finance workstations', 'Compromised executive mailbox',
                      'Data exfiltration via DNS tunnelling', 'Credential stuffing against customer portal',
                      'Malware on build server', 'Unauthorised cloud resource creation',
                      'Insider data access anomaly', 'Phishing campaign targeting HR'];
    FOR v_i IN 1..60 LOOP
        v_created  := v_now - random() * interval '30 days';
        v_rand     := random();
        v_severity := CASE WHEN v_rand < 0.15 THEN 'CRITICAL' WHEN v_rand < 0.45 THEN 'HIGH'
                           WHEN v_rand < 0.85 THEN 'MEDIUM' ELSE 'LOW' END;
        v_sla_hours := CASE v_severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 24 WHEN 'MEDIUM' THEN 72 ELSE 168 END;

        IF v_created < v_now - interval '1 day' AND random() < 0.75 THEN
            v_status   := 'CLOSED';
            -- Resolution takes 20%-130% of the SLA window, so some incidents breach it.
            v_resolved := least(v_now, v_created + (0.2 + random() * 1.1) * v_sla_hours * interval '1 hour');
        ELSE
            v_status   := (ARRAY['OPEN', 'INVESTIGATING', 'CONTAINED', 'ERADICATED', 'RECOVERED', 'IN_REVIEW'])
                              [1 + floor(random() * 6)::int];
            v_resolved := NULL;
        END IF;

        INSERT INTO incidents (tenant_id, title, description, severity, status, assignee_id,
                               sla_due_at, resolved_at, created_at, updated_at,
                               category, closed_at, resolution_summary)
        VALUES (v_tenant, v_titles[1 + floor(random() * array_length(v_titles, 1))::int],
                'Synthetic incident generated for the CyberSOC demo environment.',
                v_severity, v_status,
                v_responders[1 + floor(random() * array_length(v_responders, 1))::int],
                v_created + v_sla_hours * interval '1 hour', v_resolved, v_created, coalesce(v_resolved, v_created),
                (ARRAY['MALWARE', 'PHISHING', 'DATA_EXFILTRATION', 'UNAUTHORIZED_ACCESS', 'MALWARE',
                       'UNAUTHORIZED_ACCESS', 'INSIDER_THREAT', 'PHISHING'])[1 + floor(random() * 8)::int],
                v_resolved,
                CASE WHEN v_status = 'CLOSED' THEN 'Synthetic resolution (demo data).' END);
    END LOOP;
END $$;

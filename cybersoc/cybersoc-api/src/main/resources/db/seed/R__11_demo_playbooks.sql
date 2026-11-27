-- Synthetic playbooks and runs for LOCAL development and tests only. Never loaded in prod.
--   PBK-1 Contain malicious outbound IP   ACTIVE, triggered by HIGH+ alerts from "Perimeter Firewall":
--         threat-intel lookup → approval → block the IP (with retries) → notify
--   PBK-2 Disable compromised account     ACTIVE, manual: approval → disable account → revoke sessions → isolate host
--         (continue on failure) → notify
--   PBK-3 Phishing response               DRAFT
-- Three historical runs: succeeded after a retried transient failure, waiting for approval, failed (missing input).
-- Every action is SIMULATED (R__10 connectors). Runs once per database: nothing happens if a playbook exists.

DO $$
DECLARE
    v_tenant  UUID;
    v_manager UUID;
    v_tier2   UUID;
    v_ti      UUID;
    v_fw      UUID;
    v_idp     UUID;
    v_edr     UUID;
    v_email   UUID;
    v_pb1     UUID;
    v_pb2     UUID;
    v_alert   UUID;
    v_alert2  UUID;
    v_run     UUID;
    v_step    UUID;
    v_steps1  JSONB;
    v_steps2  JSONB;
    v_t       TIMESTAMPTZ := now() - interval '2 days';
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL OR EXISTS (SELECT 1 FROM playbooks WHERE tenant_id = v_tenant) THEN
        RETURN;
    END IF;
    SELECT id INTO v_manager FROM users WHERE tenant_id = v_tenant AND email = 'manager@cybersoc.example';
    SELECT id INTO v_tier2   FROM users WHERE tenant_id = v_tenant AND email = 'tier2@cybersoc.example';
    SELECT id INTO v_ti    FROM integrations WHERE tenant_id = v_tenant AND connector_type = 'SIM_THREAT_INTEL' LIMIT 1;
    SELECT id INTO v_fw    FROM integrations WHERE tenant_id = v_tenant AND connector_type = 'SIM_FIREWALL' LIMIT 1;
    SELECT id INTO v_idp   FROM integrations WHERE tenant_id = v_tenant AND connector_type = 'SIM_IDP' LIMIT 1;
    SELECT id INTO v_edr   FROM integrations WHERE tenant_id = v_tenant AND connector_type = 'SIM_EDR' LIMIT 1;
    SELECT id INTO v_email FROM integrations WHERE tenant_id = v_tenant AND connector_type = 'SIM_EMAIL' LIMIT 1;
    IF v_manager IS NULL OR v_tier2 IS NULL OR v_ti IS NULL OR v_fw IS NULL OR v_idp IS NULL OR v_edr IS NULL
       OR v_email IS NULL THEN
        RETURN;
    END IF;

    v_steps1 := jsonb_build_array(
        jsonb_build_object('key', 'lookup', 'name', 'Look up the destination', 'type', 'ACTION', 'integrationId', v_ti,
            'action', 'lookup_indicator', 'params', jsonb_build_object('value', '{{alert.destinationIp}}'),
            'maxAttempts', 2, 'backoffSeconds', 15, 'onFailure', 'CONTINUE'),
        jsonb_build_object('key', 'approve', 'name', 'Confirm the block', 'type', 'APPROVAL', 'onFailure', 'STOP',
            'instructions', 'Check the lookup result and the alert before blocking {{alert.destinationIp}}.'),
        jsonb_build_object('key', 'block', 'name', 'Block the destination IP', 'type', 'ACTION', 'integrationId', v_fw,
            'action', 'block_ip', 'params', jsonb_build_object('ip', '{{alert.destinationIp}}'),
            'maxAttempts', 3, 'backoffSeconds', 30, 'onFailure', 'STOP'),
        jsonb_build_object('key', 'notify', 'name', 'Tell the SOC channel', 'type', 'NOTIFY', 'onFailure', 'STOP',
            'channel', 'SOC_CHANNEL', 'message', 'Blocked {{alert.destinationIp}} for {{alert.reference}} ({{alert.title}}).'));

    INSERT INTO playbooks (tenant_id, name, description, status, trigger_type, trigger_conditions, steps, max_runs_per_hour,
                           created_by, created_at, updated_at)
    VALUES (v_tenant, 'Contain malicious outbound IP',
            'Firewall alerts about outbound traffic to a malicious address: look the address up, get approval, block it.',
            'ACTIVE', 'ALERT', jsonb_build_object('minSeverity', 'HIGH', 'sources', jsonb_build_array('Perimeter Firewall'),
            'titleContains', 'malicious'), v_steps1, 3, v_manager, v_t - interval '5 days', v_t - interval '5 days')
    RETURNING id INTO v_pb1;

    v_steps2 := jsonb_build_array(
        jsonb_build_object('key', 'approve', 'name', 'Approve account containment', 'type', 'APPROVAL', 'onFailure', 'STOP',
            'instructions', 'Confirm that {{input.user}} is compromised; the user will be signed out everywhere.'),
        jsonb_build_object('key', 'disable', 'name', 'Disable the account', 'type', 'ACTION', 'integrationId', v_idp,
            'action', 'disable_account', 'params', jsonb_build_object('user', '{{input.user}}'),
            'maxAttempts', 3, 'backoffSeconds', 20, 'onFailure', 'STOP'),
        jsonb_build_object('key', 'sessions', 'name', 'Revoke sessions', 'type', 'ACTION', 'integrationId', v_idp,
            'action', 'revoke_sessions', 'params', jsonb_build_object('user', '{{input.user}}'),
            'maxAttempts', 3, 'backoffSeconds', 20, 'onFailure', 'STOP'),
        jsonb_build_object('key', 'isolate', 'name', 'Isolate the user''s host', 'type', 'ACTION', 'integrationId', v_edr,
            'action', 'isolate_host', 'params', jsonb_build_object('host', '{{input.host}}'),
            'maxAttempts', 2, 'backoffSeconds', 30, 'onFailure', 'CONTINUE'),
        jsonb_build_object('key', 'notify', 'name', 'Tell the SOC channel', 'type', 'NOTIFY', 'onFailure', 'STOP',
            'channel', 'SOC_CHANNEL', 'message', 'Account {{input.user}} disabled and signed out.'));

    INSERT INTO playbooks (tenant_id, name, description, status, trigger_type, trigger_conditions, steps, created_by,
                           created_at, updated_at)
    VALUES (v_tenant, 'Disable compromised account',
            'Run with inputs "user" (and optionally "host"). Four-eyes approval before the account is disabled.',
            'ACTIVE', 'MANUAL', '{}', v_steps2, v_manager, v_t - interval '4 days', v_t - interval '4 days')
    RETURNING id INTO v_pb2;

    INSERT INTO playbooks (tenant_id, name, description, status, trigger_type, trigger_conditions, steps, created_by,
                           created_at, updated_at)
    VALUES (v_tenant, 'Phishing response', 'Quarantine every message from a phishing sender and tell the SOC.', 'DRAFT',
            'MANUAL', '{}', jsonb_build_array(
                jsonb_build_object('key', 'quarantine', 'name', 'Quarantine the sender', 'type', 'ACTION',
                    'integrationId', v_email, 'action', 'quarantine_sender',
                    'params', jsonb_build_object('sender', '{{input.sender}}'), 'maxAttempts', 3, 'backoffSeconds', 30,
                    'onFailure', 'STOP'),
                jsonb_build_object('key', 'notify', 'name', 'Tell the SOC channel', 'type', 'NOTIFY', 'onFailure', 'STOP',
                    'channel', 'SOC_CHANNEL', 'message', 'Quarantined mail from {{input.sender}}.')),
            v_manager, v_t - interval '1 day', v_t - interval '1 day');

    -- High-severity firewall alerts with a destination for the historical runs (what the trigger would match)
    SELECT id INTO v_alert FROM alerts WHERE tenant_id = v_tenant AND integration_id = v_fw AND destination_ip IS NOT NULL
       AND severity IN ('CRITICAL', 'HIGH') ORDER BY detected_at DESC OFFSET 1 LIMIT 1;
    SELECT id INTO v_alert2 FROM alerts WHERE tenant_id = v_tenant AND integration_id = v_fw AND destination_ip IS NOT NULL
       AND severity IN ('CRITICAL', 'HIGH') ORDER BY detected_at DESC LIMIT 1;
    IF v_alert IS NULL OR v_alert2 IS NULL THEN
        RETURN;
    END IF;

    -- Run 1: succeeded; the block needed a second attempt -------------------------------------------------
    INSERT INTO playbook_runs (tenant_id, playbook_id, playbook_name, trigger_type, alert_id, status, context, steps,
                               started_at, finished_at)
    SELECT v_tenant, v_pb1, 'Contain malicious outbound IP', 'ALERT', a.id, 'SUCCEEDED',
           jsonb_build_object('alert.reference', a.reference, 'alert.title', a.title, 'alert.severity', a.severity,
                              'alert.source', a.source, 'alert.destinationIp', host(a.destination_ip)),
           v_steps1, v_t, v_t + interval '20 minutes'
      FROM alerts a WHERE a.id = v_alert
    RETURNING id INTO v_run;
    INSERT INTO playbook_run_steps (tenant_id, run_id, step_index, step_key, name, step_type, status, attempts, max_attempts,
                                    output, started_at, finished_at)
    VALUES (v_tenant, v_run, 0, 'lookup', 'Look up the destination', 'ACTION', 'SUCCEEDED', 1, 2,
            '{"verdict": "MALICIOUS", "score": 88, "simulated": true}', v_t, v_t + interval '1 second')
    RETURNING id INTO v_step;
    INSERT INTO playbook_step_attempts (tenant_id, run_step_id, attempt_no, success, retryable, message, started_at, finished_at)
    VALUES (v_tenant, v_step, 1, TRUE, FALSE, 'SIMULATED: lookup returned malicious (score 88)', v_t, v_t + interval '1 second');
    INSERT INTO playbook_run_steps (tenant_id, run_id, step_index, step_key, name, step_type, status, attempts, max_attempts,
                                    decided_by, decision_note, started_at, finished_at)
    VALUES (v_tenant, v_run, 1, 'approve', 'Confirm the block', 'APPROVAL', 'SUCCEEDED', 0, 1, v_manager,
            'Known Glass Heron infrastructure.', v_t + interval '1 second', v_t + interval '18 minutes');
    INSERT INTO playbook_run_steps (tenant_id, run_id, step_index, step_key, name, step_type, status, attempts, max_attempts,
                                    output, started_at, finished_at)
    VALUES (v_tenant, v_run, 2, 'block', 'Block the destination IP', 'ACTION', 'SUCCEEDED', 2, 3,
            '{"simulated": true}', v_t + interval '18 minutes', v_t + interval '19 minutes')
    RETURNING id INTO v_step;
    INSERT INTO playbook_step_attempts (tenant_id, run_step_id, attempt_no, success, retryable, message, started_at, finished_at)
    VALUES (v_tenant, v_step, 1, FALSE, TRUE, 'SIMULATED: request to Perimeter Firewall timed out (simulated transient error).',
            v_t + interval '18 minutes', v_t + interval '18 minutes 5 seconds'),
           (v_tenant, v_step, 2, TRUE, FALSE, 'SIMULATED: Block IP address done via Perimeter Firewall (no real system was changed).',
            v_t + interval '18 minutes 35 seconds', v_t + interval '18 minutes 36 seconds');
    INSERT INTO playbook_run_steps (tenant_id, run_id, step_index, step_key, name, step_type, status, attempts, max_attempts,
                                    output, started_at, finished_at)
    VALUES (v_tenant, v_run, 3, 'notify', 'Tell the SOC channel', 'NOTIFY', 'SUCCEEDED', 1, 1,
            '{"channel": "SOC_CHANNEL", "simulated": true}', v_t + interval '19 minutes', v_t + interval '19 minutes')
    RETURNING id INTO v_step;
    INSERT INTO playbook_step_attempts (tenant_id, run_step_id, attempt_no, success, retryable, message, started_at, finished_at)
    VALUES (v_tenant, v_step, 1, TRUE, FALSE, 'SIMULATED: SOC_CHANNEL notification recorded (nothing was sent).',
            v_t + interval '19 minutes', v_t + interval '19 minutes');

    -- Run 2: waiting for approval ------------------------------------------------------------------------
    INSERT INTO playbook_runs (tenant_id, playbook_id, playbook_name, trigger_type, alert_id, status, context, steps,
                               started_at)
    SELECT v_tenant, v_pb1, 'Contain malicious outbound IP', 'ALERT', a.id, 'WAITING_APPROVAL',
           jsonb_build_object('alert.reference', a.reference, 'alert.title', a.title, 'alert.severity', a.severity,
                              'alert.source', a.source, 'alert.destinationIp', host(a.destination_ip)),
           v_steps1, now() - interval '25 minutes'
      FROM alerts a WHERE a.id = v_alert2
    RETURNING id INTO v_run;
    INSERT INTO playbook_run_steps (tenant_id, run_id, step_index, step_key, name, step_type, status, attempts, max_attempts,
                                    output, started_at, finished_at)
    VALUES (v_tenant, v_run, 0, 'lookup', 'Look up the destination', 'ACTION', 'SUCCEEDED', 1, 2,
            '{"verdict": "SUSPICIOUS", "score": 52, "simulated": true}', now() - interval '25 minutes', now() - interval '25 minutes')
    RETURNING id INTO v_step;
    INSERT INTO playbook_step_attempts (tenant_id, run_step_id, attempt_no, success, retryable, message, started_at, finished_at)
    VALUES (v_tenant, v_step, 1, TRUE, FALSE, 'SIMULATED: lookup returned suspicious (score 52)',
            now() - interval '25 minutes', now() - interval '25 minutes');
    INSERT INTO playbook_run_steps (tenant_id, run_id, step_index, step_key, name, step_type, status, attempts, max_attempts,
                                    started_at)
    VALUES (v_tenant, v_run, 1, 'approve', 'Confirm the block', 'APPROVAL', 'WAITING_APPROVAL', 0, 1, now() - interval '25 minutes');
    INSERT INTO playbook_run_steps (tenant_id, run_id, step_index, step_key, name, step_type, status, attempts, max_attempts)
    VALUES (v_tenant, v_run, 2, 'block', 'Block the destination IP', 'ACTION', 'PENDING', 0, 3),
           (v_tenant, v_run, 3, 'notify', 'Tell the SOC channel', 'NOTIFY', 'PENDING', 0, 1);

    -- Run 3: failed (started without the required input) ---------------------------------------------------
    INSERT INTO playbook_runs (tenant_id, playbook_id, playbook_name, trigger_type, status, context, steps, started_by,
                               started_at, finished_at, error)
    VALUES (v_tenant, v_pb2, 'Disable compromised account', 'MANUAL', 'FAILED', '{"input.host": "hr-ws-008"}', v_steps2,
            v_tier2, v_t + interval '1 day', v_t + interval '1 day 10 minutes',
            'Step 2 (Disable the account) failed: Variable {{input.user}} has no value in this run')
    RETURNING id INTO v_run;
    INSERT INTO playbook_run_steps (tenant_id, run_id, step_index, step_key, name, step_type, status, attempts, max_attempts,
                                    decided_by, decision_note, started_at, finished_at)
    VALUES (v_tenant, v_run, 0, 'approve', 'Approve account containment', 'APPROVAL', 'SUCCEEDED', 0, 1, v_manager, NULL,
            v_t + interval '1 day', v_t + interval '1 day 9 minutes');
    INSERT INTO playbook_run_steps (tenant_id, run_id, step_index, step_key, name, step_type, status, attempts, max_attempts,
                                    error, started_at, finished_at)
    VALUES (v_tenant, v_run, 1, 'disable', 'Disable the account', 'ACTION', 'FAILED', 1, 3,
            'Variable {{input.user}} has no value in this run', v_t + interval '1 day 9 minutes', v_t + interval '1 day 10 minutes')
    RETURNING id INTO v_step;
    INSERT INTO playbook_step_attempts (tenant_id, run_step_id, attempt_no, success, retryable, message, started_at, finished_at)
    VALUES (v_tenant, v_step, 1, FALSE, FALSE, 'Variable {{input.user}} has no value in this run',
            v_t + interval '1 day 9 minutes', v_t + interval '1 day 10 minutes');
    INSERT INTO playbook_run_steps (tenant_id, run_id, step_index, step_key, name, step_type, status, attempts, max_attempts)
    VALUES (v_tenant, v_run, 2, 'sessions', 'Revoke sessions', 'ACTION', 'PENDING', 0, 3),
           (v_tenant, v_run, 3, 'isolate', 'Isolate the user''s host', 'ACTION', 'PENDING', 0, 2),
           (v_tenant, v_run, 4, 'notify', 'Tell the SOC channel', 'NOTIFY', 'PENDING', 0, 1);
END $$;

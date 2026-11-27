-- Synthetic incident workspace data for LOCAL development and tests only. Never loaded in prod.
-- Links escalated demo alerts to open incidents and gives those incidents a few tasks and timeline entries.
-- Runs once per database: it does nothing if any incident already has tasks or linked alerts.

DO $$
DECLARE
    v_tenant   UUID;
    v_incident RECORD;
    v_linked   INT;
BEGIN
    SELECT id INTO v_tenant FROM tenants WHERE slug = 'enterprise-soc';
    IF v_tenant IS NULL
       OR EXISTS (SELECT 1 FROM incident_tasks WHERE tenant_id = v_tenant)
       OR EXISTS (SELECT 1 FROM alerts WHERE tenant_id = v_tenant AND incident_id IS NOT NULL) THEN
        RETURN;
    END IF;

    FOR v_incident IN
        SELECT id, assignee_id, created_at, severity
          FROM incidents
         WHERE tenant_id = v_tenant AND status <> 'CLOSED' AND assignee_id IS NOT NULL
         ORDER BY created_at DESC
    LOOP
        INSERT INTO incident_events (tenant_id, incident_id, event_type, actor_user_id, summary, created_at)
        VALUES (v_tenant, v_incident.id, 'CREATED', v_incident.assignee_id,
                'Incident opened (demo data)', v_incident.created_at);

        -- Up to 3 escalated, unlinked alerts of the same severity.
        WITH picked AS (
            SELECT id FROM alerts
             WHERE tenant_id = v_tenant AND status = 'ESCALATED' AND incident_id IS NULL
               AND severity = v_incident.severity
             ORDER BY detected_at DESC
             LIMIT 3
        )
        UPDATE alerts a SET incident_id = v_incident.id FROM picked WHERE a.id = picked.id;
        GET DIAGNOSTICS v_linked = ROW_COUNT;

        IF v_linked > 0 THEN
            INSERT INTO incident_events (tenant_id, incident_id, event_type, actor_user_id, summary, created_at)
            VALUES (v_tenant, v_incident.id, 'ALERTS_LINKED', v_incident.assignee_id,
                    v_linked || ' alert(s) linked (demo data)', v_incident.created_at + interval '5 minutes');
        END IF;

        INSERT INTO incident_tasks (tenant_id, incident_id, title, status, assignee_id, created_by, created_at,
                                    completed_at)
        VALUES (v_tenant, v_incident.id, 'Collect logs from affected hosts', 'DONE', v_incident.assignee_id,
                v_incident.assignee_id, v_incident.created_at + interval '10 minutes',
                v_incident.created_at + interval '2 hours'),
               (v_tenant, v_incident.id, 'Identify initial access vector', 'IN_PROGRESS', v_incident.assignee_id,
                v_incident.assignee_id, v_incident.created_at + interval '15 minutes', NULL);
    END LOOP;
END $$;

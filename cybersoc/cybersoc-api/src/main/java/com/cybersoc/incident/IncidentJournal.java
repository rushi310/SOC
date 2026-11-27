package com.cybersoc.incident;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.incident.IncidentEnums.EventType;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import java.time.Clock;
import java.util.HashMap;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Records one change to an incident twice, in the caller's transaction: as a timeline entry (shown to responders)
 * and as an audit row (the append-only trail auditors read). Keeps the two from ever drifting apart.
 */
@Component
class IncidentJournal {

    static final String AUDIT_TARGET = "incident";

    private final IncidentEventRepository events;
    private final AuditService audit;
    private final Clock clock;

    IncidentJournal(IncidentEventRepository events, AuditService audit, Clock clock) {
        this.events = events;
        this.audit = audit;
        this.clock = clock;
    }

    void record(Incident incident, CurrentUser actor, EventType type, String auditAction, String summary,
                Map<String, Object> details) {
        Map<String, Object> clean = new HashMap<>();
        details.forEach((k, v) -> {
            if (v != null) {
                clean.put(k, v);
            }
        });
        events.save(new IncidentEvent(incident, type, actor.userId(), summary, clean, clock.instant()));
        Map<String, Object> auditDetails = new HashMap<>(clean);
        auditDetails.put("reference", incident.getReference());
        audit.record(new AuditEvent(actor.tenantId(), actor.userId(), actor.email(), auditAction,
                AuditLog.Outcome.SUCCESS, AUDIT_TARGET, incident.getId().toString(), ClientInfo.current(), auditDetails));
    }
}

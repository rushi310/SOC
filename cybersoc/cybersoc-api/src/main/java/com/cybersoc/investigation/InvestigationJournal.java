package com.cybersoc.investigation;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.investigation.InvestigationEnums.EventType;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import java.time.Clock;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Records one change to an investigation twice, in the caller's transaction: as a timeline entry (what the team
 * reads) and as an audit row (what auditors read), so the two can never drift apart.
 */
@Component
class InvestigationJournal {

    static final String AUDIT_TARGET = "investigation";

    private final InvestigationEventRepository events;
    private final AuditService audit;
    private final Clock clock;

    InvestigationJournal(InvestigationEventRepository events, AuditService audit, Clock clock) {
        this.events = events;
        this.audit = audit;
        this.clock = clock;
    }

    void record(Investigation investigation, CurrentUser actor, EventType type, String auditAction, String summary,
                Map<String, Object> details) {
        Map<String, Object> clean = clean(details);
        events.save(new InvestigationEvent(investigation, type.name(), actor.userId(), summary, clean, clock.instant()));
        Map<String, Object> auditDetails = new HashMap<>(clean);
        auditDetails.put("reference", investigation.getReference());
        audit.record(new AuditEvent(actor.tenantId(), actor.userId(), actor.email(), auditAction,
                AuditLog.Outcome.SUCCESS, AUDIT_TARGET, investigation.getId().toString(), ClientInfo.current(),
                auditDetails));
    }

    /** Builds a details map from key/value pairs, dropping nulls and turning enums and ids into strings. */
    static Map<String, Object> details(Object... keyValues) {
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            map.put(String.valueOf(keyValues[i]), keyValues[i + 1]);
        }
        return clean(map);
    }

    private static Map<String, Object> clean(Map<String, Object> details) {
        Map<String, Object> clean = new HashMap<>();
        details.forEach((k, v) -> {
            if (v != null) {
                clean.put(k, v instanceof Enum<?> e ? e.name() : v instanceof UUID u ? u.toString() : v);
            }
        });
        return clean;
    }
}

package com.cybersoc.detection;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.detection.DetectionEnums.EventType;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import java.time.Clock;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Records one change to a detection rule twice, in the caller's transaction: as a timeline entry and as an audit row,
 * so the two never drift apart.
 */
@Component
class DetectionJournal {

    static final String AUDIT_TARGET = "detection_rule";

    private final DetectionRuleEventRepository events;
    private final AuditService audit;
    private final Clock clock;

    DetectionJournal(DetectionRuleEventRepository events, AuditService audit, Clock clock) {
        this.events = events;
        this.audit = audit;
        this.clock = clock;
    }

    void record(DetectionRule rule, CurrentUser actor, EventType type, String auditAction, String summary,
                Map<String, Object> details) {
        Map<String, Object> clean = details(details);
        events.save(new DetectionRuleEvent(rule, type.name(), actor.userId(), summary, clean, clock.instant()));
        Map<String, Object> auditDetails = new HashMap<>(clean);
        auditDetails.put("reference", rule.getReference());
        audit.record(new AuditEvent(actor.tenantId(), actor.userId(), actor.email(), auditAction,
                AuditLog.Outcome.SUCCESS, AUDIT_TARGET, rule.getId().toString(), ClientInfo.current(), auditDetails));
    }

    /** Key/value pairs to a map, dropping nulls and turning enums and ids into strings. */
    static Map<String, Object> details(Object... keyValues) {
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            map.put(String.valueOf(keyValues[i]), keyValues[i + 1]);
        }
        return details(map);
    }

    private static Map<String, Object> details(Map<String, Object> details) {
        Map<String, Object> clean = new HashMap<>();
        details.forEach((k, v) -> {
            if (v != null) {
                clean.put(k, v instanceof Enum<?> e ? e.name() : v instanceof UUID u ? u.toString() : v);
            }
        });
        return clean;
    }
}

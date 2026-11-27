package com.cybersoc.hunting;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.hunting.HuntEnums.EventType;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import java.time.Clock;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/** Records one change to a hunt as a timeline entry and an audit row, in the caller's transaction. */
@Component
class HuntJournal {

    static final String AUDIT_TARGET = "hunt";

    private final HuntEventRepository events;
    private final AuditService audit;
    private final Clock clock;

    HuntJournal(HuntEventRepository events, AuditService audit, Clock clock) {
        this.events = events;
        this.audit = audit;
        this.clock = clock;
    }

    void record(Hunt hunt, CurrentUser actor, EventType type, String auditAction, String summary,
                Map<String, Object> details) {
        Map<String, Object> clean = clean(details);
        events.save(new HuntEvent(hunt, type.name(), actor.userId(), summary, clean, clock.instant()));
        Map<String, Object> auditDetails = new HashMap<>(clean);
        auditDetails.put("reference", hunt.getReference());
        audit.record(new AuditEvent(actor.tenantId(), actor.userId(), actor.email(), auditAction,
                AuditLog.Outcome.SUCCESS, AUDIT_TARGET, hunt.getId().toString(), ClientInfo.current(), auditDetails));
    }

    /** Key/value pairs to a map, dropping nulls and turning enums and ids into strings. */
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

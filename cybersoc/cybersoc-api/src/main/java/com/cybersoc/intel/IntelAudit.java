package com.cybersoc.intel;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/** Audit rows for threat intelligence changes, written in the caller's transaction. */
@Component
class IntelAudit {

    static final String INDICATOR = "indicator";
    static final String ACTOR = "threat_actor";
    static final String CAMPAIGN = "campaign";
    static final String REPORT = "intel_report";

    private final AuditService audit;

    IntelAudit(AuditService audit) {
        this.audit = audit;
    }

    void record(CurrentUser actor, String action, String targetType, UUID targetId, Object... keyValues) {
        audit.record(new AuditEvent(actor.tenantId(), actor.userId(), actor.email(), action, AuditLog.Outcome.SUCCESS,
                targetType, targetId.toString(), ClientInfo.current(), details(keyValues)));
    }

    /** Key/value pairs to a map, dropping nulls and turning enums and ids into strings. */
    static Map<String, Object> details(Object... keyValues) {
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            Object v = keyValues[i + 1];
            if (v != null) {
                map.put(String.valueOf(keyValues[i]), v instanceof Enum<?> e ? e.name() : v instanceof UUID u ? u.toString() : v);
            }
        }
        return map;
    }
}

package com.cybersoc.audit;

import com.cybersoc.security.ClientInfo;
import java.util.Map;
import java.util.UUID;

/**
 * What happened, who did it and to what. Business modules create these and hand them to AuditService.
 * Never put secrets (passwords, tokens) in {@code details}.
 */
public record AuditEvent(
        UUID tenantId,
        UUID actorUserId,
        String actorEmail,
        String action,
        AuditLog.Outcome outcome,
        String targetType,
        String targetId,
        ClientInfo client,
        Map<String, Object> details) {

    public AuditEvent {
        details = details == null ? Map.of() : Map.copyOf(details);
    }

    /** Well-known action names. Strings (not an enum) so new modules can add actions freely. */
    public static final class Actions {
        public static final String LOGIN = "AUTH_LOGIN";
        public static final String ACCOUNT_LOCKED = "AUTH_ACCOUNT_LOCKED";
        public static final String LOGOUT = "AUTH_LOGOUT";
        public static final String REFRESH_TOKEN_REUSE = "AUTH_REFRESH_TOKEN_REUSE";
        public static final String ACCESS_DENIED = "AUTHZ_ACCESS_DENIED";

        private Actions() {}
    }
}

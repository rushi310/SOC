package com.cybersoc.common.exception;

import org.springframework.http.HttpStatus;

/** Factory for the 409/422 errors shared by the alert and incident modules. */
public final class Conflicts {

    private Conflicts() {}

    /**
     * Optimistic concurrency: the client sends the version it last saw. If someone else changed the record since,
     * the request is refused instead of silently overwriting their change.
     */
    public static void requireVersion(long current, Long expected) {
        if (expected == null || current != expected) {
            throw new BusinessException(HttpStatus.CONFLICT, "CONCURRENT_MODIFICATION",
                    "This record was changed by someone else. Reload it and try again.");
        }
    }

    public static BusinessException invalidTransition(String what, Object from, String action) {
        return new BusinessException(HttpStatus.CONFLICT, "INVALID_TRANSITION",
                "Cannot " + action + " " + what + " in status " + from + ".");
    }

    public static BusinessException invalidAssignee() {
        return new BusinessException(HttpStatus.UNPROCESSABLE_ENTITY, "INVALID_ASSIGNEE",
                "The selected user cannot be assigned: they must be an active member of your organisation "
                        + "with the required permission.");
    }
}

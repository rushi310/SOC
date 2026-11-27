package com.cybersoc.alert;

/** Alert lifecycle. Transitions are enforced by {@link Alert}; see documentation/ALERTS_AND_INCIDENTS.md §3. */
public enum AlertStatus {
    NEW, IN_PROGRESS, ESCALATED, CLOSED;

    /** SQL expression ordering statuses by workflow position (for sorting). */
    static String rankSql(String column) {
        return "CASE " + column + " WHEN 'NEW' THEN 1 WHEN 'IN_PROGRESS' THEN 2 WHEN 'ESCALATED' THEN 3 ELSE 4 END";
    }
}

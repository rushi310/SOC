package com.cybersoc.incident;

import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

/**
 * Incident lifecycle (NIST SP 800-61). The allowed transitions are data, so the rule, the UI's "next step" buttons
 * and the tests all use the same table. See documentation/ALERTS_AND_INCIDENTS.md §4.
 */
public enum IncidentStatus {
    OPEN, INVESTIGATING, CONTAINED, ERADICATED, RECOVERED, IN_REVIEW, CLOSED;

    private static final Map<IncidentStatus, Set<IncidentStatus>> NEXT = Map.of(
            OPEN, EnumSet.of(INVESTIGATING),
            INVESTIGATING, EnumSet.of(CONTAINED, IN_REVIEW),
            CONTAINED, EnumSet.of(ERADICATED, INVESTIGATING),
            ERADICATED, EnumSet.of(RECOVERED),
            RECOVERED, EnumSet.of(IN_REVIEW),
            IN_REVIEW, EnumSet.of(CLOSED, INVESTIGATING),
            CLOSED, EnumSet.of(INVESTIGATING));

    public Set<IncidentStatus> next() {
        return EnumSet.copyOf(NEXT.get(this)); // every value is a non-empty EnumSet
    }

    public boolean canMoveTo(IncidentStatus target) {
        return NEXT.get(this).contains(target);
    }

    static String rankSql(String column) {
        return "CASE " + column + " WHEN 'OPEN' THEN 1 WHEN 'INVESTIGATING' THEN 2 WHEN 'CONTAINED' THEN 3"
                + " WHEN 'ERADICATED' THEN 4 WHEN 'RECOVERED' THEN 5 WHEN 'IN_REVIEW' THEN 6 ELSE 7 END";
    }
}

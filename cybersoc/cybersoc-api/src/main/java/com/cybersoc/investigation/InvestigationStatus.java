package com.cybersoc.investigation;

import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

/**
 * Investigation lifecycle. OPEN (triage of the question) → ACTIVE (being worked) ⇄ ON_HOLD (waiting for data) →
 * CONCLUDED (verdict recorded); a concluded investigation can be reopened. The table is the single source for the
 * rule, the UI's buttons and the tests. See documentation/INVESTIGATIONS_AND_THREAT_INTEL.md.
 */
public enum InvestigationStatus {
    OPEN, ACTIVE, ON_HOLD, CONCLUDED;

    private static final Map<InvestigationStatus, Set<InvestigationStatus>> NEXT = Map.of(
            OPEN, EnumSet.of(ACTIVE),
            ACTIVE, EnumSet.of(ON_HOLD, CONCLUDED),
            ON_HOLD, EnumSet.of(ACTIVE),
            CONCLUDED, EnumSet.of(ACTIVE));

    public Set<InvestigationStatus> next() {
        return EnumSet.copyOf(NEXT.get(this));
    }

    public boolean canMoveTo(InvestigationStatus target) {
        return NEXT.get(this).contains(target);
    }

    static String rankSql(String column) {
        return "CASE " + column + " WHEN 'OPEN' THEN 1 WHEN 'ACTIVE' THEN 2 WHEN 'ON_HOLD' THEN 3 ELSE 4 END";
    }
}

package com.cybersoc.hunting;

/** Value types of the hunting module (each matches a CHECK constraint in V9). */
public final class HuntEnums {

    private HuntEnums() {}

    /** ACTIVE (being worked, can be run) → CONCLUDED (outcome recorded, read-only); a concluded hunt can be reopened. */
    public enum HuntStatus { ACTIVE, CONCLUDED }

    /** What a concluded hunt found. */
    public enum Outcome { THREAT_FOUND, NO_FINDINGS, INCONCLUSIVE }

    /** How an alert came to be linked: raised from a hunt finding, or an existing alert linked to the hunt. */
    public enum AlertOrigin { RAISED, LINKED }

    /** Timeline entry types. */
    public enum EventType {
        CREATED, UPDATED, QUERY_CHANGED, TECHNIQUES_CHANGED, RUN, ALERT_RAISED, ALERTS_LINKED, ALERT_UNLINKED,
        INVESTIGATION_OPENED, INVESTIGATIONS_LINKED, INVESTIGATION_UNLINKED, PROMOTED_TO_RULE, CONCLUDED, REOPENED
    }
}

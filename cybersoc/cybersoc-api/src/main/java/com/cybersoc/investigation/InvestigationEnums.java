package com.cybersoc.investigation;

/** Small value types of the investigation module (each matches a CHECK constraint in V5). */
public final class InvestigationEnums {

    private InvestigationEnums() {}

    /** The answer an investigation reaches. */
    public enum Verdict { MALICIOUS, SUSPICIOUS, BENIGN, INCONCLUSIVE }

    /** How two observables are related, read as "source RELATION target" (e.g. host COMMUNICATED_WITH ip). */
    public enum Relation {
        COMMUNICATED_WITH, RESOLVES_TO, HOSTS, DOWNLOADED, EXECUTED, LOGGED_INTO, SENT_EMAIL_TO, OWNS, RELATED_TO
    }

    /** Evidence is a reference to an artefact (stored elsewhere) or an excerpt; uploads come with object storage. */
    public enum EvidenceKind {
        LOG_EXCERPT, FILE_REFERENCE, SCREENSHOT_REFERENCE, PCAP_REFERENCE, MEMORY_DUMP_REFERENCE, QUERY_RESULT, OTHER
    }

    /** Timeline entry types. */
    public enum EventType {
        CREATED, UPDATED, OWNER_CHANGED, STATUS_CHANGED, ALERTS_LINKED, ALERT_UNLINKED, INCIDENTS_LINKED,
        INCIDENT_UNLINKED, OBSERVABLE_ADDED, OBSERVABLE_REMOVED, RELATIONSHIP_ADDED, RELATIONSHIP_REMOVED,
        EVIDENCE_ADDED, NOTE_ADDED, INDICATORS_LINKED, INDICATOR_UNLINKED, OBSERVABLE_PROMOTED
    }
}

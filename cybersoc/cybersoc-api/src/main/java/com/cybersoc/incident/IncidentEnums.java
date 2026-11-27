package com.cybersoc.incident;

/** Small value types of the incident module (each matches a CHECK constraint in V4). */
public final class IncidentEnums {

    private IncidentEnums() {}

    public enum Category {
        MALWARE, PHISHING, UNAUTHORIZED_ACCESS, DATA_EXFILTRATION, DENIAL_OF_SERVICE, INSIDER_THREAT,
        POLICY_VIOLATION, OTHER, UNCLASSIFIED
    }

    public enum TaskStatus {
        OPEN, IN_PROGRESS, DONE, CANCELLED;

        boolean isOpen() {
            return this == OPEN || this == IN_PROGRESS;
        }
    }

    public enum EvidenceKind { IP_ADDRESS, DOMAIN, URL, FILE_HASH, EMAIL, LOG_EXCERPT, FILE_REFERENCE, OTHER }

    public enum ContainmentType { ISOLATE_HOST, DISABLE_ACCOUNT, RESET_CREDENTIALS, BLOCK_IP, BLOCK_DOMAIN, QUARANTINE_FILE }

    public enum ContainmentStatus {
        PENDING_APPROVAL, APPROVED, REJECTED, EXECUTED, CANCELLED;

        /** Still in flight: blocks closing the incident. */
        boolean isOutstanding() {
            return this == PENDING_APPROVAL || this == APPROVED;
        }
    }

    /** Timeline entry types. */
    public enum EventType {
        CREATED, UPDATED, ASSIGNED, STATUS_CHANGED, ALERTS_LINKED, ALERT_UNLINKED, TASK_CREATED, TASK_UPDATED,
        EVIDENCE_ADDED, NOTE, CONTAINMENT_REQUESTED, CONTAINMENT_APPROVED, CONTAINMENT_REJECTED,
        CONTAINMENT_EXECUTED, CONTAINMENT_CANCELLED
    }
}

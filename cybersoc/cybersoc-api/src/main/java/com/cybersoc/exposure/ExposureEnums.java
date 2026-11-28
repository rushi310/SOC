package com.cybersoc.exposure;

/** Value sets of exposure management (match the CHECK constraints in V13). */
public final class ExposureEnums {

    private ExposureEnums() {}

    public enum ExposureKind { VULNERABILITY, MISCONFIGURATION, EXPOSED_SERVICE }

    public enum ExposureStatus {
        OPEN, IN_REMEDIATION, REMEDIATED, RISK_ACCEPTED, FALSE_POSITIVE;

        /** Still needs work (counts for SLAs and overdue). */
        public boolean actionable() {
            return this == OPEN || this == IN_REMEDIATION;
        }

        /** Closed: remediated or a false positive. */
        public boolean closed() {
            return this == REMEDIATED || this == FALSE_POSITIVE;
        }
    }

    public enum ExposureSource { MANUAL, SIMULATED_SCAN }

    public enum ExposureEventType {
        CREATED, STATUS_CHANGED, ASSIGNED, UNASSIGNED, COMMENT, RESCORED, SEEN_AGAIN, ACCEPTANCE_EXPIRED
    }

    /** What the caller may do with an exposure right now (status + permissions). Drives the UI. */
    public enum ExposureAction { START_REMEDIATION, REMEDIATE, ACCEPT_RISK, MARK_FALSE_POSITIVE, REOPEN, ASSIGN, COMMENT }
}

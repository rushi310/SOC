package com.cybersoc.playbook;

import java.util.EnumSet;
import java.util.Set;

/** Value types of the playbook module (each matches a CHECK constraint in V11). */
public final class PlaybookEnums {

    private PlaybookEnums() {}

    /** DRAFT (editable) → ACTIVE (runs; read-only) ⇄ DISABLED (editable, does not run). */
    public enum PlaybookStatus { DRAFT, ACTIVE, DISABLED }

    public enum TriggerType { MANUAL, ALERT }

    /** What a person says when approving a step whose action has an unknown outcome. */
    public enum DecisionOutcome { RETRY, EXECUTED }

    public enum StepType { ACTION, APPROVAL, NOTIFY }

    /** What a failed step does to the run: stop it (default) or record the failure and continue. */
    public enum OnFailure { STOP, CONTINUE }

    public enum RunStatus {
        RUNNING, WAITING_APPROVAL, RETRY_WAIT, SUCCEEDED, FAILED, REJECTED, CANCELLED;

        static final Set<RunStatus> FINISHED = EnumSet.of(SUCCEEDED, FAILED, REJECTED, CANCELLED);

        public boolean finished() {
            return FINISHED.contains(this);
        }
    }

    public enum StepStatus {
        PENDING, WAITING_APPROVAL, RETRY_WAIT, SUCCEEDED, FAILED, SKIPPED, REJECTED, CANCELLED;

        public boolean finished() {
            return this == SUCCEEDED || this == FAILED || this == SKIPPED || this == REJECTED || this == CANCELLED;
        }
    }
}

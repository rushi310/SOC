package com.cybersoc.playbook;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * How playbooks run.
 *
 * @param executionMode      ISOLATED (default since Review A): connectors are called outside transactions, through the action
 *                           ledger. LEGACY (explicit rollback): steps run inside the caller's transaction, as before Phase 19.
 *                           Decides for NEW runs; a run that the isolated executor owns always stays with it.
 * @param emergencyStop      platform-wide: no action starts anywhere while true
 * @param actionTimeout      how long one connector call may take
 * @param claimGrace         after the timeout, how long until an unfinished claim counts as abandoned
 * @param lease              how long a worker holds a run without renewing
 * @param requestBudget      how long a web request keeps running steps before the worker takes over
 * @param workerBudget       how long the worker stays with one run per round
 * @param unknownRetryWindow how long an unknown SET_STATE outcome may be retried automatically; at most 15 minutes
 * @param maxResumeAge       older pending work is not executed any more (a paused tenant, a disabled worker)
 * @param pausePoll          how often paused runs are looked at
 * @param maxFailures        internal errors in a row before a run is given up
 */
@ConfigurationProperties("cybersoc.playbooks")
public record PlaybookProperties(
        @DefaultValue("ISOLATED") ExecutionMode executionMode,
        @DefaultValue("false") boolean emergencyStop,
        @DefaultValue("30s") Duration actionTimeout,
        @DefaultValue("30s") Duration claimGrace,
        @DefaultValue("90s") Duration lease,
        @DefaultValue("10s") Duration requestBudget,
        @DefaultValue("60s") Duration workerBudget,
        @DefaultValue("15m") Duration unknownRetryWindow,
        @DefaultValue("24h") Duration maxResumeAge,
        @DefaultValue("60s") Duration pausePoll,
        @DefaultValue("10") int maxFailures) {

    public enum ExecutionMode { LEGACY, ISOLATED }

    public PlaybookProperties {
        if (unknownRetryWindow.compareTo(Duration.ofMinutes(15)) > 0) {
            throw new IllegalArgumentException("cybersoc.playbooks.unknown-retry-window must not exceed 15 minutes");
        }
        if (actionTimeout.isNegative() || actionTimeout.isZero() || maxFailures < 1) {
            throw new IllegalArgumentException("cybersoc.playbooks: action-timeout and max-failures must be positive");
        }
        // A worker must never lose its run while a call it made may still be in progress.
        if (lease.compareTo(actionTimeout.plus(claimGrace)) <= 0) {
            throw new IllegalArgumentException("cybersoc.playbooks.lease must be longer than action-timeout + claim-grace");
        }
    }

    boolean isolated() {
        return executionMode == ExecutionMode.ISOLATED;
    }
}

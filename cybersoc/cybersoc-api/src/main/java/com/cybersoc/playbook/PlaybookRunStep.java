package com.cybersoc.playbook;

import com.cybersoc.playbook.PlaybookEnums.StepStatus;
import com.cybersoc.playbook.PlaybookEnums.StepType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.DynamicUpdate;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** The state of one step within one run. */
@Entity
@Table(name = "playbook_run_steps")
@DynamicUpdate
public class PlaybookRunStep {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "run_id", nullable = false, updatable = false)
    private UUID runId;

    @Column(name = "step_index", nullable = false, updatable = false)
    private int stepIndex;

    @Column(name = "step_key", nullable = false, updatable = false)
    private String stepKey;

    @Column(nullable = false, updatable = false)
    private String name;

    @Enumerated(EnumType.STRING)
    @Column(name = "step_type", nullable = false, updatable = false)
    private StepType type;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private StepStatus status;

    @Column(nullable = false)
    private int attempts;

    @Column(name = "max_attempts", nullable = false, updatable = false)
    private int maxAttempts;

    @Column(name = "next_attempt_at")
    private Instant nextAttemptAt;

    @JdbcTypeCode(SqlTypes.JSON)
    private Map<String, Object> output;

    private String error;

    @Column(name = "decided_by")
    private UUID decidedBy;

    @Column(name = "decision_note")
    private String decisionNote;

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "finished_at")
    private Instant finishedAt;

    @Version
    private long version;

    protected PlaybookRunStep() {
        // for JPA
    }

    public PlaybookRunStep(PlaybookRun run, int index, PlaybookDefinition.Step step) {
        this.tenantId = run.getTenantId();
        this.runId = run.getId();
        this.stepIndex = index;
        this.stepKey = step.key();
        this.name = step.name();
        this.type = step.type();
        this.status = StepStatus.PENDING;
        this.maxAttempts = step.attempts();
    }

    int startAttempt(Instant now) {
        if (startedAt == null) {
            startedAt = now;
        }
        attempts++;
        nextAttemptAt = null;
        if (status == StepStatus.RETRY_WAIT) {
            status = StepStatus.PENDING; // keeps CHECK (RETRY_WAIT ⇔ next_attempt_at) true during the attempt
        }
        return attempts;
    }

    boolean canRetry() {
        return attempts < maxAttempts;
    }

    void succeed(Map<String, Object> output, Instant now) {
        this.status = StepStatus.SUCCEEDED;
        this.output = output == null || output.isEmpty() ? null : Map.copyOf(output);
        this.error = null;
        this.nextAttemptAt = null;
        this.finishedAt = now;
    }

    void retryAt(Instant at, String error) {
        this.status = StepStatus.RETRY_WAIT;
        this.nextAttemptAt = at;
        this.error = error;
    }

    void fail(String error, Instant now) {
        this.status = StepStatus.FAILED;
        this.error = error;
        this.nextAttemptAt = null;
        this.finishedAt = now;
    }

    void waitForApproval(Instant now) {
        this.status = StepStatus.WAITING_APPROVAL;
        if (startedAt == null) {
            startedAt = now;
        }
    }

    /** Nobody knows whether the action happened: a person decides (recorded in the action ledger). */
    void awaitOutcomeDecision(String error) {
        this.status = StepStatus.WAITING_APPROVAL;
        this.error = error;
        this.nextAttemptAt = null;
    }

    /** An independent person allowed another execution after an unknown outcome: a fresh set of attempts. */
    void approveRepetition() {
        this.status = StepStatus.PENDING;
        this.attempts = 0;
        this.error = null;
    }

    void decide(boolean approved, UUID userId, String note, Instant now) {
        this.status = approved ? StepStatus.SUCCEEDED : StepStatus.REJECTED;
        this.decidedBy = userId;
        this.decisionNote = note;
        this.finishedAt = now;
    }

    void cancel(Instant now) {
        this.status = StepStatus.CANCELLED;
        this.nextAttemptAt = null;
        this.finishedAt = now;
    }

    /** Manual retry of a failed step: a fresh set of attempts (the attempt history is kept). */
    void reset() {
        this.status = StepStatus.PENDING;
        this.attempts = 0;
        this.error = null;
        this.finishedAt = null;
    }

    public UUID getId() { return id; }
    public int getStepIndex() { return stepIndex; }
    public String getName() { return name; }
    public StepType getType() { return type; }
    public StepStatus getStatus() { return status; }
    public int getAttempts() { return attempts; }
    public Instant getNextAttemptAt() { return nextAttemptAt; }
    public UUID getRunId() { return runId; }
    public int getMaxAttempts() { return maxAttempts; }
    public Map<String, Object> getOutput() { return output; }
    public String getError() { return error; }
    public UUID getDecidedBy() { return decidedBy; }
    public String getDecisionNote() { return decisionNote; }
    public Instant getStartedAt() { return startedAt; }
    public Instant getFinishedAt() { return finishedAt; }
}

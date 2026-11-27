package com.cybersoc.incident;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.incident.IncidentEnums.ContainmentStatus;
import com.cybersoc.incident.IncidentEnums.ContainmentType;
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
import java.util.UUID;
import org.springframework.http.HttpStatus;

/**
 * An approval-controlled containment step (isolate a host, disable an account, ...).
 *
 * <p>Workflow: PENDING_APPROVAL → APPROVED → EXECUTED, or → REJECTED / CANCELLED. The approver must not be the
 * requester (four-eyes; also a CHECK constraint). Execution is SIMULATED until real connectors exist (Phase 11).
 */
@Entity
@Table(name = "containment_actions")
public class ContainmentAction {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "incident_id", nullable = false, updatable = false)
    private UUID incidentId;

    @Enumerated(EnumType.STRING)
    @Column(name = "action_type", nullable = false, updatable = false)
    private ContainmentType actionType;

    @Column(nullable = false, updatable = false)
    private String target;

    @Column(nullable = false, updatable = false)
    private String reason;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ContainmentStatus status;

    @Column(name = "requested_by", nullable = false, updatable = false)
    private UUID requestedBy;

    @Column(name = "requested_at", nullable = false, updatable = false)
    private Instant requestedAt;

    @Column(name = "decided_by")
    private UUID decidedBy;

    @Column(name = "decided_at")
    private Instant decidedAt;

    @Column(name = "decision_note")
    private String decisionNote;

    @Column(name = "executed_by")
    private UUID executedBy;

    @Column(name = "executed_at")
    private Instant executedAt;

    @Column(name = "execution_result")
    private String executionResult;

    @Column(nullable = false)
    private boolean simulated = true;

    @Version
    private long version;

    protected ContainmentAction() {
        // for JPA
    }

    public ContainmentAction(Incident incident, ContainmentType actionType, String target, String reason,
                             UUID requestedBy, Instant now) {
        this.tenantId = incident.getTenantId();
        this.incidentId = incident.getId();
        this.actionType = actionType;
        this.target = target;
        this.reason = reason;
        this.requestedBy = requestedBy;
        this.requestedAt = now;
        this.status = ContainmentStatus.PENDING_APPROVAL;
    }

    public void approve(UUID approver, String note, Instant now) {
        decide(approver, note, now, ContainmentStatus.APPROVED, "approve");
    }

    public void reject(UUID approver, String note, Instant now) {
        decide(approver, note, now, ContainmentStatus.REJECTED, "reject");
    }

    /** SIMULATED: records the execution; no external system is contacted. */
    public void executeSimulated(UUID executor, Instant now) {
        if (status != ContainmentStatus.APPROVED) {
            throw new BusinessException(HttpStatus.CONFLICT, "CONTAINMENT_NOT_APPROVED",
                    "Only an approved containment action can be executed.");
        }
        this.status = ContainmentStatus.EXECUTED;
        this.executedBy = executor;
        this.executedAt = now;
        this.simulated = true;
        this.executionResult = "SIMULATED: recorded as executed. No connector is configured, so no external "
                + "system was changed (real execution arrives with integrations in Phase 11).";
    }

    public void cancel(Instant now) {
        if (!status.isOutstanding()) {
            throw Conflicts.invalidTransition("a containment action", status, "cancel");
        }
        this.status = ContainmentStatus.CANCELLED;
        this.decidedAt = decidedAt == null ? now : decidedAt;
    }

    private void decide(UUID approver, String note, Instant now, ContainmentStatus outcome, String action) {
        if (status != ContainmentStatus.PENDING_APPROVAL) {
            throw Conflicts.invalidTransition("a containment action", status, action);
        }
        if (approver.equals(requestedBy)) {
            throw new BusinessException(HttpStatus.FORBIDDEN, "SELF_APPROVAL_FORBIDDEN",
                    "A containment action must be approved or rejected by someone other than the requester.");
        }
        this.status = outcome;
        this.decidedBy = approver;
        this.decidedAt = now;
        this.decisionNote = note;
    }

    public UUID getId() { return id; }
    public UUID getIncidentId() { return incidentId; }
    public ContainmentType getActionType() { return actionType; }
    public String getTarget() { return target; }
    public ContainmentStatus getStatus() { return status; }
    public UUID getRequestedBy() { return requestedBy; }
}

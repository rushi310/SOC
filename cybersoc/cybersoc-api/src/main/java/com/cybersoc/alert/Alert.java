package com.cybersoc.alert;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.DynamicUpdate;
import org.springframework.http.HttpStatus;

/**
 * Write model of an alert: only the columns that alert operations change are mapped (status, assignment,
 * disposition, incident link). Detection data (IPs, source, risk) is written by integrations and read through
 * {@link AlertQueryRepository}. Never returned from a controller.
 *
 * <p>The lifecycle rules live here as behaviour, so no caller can put an alert into an invalid state.
 */
@Entity
@Table(name = "alerts")
@DynamicUpdate
public class Alert {

    @Id
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(insertable = false, updatable = false)
    private String reference;

    @Column(insertable = false, updatable = false)
    private String title;

    @Enumerated(EnumType.STRING)
    @Column(insertable = false, updatable = false)
    private Severity severity;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private AlertStatus status;

    @Column(name = "assignee_id")
    private UUID assigneeId;

    @Enumerated(EnumType.STRING)
    private AlertDisposition disposition;

    @Column(name = "resolution_note")
    private String resolutionNote;

    @Column(name = "incident_id")
    private UUID incidentId;

    @Column(name = "closed_at")
    private Instant closedAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Version
    private long version;

    protected Alert() {
        // for JPA; alerts are created by integrations (SQL), not through this entity
    }

    // ---- lifecycle -----------------------------------------------------------------

    public void assign(UUID userId, Instant now) {
        requireNot(AlertStatus.CLOSED, "assign");
        this.assigneeId = userId;
        touch(now);
    }

    /** NEW → IN_PROGRESS. An unassigned alert is taken by the analyst who starts it. */
    public void start(UUID actorId, Instant now) {
        if (status != AlertStatus.NEW) {
            throw Conflicts.invalidTransition("an alert", status, "start");
        }
        if (assigneeId == null) {
            assigneeId = actorId;
        }
        status = AlertStatus.IN_PROGRESS;
        touch(now);
    }

    /** NEW / IN_PROGRESS → ESCALATED. */
    public void escalate(Instant now) {
        if (status != AlertStatus.NEW && status != AlertStatus.IN_PROGRESS) {
            throw Conflicts.invalidTransition("an alert", status, "escalate");
        }
        status = AlertStatus.ESCALATED;
        touch(now);
    }

    public void close(AlertDisposition disposition, String note, Instant now) {
        requireNot(AlertStatus.CLOSED, "close");
        if (disposition == null) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "DISPOSITION_REQUIRED", "A disposition is required to close an alert.");
        }
        this.status = AlertStatus.CLOSED;
        this.disposition = disposition;
        this.resolutionNote = note;
        this.closedAt = now;
        touch(now);
    }

    /** CLOSED → IN_PROGRESS: the previous triage outcome no longer applies. */
    public void reopen(Instant now) {
        if (status != AlertStatus.CLOSED) {
            throw Conflicts.invalidTransition("an alert", status, "reopen");
        }
        this.status = AlertStatus.IN_PROGRESS;
        this.disposition = null;
        this.resolutionNote = null;
        this.closedAt = null;
        touch(now);
    }

    /** Escalates into an incident. Open alerts become ESCALATED; a closed alert keeps its triage outcome. */
    public void linkToIncident(UUID incidentId, Instant now) {
        if (this.incidentId != null) {
            throw new BusinessException(HttpStatus.CONFLICT, "ALERT_ALREADY_LINKED",
                    "Alert " + reference + " is already linked to an incident.");
        }
        this.incidentId = incidentId;
        if (status == AlertStatus.NEW || status == AlertStatus.IN_PROGRESS) {
            status = AlertStatus.ESCALATED;
        }
        touch(now);
    }

    /** Back to the analyst queue: an ESCALATED alert returns to IN_PROGRESS. */
    public void unlinkFromIncident(Instant now) {
        this.incidentId = null;
        if (status == AlertStatus.ESCALATED) {
            status = AlertStatus.IN_PROGRESS;
        }
        touch(now);
    }

    private void requireNot(AlertStatus forbidden, String action) {
        if (status == forbidden) {
            throw Conflicts.invalidTransition("an alert", status, action);
        }
    }

    private void touch(Instant now) {
        this.updatedAt = now;
    }

    // ---- accessors -----------------------------------------------------------------

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public String getReference() { return reference; }
    public String getTitle() { return title; }
    public Severity getSeverity() { return severity; }
    public AlertStatus getStatus() { return status; }
    public UUID getAssigneeId() { return assigneeId; }
    public AlertDisposition getDisposition() { return disposition; }
    public String getResolutionNote() { return resolutionNote; }
    public UUID getIncidentId() { return incidentId; }
    public Instant getClosedAt() { return closedAt; }
    public long getVersion() { return version; }

    /** Test factory: an alert in a given state without a database. */
    static Alert forTest(UUID tenantId, String reference, AlertStatus status) {
        Alert alert = new Alert();
        alert.id = UUID.randomUUID();
        alert.tenantId = tenantId;
        alert.reference = reference;
        alert.status = status;
        if (status == AlertStatus.CLOSED) {
            alert.disposition = AlertDisposition.UNDETERMINED;
            alert.closedAt = Instant.EPOCH;
        }
        return alert;
    }
}

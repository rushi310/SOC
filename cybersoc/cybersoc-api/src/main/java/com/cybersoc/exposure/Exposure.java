package com.cybersoc.exposure;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.exposure.ExposureEnums.ExposureAction;
import com.cybersoc.exposure.ExposureEnums.ExposureKind;
import com.cybersoc.exposure.ExposureEnums.ExposureSource;
import com.cybersoc.exposure.ExposureEnums.ExposureStatus;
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
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.hibernate.annotations.DynamicUpdate;
import org.springframework.http.HttpStatus;

/**
 * An exposure (write model) and its remediation workflow:
 * <pre>
 * OPEN ──start──▶ IN_REMEDIATION
 *  │  └──────────────┴──▶ REMEDIATED | FALSE_POSITIVE | RISK_ACCEPTED (until a date) ──reopen──▶ OPEN
 * RISK_ACCEPTED ──acceptance expires──▶ OPEN
 * </pre>
 * Risk score, factors and last-seen time are written with SQL by scans and rescoring (no version bump).
 */
@Entity
@Table(name = "exposures")
@DynamicUpdate
public class Exposure {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(insertable = false, updatable = false)
    private String reference;

    @Column(name = "asset_id", nullable = false, updatable = false)
    private UUID assetId;

    @Column(name = "vulnerability_id", updatable = false)
    private UUID vulnerabilityId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private ExposureKind kind;

    @Column(nullable = false, updatable = false)
    private String title;

    @Column(updatable = false)
    private String details;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private Severity severity;

    @Column(updatable = false)
    private Integer port;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ExposureStatus status;

    @Column(name = "assignee_id")
    private UUID assigneeId;

    @Column(name = "due_at", nullable = false, updatable = false)
    private Instant dueAt;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private ExposureSource source;

    @Column(name = "first_seen_at", nullable = false, updatable = false)
    private Instant firstSeenAt;

    @Column(name = "last_seen_at", nullable = false, updatable = false)
    private Instant lastSeenAt;

    @Column(name = "resolution_note")
    private String resolutionNote;

    @Column(name = "resolved_at")
    private Instant resolvedAt;

    @Column(name = "accepted_until")
    private Instant acceptedUntil;

    @Column(name = "accepted_by")
    private UUID acceptedBy;

    @Column(name = "acceptance_reason")
    private String acceptanceReason;

    @Column(name = "created_by", updatable = false)
    private UUID createdBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Version
    private long version;

    protected Exposure() {
        // for JPA
    }

    @SuppressWarnings("java:S107")
    public Exposure(UUID tenantId, UUID assetId, UUID vulnerabilityId, ExposureKind kind, String title, String details,
                    Severity severity, Integer port, UUID createdBy, Instant now) {
        this.tenantId = tenantId;
        this.assetId = assetId;
        this.vulnerabilityId = vulnerabilityId;
        this.kind = kind;
        this.title = title;
        this.details = details;
        this.severity = severity;
        this.port = port;
        this.status = ExposureStatus.OPEN;
        this.source = ExposureSource.MANUAL;
        this.firstSeenAt = now;
        this.lastSeenAt = now;
        this.dueAt = RiskScoring.dueAt(severity, now);
        this.createdBy = createdBy;
        this.createdAt = now;
        this.updatedAt = now;
    }

    // ---- workflow ------------------------------------------------------------------------

    public static List<ExposureAction> allowedActions(ExposureStatus status, boolean manage) {
        List<ExposureAction> actions = new ArrayList<>();
        if (!manage) {
            return actions;
        }
        if (status == ExposureStatus.OPEN) {
            actions.add(ExposureAction.START_REMEDIATION);
        }
        if (status.actionable()) {
            actions.addAll(List.of(ExposureAction.REMEDIATE, ExposureAction.ACCEPT_RISK, ExposureAction.MARK_FALSE_POSITIVE));
        }
        if (!status.actionable()) {
            actions.add(ExposureAction.REOPEN);
        }
        if (!status.closed()) {
            actions.add(ExposureAction.ASSIGN);
        }
        actions.add(ExposureAction.COMMENT);
        return actions;
    }

    public void startRemediation(long expectedVersion, Instant now) {
        Conflicts.requireVersion(version, expectedVersion);
        require(status == ExposureStatus.OPEN, "start remediation of");
        status = ExposureStatus.IN_REMEDIATION;
        updatedAt = now;
    }

    public void remediate(long expectedVersion, String note, Instant now) {
        close(expectedVersion, ExposureStatus.REMEDIATED, note, now, "mark as remediated");
    }

    public void markFalsePositive(long expectedVersion, String note, Instant now) {
        close(expectedVersion, ExposureStatus.FALSE_POSITIVE, note, now, "mark as a false positive");
    }

    private void close(long expectedVersion, ExposureStatus target, String note, Instant now, String action) {
        Conflicts.requireVersion(version, expectedVersion);
        require(status.actionable(), action);
        status = target;
        resolutionNote = note;
        resolvedAt = now;
        updatedAt = now;
    }

    public void acceptRisk(long expectedVersion, String reason, Instant until, UUID by, Instant now) {
        Conflicts.requireVersion(version, expectedVersion);
        require(status.actionable(), "accept the risk of");
        if (!until.isAfter(now)) {
            throw invalid("The acceptance must end in the future.");
        }
        if (until.isAfter(now.plus(RiskScoring.maxAcceptance(severity)))) {
            throw invalid(severity == Severity.CRITICAL
                    ? "Critical exposures can be accepted for at most 90 days."
                    : "A risk can be accepted for at most one year.");
        }
        status = ExposureStatus.RISK_ACCEPTED;
        acceptedUntil = until;
        acceptedBy = by;
        acceptanceReason = reason;
        updatedAt = now;
    }

    public void reopen(long expectedVersion, Instant now) {
        Conflicts.requireVersion(version, expectedVersion);
        require(!status.actionable(), "reopen");
        backToOpen(now);
    }

    /** Ends an acceptance whose date has passed (scheduler). Returns false when there is nothing to expire. */
    public boolean expireAcceptance(Instant now) {
        if (status != ExposureStatus.RISK_ACCEPTED || acceptedUntil.isAfter(now)) {
            return false;
        }
        backToOpen(now);
        return true;
    }

    private void backToOpen(Instant now) {
        status = ExposureStatus.OPEN;
        resolutionNote = null;
        resolvedAt = null;
        acceptedUntil = null;
        acceptedBy = null;
        acceptanceReason = null;
        updatedAt = now;
    }

    public void assign(long expectedVersion, UUID assignee, Instant now) {
        Conflicts.requireVersion(version, expectedVersion);
        require(!status.closed(), "assign");
        assigneeId = assignee;
        updatedAt = now;
    }

    private void require(boolean allowed, String action) {
        if (!allowed) {
            throw Conflicts.invalidTransition("an exposure", status, action);
        }
    }

    private static BusinessException invalid(String message) {
        return new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_ACCEPTANCE", message);
    }

    public UUID getId() {
        return id;
    }

    public UUID getTenantId() {
        return tenantId;
    }

    public String getReference() {
        return reference;
    }

    public UUID getAssetId() {
        return assetId;
    }

    public ExposureStatus getStatus() {
        return status;
    }

    public UUID getAssigneeId() {
        return assigneeId;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getTitle() {
        return title;
    }

    public long getVersion() {
        return version;
    }
}

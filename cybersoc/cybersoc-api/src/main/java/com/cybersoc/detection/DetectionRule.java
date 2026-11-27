package com.cybersoc.detection;

import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.detection.DetectionEnums.RuleAction;
import com.cybersoc.detection.DetectionEnums.RuleStatus;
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
import org.hibernate.annotations.DynamicUpdate;

/**
 * A detection rule: write model with its lifecycle. The definition lives in immutable {@link DetectionRuleVersion}s;
 * this row tracks which version is the latest and which one is deployed. Never returned from a controller.
 * {@code last_evaluated_at} is written by the engine with plain SQL, so it never bumps {@code version}.
 */
@Entity
@Table(name = "detection_rules")
@DynamicUpdate
public class DetectionRule {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(insertable = false, updatable = false)
    private String reference;

    @Column(nullable = false)
    private String name;

    private String description;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private RuleStatus status;

    @Column(name = "latest_version", nullable = false)
    private int latestVersion;

    @Column(name = "deployed_version")
    private Integer deployedVersion;

    @Column(name = "owner_id")
    private UUID ownerId;

    @Column(name = "created_by", nullable = false, updatable = false)
    private UUID createdBy;

    @Column(name = "deployed_by")
    private UUID deployedBy;

    @Column(name = "deployed_at")
    private Instant deployedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Version
    private long version;

    protected DetectionRule() {
        // for JPA
    }

    public DetectionRule(UUID tenantId, String name, String description, UUID createdBy, Instant now) {
        this.tenantId = tenantId;
        this.name = name;
        this.description = description;
        this.status = RuleStatus.DRAFT;
        this.latestVersion = 1;
        this.ownerId = createdBy;
        this.createdBy = createdBy;
        this.createdAt = now;
        this.updatedAt = now;
    }

    // ---- behaviour -----------------------------------------------------------------

    public void updateDetails(String name, String description, Instant now) {
        requireEditable("update");
        if (name != null) {
            this.name = name;
        }
        if (description != null) {
            this.description = description.isBlank() ? null : description;
        }
        this.updatedAt = now;
    }

    /** Records that a new version was saved; a deployed version keeps running until the new one is deployed. */
    public int nextVersion(Instant now) {
        requireEditable("change the definition of");
        this.latestVersion++;
        this.updatedAt = now;
        return latestVersion;
    }

    /** Puts the latest version live. The caller has checked that it passed its tests. */
    public void deploy(UUID userId, Instant now) {
        require(RuleAction.DEPLOY, "deploy");
        this.deployedVersion = latestVersion;
        this.deployedBy = userId;
        this.deployedAt = now;
        this.status = RuleStatus.ACTIVE;
        this.updatedAt = now;
    }

    public void disable(Instant now) {
        require(RuleAction.DISABLE, "disable");
        this.status = RuleStatus.DISABLED;
        this.updatedAt = now;
    }

    public void enable(Instant now) {
        require(RuleAction.ENABLE, "enable");
        this.status = RuleStatus.ACTIVE;
        this.updatedAt = now;
    }

    public void deprecate(Instant now) {
        require(RuleAction.DEPRECATE, "deprecate");
        this.status = RuleStatus.DEPRECATED;
        this.updatedAt = now;
    }

    /** A deprecated rule is a record: nothing about it changes any more. */
    public void requireEditable(String action) {
        if (status == RuleStatus.DEPRECATED) {
            throw Conflicts.invalidTransition("a detection rule", status, action);
        }
    }

    private void require(RuleAction action, String verb) {
        if (!status.allows(action)) {
            throw Conflicts.invalidTransition("a detection rule", status, verb);
        }
    }

    public boolean hasPendingChanges() {
        return deployedVersion != null && deployedVersion < latestVersion;
    }

    // ---- accessors -----------------------------------------------------------------

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public String getReference() { return reference; }
    public String getName() { return name; }
    public RuleStatus getStatus() { return status; }
    public int getLatestVersion() { return latestVersion; }
    public Integer getDeployedVersion() { return deployedVersion; }
    public long getVersion() { return version; }

    /** Test factory: a rule in a given state without a database. */
    static DetectionRule forTest(RuleStatus status, int latest, Integer deployed) {
        DetectionRule rule = new DetectionRule(UUID.randomUUID(), "t", null, UUID.randomUUID(),
                Instant.parse("2026-01-01T00:00:00Z"));
        rule.status = status;
        rule.latestVersion = latest;
        rule.deployedVersion = deployed;
        return rule;
    }
}

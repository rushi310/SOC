package com.cybersoc.playbook;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.playbook.PlaybookEnums.PlaybookStatus;
import com.cybersoc.playbook.PlaybookEnums.TriggerType;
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
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.DynamicUpdate;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.springframework.http.HttpStatus;

/**
 * A playbook (write model). Steps and trigger conditions are JSON validated by {@link PlaybookDefinition}. An ACTIVE
 * playbook is read-only: disable it to change it, so a definition never changes under a run that is starting.
 */
@Entity
@Table(name = "playbooks")
@DynamicUpdate
public class Playbook {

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
    private PlaybookStatus status;

    @Enumerated(EnumType.STRING)
    @Column(name = "trigger_type", nullable = false)
    private TriggerType triggerType;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "trigger_conditions", nullable = false)
    private Map<String, Object> triggerConditions;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false)
    private List<Map<String, Object>> steps;

    @Column(name = "max_runs_per_hour", nullable = false)
    private int maxRunsPerHour;

    @Column(name = "created_by", nullable = false, updatable = false)
    private UUID createdBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Version
    private long version;

    protected Playbook() {
        // for JPA
    }

    public Playbook(UUID tenantId, String name, String description, TriggerType triggerType,
                    Map<String, Object> conditions, List<Map<String, Object>> steps, int maxRunsPerHour, UUID createdBy,
                    Instant now) {
        this.tenantId = tenantId;
        this.name = name;
        this.description = description;
        this.status = PlaybookStatus.DRAFT;
        this.triggerType = triggerType;
        this.triggerConditions = conditions;
        this.steps = steps;
        this.maxRunsPerHour = maxRunsPerHour;
        this.createdBy = createdBy;
        this.createdAt = now;
        this.updatedAt = now;
    }

    public void update(String name, String description, TriggerType triggerType, Map<String, Object> conditions,
                       List<Map<String, Object>> steps, Integer maxRunsPerHour, Instant now) {
        if (status == PlaybookStatus.ACTIVE) {
            throw Conflicts.invalidTransition("a playbook", status, "edit (disable it first)");
        }
        if (name != null) {
            this.name = name;
        }
        if (description != null) {
            this.description = description.isBlank() ? null : description;
        }
        if (triggerType != null) {
            this.triggerType = triggerType;
        }
        if (conditions != null) {
            this.triggerConditions = conditions;
        }
        if (steps != null) {
            this.steps = steps;
        }
        if (maxRunsPerHour != null) {
            this.maxRunsPerHour = maxRunsPerHour;
        }
        this.updatedAt = now;
    }

    public void activate(Instant now) {
        if (status == PlaybookStatus.ACTIVE) {
            throw Conflicts.invalidTransition("a playbook", status, "activate");
        }
        if (steps.isEmpty()) {
            throw new BusinessException(HttpStatus.CONFLICT, "PLAYBOOK_EMPTY", "Add at least one step before activating.");
        }
        this.status = PlaybookStatus.ACTIVE;
        this.updatedAt = now;
    }

    public void disable(Instant now) {
        if (status != PlaybookStatus.ACTIVE) {
            throw Conflicts.invalidTransition("a playbook", status, "disable");
        }
        this.status = PlaybookStatus.DISABLED;
        this.updatedAt = now;
    }

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public String getReference() { return reference; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public UUID getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
    public PlaybookStatus getStatus() { return status; }
    public TriggerType getTriggerType() { return triggerType; }
    public Map<String, Object> getTriggerConditions() { return triggerConditions; }
    public List<Map<String, Object>> getSteps() { return steps; }
    public int getMaxRunsPerHour() { return maxRunsPerHour; }
    public long getVersion() { return version; }
}

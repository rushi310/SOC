package com.cybersoc.incident;

import com.cybersoc.incident.IncidentEnums.TaskStatus;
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

/** A response task on an incident (e.g. "collect memory image from host X"). */
@Entity
@Table(name = "incident_tasks")
public class IncidentTask {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "incident_id", nullable = false, updatable = false)
    private UUID incidentId;

    @Column(nullable = false)
    private String title;

    private String description;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private TaskStatus status;

    @Column(name = "assignee_id")
    private UUID assigneeId;

    @Column(name = "due_at")
    private Instant dueAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "created_by", nullable = false, updatable = false)
    private UUID createdBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Version
    private long version;

    protected IncidentTask() {
        // for JPA
    }

    public IncidentTask(Incident incident, String title, String description, UUID assigneeId, Instant dueAt,
                        UUID createdBy, Instant now) {
        this.tenantId = incident.getTenantId();
        this.incidentId = incident.getId();
        this.title = title;
        this.description = description;
        this.assigneeId = assigneeId;
        this.dueAt = dueAt;
        this.createdBy = createdBy;
        this.status = TaskStatus.OPEN;
        this.createdAt = now;
        this.updatedAt = now;
    }

    public void changeStatus(TaskStatus status, Instant now) {
        this.status = status;
        this.completedAt = status == TaskStatus.DONE ? now : null;
        this.updatedAt = now;
    }

    public void assign(UUID assigneeId, Instant now) {
        this.assigneeId = assigneeId;
        this.updatedAt = now;
    }

    public UUID getId() { return id; }
    public UUID getIncidentId() { return incidentId; }
    public String getTitle() { return title; }
    public TaskStatus getStatus() { return status; }
    public UUID getAssigneeId() { return assigneeId; }
    public long getVersion() { return version; }
}

package com.cybersoc.playbook;

import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.playbook.PlaybookEnums.RunStatus;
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

/** One execution of a playbook, with a snapshot of the steps it runs and the variables they use. */
@Entity
@Table(name = "playbook_runs")
@DynamicUpdate
public class PlaybookRun {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(insertable = false, updatable = false)
    private String reference;

    @Column(name = "playbook_id", nullable = false, updatable = false)
    private UUID playbookId;

    @Column(name = "playbook_name", nullable = false, updatable = false)
    private String playbookName;

    @Enumerated(EnumType.STRING)
    @Column(name = "trigger_type", nullable = false, updatable = false)
    private TriggerType triggerType;

    @Column(name = "alert_id", updatable = false)
    private UUID alertId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private RunStatus status;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, updatable = false)
    private Map<String, String> context;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, updatable = false)
    private List<Map<String, Object>> steps;

    @Column(name = "started_by", updatable = false)
    private UUID startedBy;

    @Column(name = "started_at", nullable = false, updatable = false)
    private Instant startedAt;

    @Column(name = "finished_at")
    private Instant finishedAt;

    private String error;

    @Version
    private long version;

    protected PlaybookRun() {
        // for JPA
    }

    public PlaybookRun(Playbook playbook, TriggerType trigger, UUID alertId, Map<String, String> context, UUID startedBy,
                       Instant now) {
        this.tenantId = playbook.getTenantId();
        this.playbookId = playbook.getId();
        this.playbookName = playbook.getName();
        this.triggerType = trigger;
        this.alertId = alertId;
        this.context = Map.copyOf(context);
        this.steps = List.copyOf(playbook.getSteps());
        this.status = RunStatus.RUNNING;
        this.startedBy = startedBy;
        this.startedAt = now;
    }

    void moveTo(RunStatus target, String error, Instant now) {
        if (status.finished()) {
            throw Conflicts.invalidTransition("a playbook run", status, "change");
        }
        this.status = target;
        if (target.finished()) {
            this.finishedAt = now;
            this.error = error;
        }
    }

    /** A failed run continues from its failed step. */
    void resume() {
        if (status != RunStatus.FAILED) {
            throw Conflicts.invalidTransition("a playbook run", status, "retry");
        }
        this.status = RunStatus.RUNNING;
        this.finishedAt = null;
        this.error = null;
    }

    /** The steps as they were when the run started. */
    public List<Map<String, Object>> stepsSnapshot() { return steps; }

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public String getReference() { return reference; }
    public UUID getPlaybookId() { return playbookId; }
    public String getPlaybookName() { return playbookName; }
    public UUID getAlertId() { return alertId; }
    public RunStatus getStatus() { return status; }
    public Map<String, String> getContext() { return context; }
    public UUID getStartedBy() { return startedBy; }
    public long getVersion() { return version; }
}

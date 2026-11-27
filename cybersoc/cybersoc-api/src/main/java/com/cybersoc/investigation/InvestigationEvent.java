package com.cybersoc.investigation;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** One timeline entry of an investigation. Append-only. */
@Entity
@Table(name = "investigation_events")
public class InvestigationEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "investigation_id", nullable = false, updatable = false)
    private UUID investigationId;

    @Column(name = "event_type", nullable = false, updatable = false)
    private String type;

    @Column(name = "actor_user_id", updatable = false)
    private UUID actorUserId;

    @Column(nullable = false, updatable = false)
    private String summary;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(updatable = false)
    private Map<String, Object> details;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected InvestigationEvent() {
        // for JPA
    }

    public InvestigationEvent(Investigation investigation, String type, UUID actorUserId, String summary,
                              Map<String, Object> details, Instant now) {
        this.tenantId = investigation.getTenantId();
        this.investigationId = investigation.getId();
        this.type = type;
        this.actorUserId = actorUserId;
        this.summary = summary.length() > 500 ? summary.substring(0, 497) + "..." : summary;
        this.details = details == null || details.isEmpty() ? null : Map.copyOf(details);
        this.createdAt = now;
    }

    public UUID getId() { return id; }
}

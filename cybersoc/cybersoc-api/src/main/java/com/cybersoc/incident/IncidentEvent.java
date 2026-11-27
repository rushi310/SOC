package com.cybersoc.incident;

import com.cybersoc.incident.IncidentEnums.EventType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** One timeline entry of an incident. Append-only. */
@Entity
@Table(name = "incident_events")
public class IncidentEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "incident_id", nullable = false, updatable = false)
    private UUID incidentId;

    @Enumerated(EnumType.STRING)
    @Column(name = "event_type", nullable = false, updatable = false)
    private EventType type;

    @Column(name = "actor_user_id", updatable = false)
    private UUID actorUserId;

    @Column(nullable = false, updatable = false)
    private String summary;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(updatable = false)
    private Map<String, Object> details;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected IncidentEvent() {
        // for JPA
    }

    public IncidentEvent(Incident incident, EventType type, UUID actorUserId, String summary,
                         Map<String, Object> details, Instant now) {
        this.tenantId = incident.getTenantId();
        this.incidentId = incident.getId();
        this.type = type;
        this.actorUserId = actorUserId;
        this.summary = summary.length() > 500 ? summary.substring(0, 497) + "..." : summary;
        this.details = details == null || details.isEmpty() ? null : Map.copyOf(details);
        this.createdAt = now;
    }

    public UUID getId() { return id; }
    public EventType getType() { return type; }
}

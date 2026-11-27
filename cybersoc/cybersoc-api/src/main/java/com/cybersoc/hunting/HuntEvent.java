package com.cybersoc.hunting;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.Immutable;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** One timeline entry of a hunt. Append-only. */
@Entity
@Immutable
@Table(name = "hunt_events")
public class HuntEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false)
    private UUID tenantId;

    @Column(name = "hunt_id", nullable = false)
    private UUID huntId;

    @Column(name = "event_type", nullable = false)
    private String type;

    @Column(name = "actor_user_id", nullable = false)
    private UUID actorUserId;

    @Column(nullable = false)
    private String summary;

    @JdbcTypeCode(SqlTypes.JSON)
    private Map<String, Object> details;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected HuntEvent() {
        // for JPA
    }

    public HuntEvent(Hunt hunt, String type, UUID actorUserId, String summary, Map<String, Object> details, Instant now) {
        this.tenantId = hunt.getTenantId();
        this.huntId = hunt.getId();
        this.type = type;
        this.actorUserId = actorUserId;
        this.summary = summary.length() > 500 ? summary.substring(0, 497) + "..." : summary;
        this.details = details == null || details.isEmpty() ? null : Map.copyOf(details);
        this.createdAt = now;
    }
}

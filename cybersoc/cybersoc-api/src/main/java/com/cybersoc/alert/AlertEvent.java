package com.cybersoc.alert;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/** One entry of an alert's history. Append-only: there are no setters. */
@Entity
@Table(name = "alert_events")
public class AlertEvent {

    public enum Type { STATUS_CHANGED, ASSIGNED, UNASSIGNED, COMMENT, LINKED_TO_INCIDENT, UNLINKED_FROM_INCIDENT }

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "alert_id", nullable = false, updatable = false)
    private UUID alertId;

    @Enumerated(EnumType.STRING)
    @Column(name = "event_type", nullable = false, updatable = false)
    private Type type;

    @Column(name = "actor_user_id", updatable = false)
    private UUID actorUserId;

    @Column(name = "from_value", updatable = false)
    private String fromValue;

    @Column(name = "to_value", updatable = false)
    private String toValue;

    @Column(updatable = false)
    private String note;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected AlertEvent() {
        // for JPA
    }

    public AlertEvent(Alert alert, Type type, UUID actorUserId, String fromValue, String toValue, String note, Instant now) {
        this.tenantId = alert.getTenantId();
        this.alertId = alert.getId();
        this.type = type;
        this.actorUserId = actorUserId;
        this.fromValue = fromValue;
        this.toValue = toValue;
        this.note = note;
        this.createdAt = now;
    }

    public UUID getId() { return id; }
    public Type getType() { return type; }
    public UUID getActorUserId() { return actorUserId; }
    public String getFromValue() { return fromValue; }
    public String getToValue() { return toValue; }
    public String getNote() { return note; }
    public Instant getCreatedAt() { return createdAt; }
}

package com.cybersoc.audit;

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

/** One immutable audit record. There are no setters: rows are written once and never changed. */
@Entity
@Table(name = "audit_logs")
public class AuditLog {

    public enum Outcome { SUCCESS, FAILURE }

    /**
     * SQL that is true for a request that was only RECORDED (written before an action is tried; details: phase INTENT,
     * confirmed false). Its stored outcome SUCCESS means "the request was recorded", never "the action succeeded".
     */
    public static final String UNCONFIRMED_SQL = "coalesce(details @> '{\"phase\": \"INTENT\", \"confirmed\": false}'::jsonb, false)";

    /** The outcome as people read it: REQUESTED for such a request, otherwise the stored SUCCESS or FAILURE. */
    public static final String READABLE_OUTCOME_SQL = "CASE WHEN " + UNCONFIRMED_SQL + " THEN 'REQUESTED' ELSE outcome END";

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", updatable = false)
    private UUID tenantId;

    @Column(name = "actor_user_id", updatable = false)
    private UUID actorUserId;

    @Column(name = "actor_email", updatable = false)
    private String actorEmail;

    @Column(nullable = false, updatable = false)
    private String action;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private Outcome outcome;

    @Column(name = "target_type", updatable = false)
    private String targetType;

    @Column(name = "target_id", updatable = false)
    private String targetId;

    @Column(name = "ip_address", updatable = false)
    private String ipAddress;

    @Column(name = "user_agent", updatable = false)
    private String userAgent;

    @Column(name = "trace_id", updatable = false)
    private String traceId;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "jsonb", updatable = false)
    private Map<String, Object> details;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected AuditLog() {
        // for JPA
    }

    AuditLog(AuditEvent event, String traceId, Instant createdAt) {
        this.tenantId = event.tenantId();
        this.actorUserId = event.actorUserId();
        this.actorEmail = event.actorEmail();
        this.action = event.action();
        this.outcome = event.outcome();
        this.targetType = event.targetType();
        this.targetId = fit(event.targetId(), 100);
        this.ipAddress = event.client() == null ? null : event.client().ipAddress();
        this.userAgent = event.client() == null ? null : fit(event.client().userAgent(), 512);
        this.traceId = traceId;
        this.details = event.details().isEmpty() ? null : event.details();
        this.createdAt = createdAt;
    }

    /**
     * Cuts free-text values to their column size (V2) so an audit row is never lost to a long request path or user
     * agent; the full path of a denied request is kept in {@code details}.
     */
    static String fit(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max - 1) + "…";
    }

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public UUID getActorUserId() { return actorUserId; }
    public String getActorEmail() { return actorEmail; }
    public String getAction() { return action; }
    public Outcome getOutcome() { return outcome; }
    public String getTargetType() { return targetType; }
    public String getTargetId() { return targetId; }
    public String getIpAddress() { return ipAddress; }
    public String getTraceId() { return traceId; }
    public Map<String, Object> getDetails() { return details; }
    public Instant getCreatedAt() { return createdAt; }
}

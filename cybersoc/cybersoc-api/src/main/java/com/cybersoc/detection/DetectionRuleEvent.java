package com.cybersoc.detection;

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

/** One timeline entry of a detection rule. Append-only. */
@Entity
@Immutable
@Table(name = "detection_rule_events")
public class DetectionRuleEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false)
    private UUID tenantId;

    @Column(name = "rule_id", nullable = false)
    private UUID ruleId;

    @Column(name = "event_type", nullable = false)
    private String type;

    @Column(name = "actor_user_id")
    private UUID actorUserId;

    @Column(nullable = false)
    private String summary;

    @JdbcTypeCode(SqlTypes.JSON)
    private Map<String, Object> details;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected DetectionRuleEvent() {
        // for JPA
    }

    public DetectionRuleEvent(DetectionRule rule, String type, UUID actorUserId, String summary,
                              Map<String, Object> details, Instant now) {
        this.tenantId = rule.getTenantId();
        this.ruleId = rule.getId();
        this.type = type;
        this.actorUserId = actorUserId;
        this.summary = summary.length() > 500 ? summary.substring(0, 497) + "..." : summary;
        this.details = details == null || details.isEmpty() ? null : Map.copyOf(details);
        this.createdAt = now;
    }
}

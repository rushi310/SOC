package com.cybersoc.detection;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** A synthetic event and whether the rule's filter should match it. Applies to every version of the rule. */
@Entity
@Table(name = "detection_rule_test_cases")
public class DetectionTestCase {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "rule_id", nullable = false, updatable = false)
    private UUID ruleId;

    @Column(nullable = false, updatable = false)
    private String name;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, updatable = false)
    private Map<String, Object> event;

    @Column(name = "expect_match", nullable = false, updatable = false)
    private boolean expectMatch;

    @Column(name = "created_by", nullable = false, updatable = false)
    private UUID createdBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected DetectionTestCase() {
        // for JPA
    }

    public DetectionTestCase(DetectionRule rule, String name, Map<String, Object> event, boolean expectMatch,
                             UUID createdBy, Instant now) {
        this.tenantId = rule.getTenantId();
        this.ruleId = rule.getId();
        this.name = name;
        this.event = new LinkedHashMap<>(event);
        this.expectMatch = expectMatch;
        this.createdBy = createdBy;
        this.createdAt = now;
    }

    public UUID getId() { return id; }
    public String getName() { return name; }
    public Map<String, Object> getEvent() { return event; }
    public boolean isExpectMatch() { return expectMatch; }
}

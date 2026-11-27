package com.cybersoc.detection;

import com.cybersoc.common.domain.Severity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.hibernate.annotations.Immutable;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** One immutable version of a rule's definition (the database also refuses updates and deletes). */
@Entity
@Immutable
@Table(name = "detection_rule_versions")
public class DetectionRuleVersion {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false)
    private UUID tenantId;

    @Column(name = "rule_id", nullable = false)
    private UUID ruleId;

    @Column(name = "version_no", nullable = false)
    private int versionNo;

    @Column(nullable = false)
    private String query;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "group_by", nullable = false)
    private List<String> groupBy;

    @Column(nullable = false)
    private int threshold;

    @Column(name = "window_minutes", nullable = false)
    private int windowMinutes;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Severity severity;

    @Column(name = "change_note")
    private String changeNote;

    @Column(name = "created_by", nullable = false)
    private UUID createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected DetectionRuleVersion() {
        // for JPA
    }

    public DetectionRuleVersion(DetectionRule rule, int versionNo, RuleDefinition definition, String changeNote,
                                UUID createdBy, Instant now) {
        this.tenantId = rule.getTenantId();
        this.ruleId = rule.getId();
        this.versionNo = versionNo;
        this.query = definition.query();
        this.groupBy = List.copyOf(definition.groupBy());
        this.threshold = definition.threshold();
        this.windowMinutes = definition.windowMinutes();
        this.severity = definition.severity();
        this.changeNote = changeNote;
        this.createdBy = createdBy;
        this.createdAt = now;
    }

    public RuleDefinition definition() {
        return new RuleDefinition(query, groupBy, threshold, windowMinutes, severity);
    }

    public UUID getId() { return id; }
    public int getVersionNo() { return versionNo; }
    public String getChangeNote() { return changeNote; }
}

package com.cybersoc.investigation;

import com.cybersoc.investigation.InvestigationEnums.Relation;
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

/** "source RELATION target" between two observables of the same investigation (enforced by V5's foreign keys). */
@Entity
@Table(name = "investigation_relationships")
public class InvestigationRelationship {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "investigation_id", nullable = false, updatable = false)
    private UUID investigationId;

    @Column(name = "source_id", nullable = false, updatable = false)
    private UUID sourceId;

    @Column(name = "target_id", nullable = false, updatable = false)
    private UUID targetId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private Relation relation;

    private String note;

    @Column(name = "created_by", nullable = false, updatable = false)
    private UUID createdBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected InvestigationRelationship() {
        // for JPA
    }

    public InvestigationRelationship(Investigation investigation, UUID sourceId, UUID targetId, Relation relation,
                                     String note, UUID createdBy, Instant now) {
        this.tenantId = investigation.getTenantId();
        this.investigationId = investigation.getId();
        this.sourceId = sourceId;
        this.targetId = targetId;
        this.relation = relation;
        this.note = note;
        this.createdBy = createdBy;
        this.createdAt = now;
    }

    public UUID getId() { return id; }
    public UUID getSourceId() { return sourceId; }
    public UUID getTargetId() { return targetId; }
    public Relation getRelation() { return relation; }
}

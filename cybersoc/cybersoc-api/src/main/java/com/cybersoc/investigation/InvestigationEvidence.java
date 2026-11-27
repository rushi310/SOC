package com.cybersoc.investigation;

import com.cybersoc.investigation.InvestigationEnums.EvidenceKind;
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

/** Immutable evidence item with chain of custody (who collected it, when, optional SHA-256 of the artefact). */
@Entity
@Table(name = "investigation_evidence")
public class InvestigationEvidence {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "investigation_id", nullable = false, updatable = false)
    private UUID investigationId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private EvidenceKind kind;

    @Column(nullable = false, updatable = false)
    private String label;

    @Column(nullable = false, updatable = false)
    private String value;

    @Column(updatable = false)
    private String sha256;

    @Column(name = "collected_by", nullable = false, updatable = false)
    private UUID collectedBy;

    @Column(name = "collected_at", nullable = false, updatable = false)
    private Instant collectedAt;

    protected InvestigationEvidence() {
        // for JPA
    }

    public InvestigationEvidence(Investigation investigation, EvidenceKind kind, String label, String value,
                                 String sha256, UUID collectedBy, Instant now) {
        this.tenantId = investigation.getTenantId();
        this.investigationId = investigation.getId();
        this.kind = kind;
        this.label = label;
        this.value = value;
        this.sha256 = sha256;
        this.collectedBy = collectedBy;
        this.collectedAt = now;
    }

    public UUID getId() { return id; }
    public EvidenceKind getKind() { return kind; }
    public String getLabel() { return label; }
}

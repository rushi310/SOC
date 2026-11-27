package com.cybersoc.incident;

import com.cybersoc.incident.IncidentEnums.EvidenceKind;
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

/**
 * An evidence item: an indicator or a reference to an artefact, with who collected it and when (chain of custody).
 * Immutable once recorded. Binary uploads arrive with object storage in a later phase.
 */
@Entity
@Table(name = "incident_evidence")
public class IncidentEvidence {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "incident_id", nullable = false, updatable = false)
    private UUID incidentId;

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

    protected IncidentEvidence() {
        // for JPA
    }

    public IncidentEvidence(Incident incident, EvidenceKind kind, String label, String value, String sha256,
                            UUID collectedBy, Instant now) {
        this.tenantId = incident.getTenantId();
        this.incidentId = incident.getId();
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

package com.cybersoc.investigation;

import com.cybersoc.common.domain.ObservableType;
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

/** An entity seen during an investigation (IP, domain, host, account...). The value is stored normalised. */
@Entity
@Table(name = "investigation_observables")
public class InvestigationObservable {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "investigation_id", nullable = false, updatable = false)
    private UUID investigationId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private ObservableType type;

    @Column(nullable = false, updatable = false)
    private String value;

    private String note;

    @Column(name = "added_by", nullable = false, updatable = false)
    private UUID addedBy;

    @Column(name = "added_at", nullable = false, updatable = false)
    private Instant addedAt;

    protected InvestigationObservable() {
        // for JPA
    }

    public InvestigationObservable(Investigation investigation, ObservableType type, String value, String note,
                                   UUID addedBy, Instant now) {
        this.tenantId = investigation.getTenantId();
        this.investigationId = investigation.getId();
        this.type = type;
        this.value = value;
        this.note = note;
        this.addedBy = addedBy;
        this.addedAt = now;
    }

    public UUID getId() { return id; }
    public ObservableType getType() { return type; }
    public String getValue() { return value; }
}

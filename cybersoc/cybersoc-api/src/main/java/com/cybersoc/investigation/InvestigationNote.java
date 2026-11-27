package com.cybersoc.investigation;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/** A working note. Append-only: corrections are new notes, so the record of the reasoning survives. */
@Entity
@Table(name = "investigation_notes")
public class InvestigationNote {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "investigation_id", nullable = false, updatable = false)
    private UUID investigationId;

    @Column(name = "author_id", nullable = false, updatable = false)
    private UUID authorId;

    @Column(nullable = false, updatable = false)
    private String body;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected InvestigationNote() {
        // for JPA
    }

    public InvestigationNote(Investigation investigation, UUID authorId, String body, Instant now) {
        this.tenantId = investigation.getTenantId();
        this.investigationId = investigation.getId();
        this.authorId = authorId;
        this.body = body;
        this.createdAt = now;
    }

    public UUID getId() { return id; }
}

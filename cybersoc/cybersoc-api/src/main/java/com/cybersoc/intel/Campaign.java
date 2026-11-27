package com.cybersoc.intel;

import com.cybersoc.intel.IntelEnums.CampaignStatus;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

/** A campaign: a coordinated set of activity, optionally attributed to a threat actor. */
@Entity
@Table(name = "campaigns")
public class Campaign {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(nullable = false)
    private String name;

    @Column(name = "actor_id")
    private UUID actorId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private CampaignStatus status;

    private String objective;

    private String description;

    @Column(name = "first_seen")
    private LocalDate firstSeen;

    @Column(name = "last_seen")
    private LocalDate lastSeen;

    @Column(name = "created_by", nullable = false, updatable = false)
    private UUID createdBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Version
    private long version;

    protected Campaign() {
        // for JPA
    }

    public Campaign(UUID tenantId, UUID createdBy, Instant now) {
        this.tenantId = tenantId;
        this.createdBy = createdBy;
        this.createdAt = now;
    }

    public void define(String name, UUID actorId, CampaignStatus status, String objective, String description,
                       LocalDate firstSeen, LocalDate lastSeen, Instant now) {
        ThreatActor.requireSeenOrder(firstSeen, lastSeen);
        this.name = name;
        this.actorId = actorId;
        this.status = status;
        this.objective = objective;
        this.description = description;
        this.firstSeen = firstSeen;
        this.lastSeen = lastSeen;
        this.updatedAt = now;
    }

    public UUID getId() { return id; }
    public String getName() { return name; }
    public UUID getActorId() { return actorId; }
    public long getVersion() { return version; }
}

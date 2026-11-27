package com.cybersoc.intel;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.intel.IntelEnums.Motivation;
import com.cybersoc.intel.IntelEnums.Sophistication;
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
import java.util.List;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.springframework.http.HttpStatus;

/** A threat actor profile (a group or individual behind activity). Names are unique per tenant, case-insensitive. */
@Entity
@Table(name = "threat_actors")
public class ThreatActor {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(nullable = false)
    private String name;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false)
    private List<String> aliases;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Motivation motivation;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Sophistication sophistication;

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

    protected ThreatActor() {
        // for JPA
    }

    public ThreatActor(UUID tenantId, UUID createdBy, Instant now) {
        this.tenantId = tenantId;
        this.createdBy = createdBy;
        this.createdAt = now;
    }

    /** Sets every editable field (create and edit use the same rules). */
    public void define(String name, List<String> aliases, Motivation motivation, Sophistication sophistication,
                       String description, LocalDate firstSeen, LocalDate lastSeen, Instant now) {
        requireSeenOrder(firstSeen, lastSeen);
        this.name = name;
        this.aliases = List.copyOf(aliases);
        this.motivation = motivation;
        this.sophistication = sophistication;
        this.description = description;
        this.firstSeen = firstSeen;
        this.lastSeen = lastSeen;
        this.updatedAt = now;
    }

    static void requireSeenOrder(LocalDate firstSeen, LocalDate lastSeen) {
        if (firstSeen != null && lastSeen != null && firstSeen.isAfter(lastSeen)) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_DATES", "'First seen' must not be after 'last seen'.");
        }
    }

    public UUID getId() { return id; }
    public String getName() { return name; }
    public long getVersion() { return version; }
}

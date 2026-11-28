package com.cybersoc.asset;

import com.cybersoc.asset.AssetEnums.AssetSource;
import com.cybersoc.asset.AssetEnums.AssetStatus;
import com.cybersoc.asset.AssetEnums.AssetType;
import com.cybersoc.asset.AssetEnums.Criticality;
import com.cybersoc.asset.AssetEnums.DataClassification;
import com.cybersoc.asset.AssetEnums.Environment;
import com.cybersoc.common.exception.Conflicts;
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
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.hibernate.annotations.ColumnTransformer;
import org.hibernate.annotations.DynamicUpdate;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * An inventory asset (write model). The risk score and last-seen time are written with SQL by the exposure module and
 * by discovery, so those updates never bump {@code version} and never turn an analyst's save into a conflict.
 */
@Entity
@Table(name = "assets")
@DynamicUpdate
public class Asset {

    /** The editable attributes, as one value (create and update use the same rules). */
    public record Attributes(String hostname, AssetType assetType, Criticality criticality, Environment environment,
                             DataClassification dataClassification, String ipAddress, String operatingSystem,
                             String description, String businessUnit, String location, UUID ownerId, String ownerTeam,
                             boolean internetFacing, List<String> tags) {}

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(insertable = false, updatable = false)
    private String reference;

    @Column(nullable = false)
    private String hostname;

    @Enumerated(EnumType.STRING)
    @Column(name = "asset_type", nullable = false)
    private AssetType assetType;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Criticality criticality;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Environment environment;

    @Enumerated(EnumType.STRING)
    @Column(name = "data_classification", nullable = false)
    private DataClassification dataClassification;

    @Column(name = "ip_address", columnDefinition = "inet")
    @ColumnTransformer(read = "host(ip_address)", write = "?::inet")
    private String ipAddress;

    @Column(name = "operating_system")
    private String operatingSystem;

    private String description;

    @Column(name = "business_unit")
    private String businessUnit;

    private String location;

    @Column(name = "owner_id")
    private UUID ownerId;

    @Column(name = "owner_team")
    private String ownerTeam;

    @Column(name = "internet_facing", nullable = false)
    private boolean internetFacing;

    @JdbcTypeCode(SqlTypes.ARRAY)
    @Column(nullable = false, columnDefinition = "text[]")
    private String[] tags;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private AssetStatus status;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private AssetSource source;

    @Column(name = "first_seen_at")
    private Instant firstSeenAt;

    @Column(name = "last_seen_at", insertable = false, updatable = false)
    private Instant lastSeenAt;

    @Column(name = "retired_at")
    private Instant retiredAt;

    @Column(name = "created_by", updatable = false)
    private UUID createdBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Version
    private long version;

    protected Asset() {
        // for JPA
    }

    public Asset(UUID tenantId, Attributes a, AssetSource source, UUID createdBy, Instant now) {
        this.tenantId = tenantId;
        this.source = source;
        this.status = AssetStatus.ACTIVE;
        this.createdBy = createdBy;
        this.createdAt = now;
        this.firstSeenAt = now;
        apply(a, now);
    }

    /** Applies new attributes and returns the names of the fields that changed (empty: nothing to save). */
    public Map<String, Object> update(Attributes a, long expectedVersion, Instant now) {
        Conflicts.requireVersion(version, expectedVersion);
        Map<String, Object> changed = new LinkedHashMap<>();
        diff(changed, "hostname", hostname, a.hostname());
        diff(changed, "assetType", assetType, a.assetType());
        diff(changed, "criticality", criticality, a.criticality());
        diff(changed, "environment", environment, a.environment());
        diff(changed, "dataClassification", dataClassification, a.dataClassification());
        diff(changed, "ipAddress", ipAddress, a.ipAddress());
        diff(changed, "operatingSystem", operatingSystem, a.operatingSystem());
        diff(changed, "description", description, a.description());
        diff(changed, "businessUnit", businessUnit, a.businessUnit());
        diff(changed, "location", location, a.location());
        diff(changed, "ownerId", ownerId, a.ownerId());
        diff(changed, "ownerTeam", ownerTeam, a.ownerTeam());
        diff(changed, "internetFacing", internetFacing, a.internetFacing());
        diff(changed, "tags", List.of(tags), a.tags());
        if (!changed.isEmpty()) {
            apply(a, now);
        }
        return changed;
    }

    public void retire(long expectedVersion, Instant now) {
        Conflicts.requireVersion(version, expectedVersion);
        if (status == AssetStatus.RETIRED) {
            throw Conflicts.invalidTransition("an asset", status, "retire");
        }
        status = AssetStatus.RETIRED;
        retiredAt = now;
        updatedAt = now;
    }

    public void reactivate(long expectedVersion, Instant now) {
        Conflicts.requireVersion(version, expectedVersion);
        if (status != AssetStatus.RETIRED) {
            throw Conflicts.invalidTransition("an asset", status, "reactivate");
        }
        status = AssetStatus.ACTIVE;
        retiredAt = null;
        updatedAt = now;
    }

    private void apply(Attributes a, Instant now) {
        hostname = a.hostname();
        assetType = a.assetType();
        criticality = a.criticality();
        environment = a.environment();
        dataClassification = a.dataClassification();
        ipAddress = a.ipAddress();
        operatingSystem = a.operatingSystem();
        description = a.description();
        businessUnit = a.businessUnit();
        location = a.location();
        ownerId = a.ownerId();
        ownerTeam = a.ownerTeam();
        internetFacing = a.internetFacing();
        tags = a.tags().toArray(String[]::new);
        updatedAt = now;
    }

    private static void diff(Map<String, Object> changed, String field, Object before, Object after) {
        if (!Objects.equals(before, after)) {
            changed.put(field, after == null ? "" : after instanceof List<?> l ? new ArrayList<>(l) : after.toString());
        }
    }

    public UUID getId() {
        return id;
    }

    public UUID getTenantId() {
        return tenantId;
    }

    public String getReference() {
        return reference;
    }

    public String getHostname() {
        return hostname;
    }

    public Criticality getCriticality() {
        return criticality;
    }

    public AssetStatus getStatus() {
        return status;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public long getVersion() {
        return version;
    }
}

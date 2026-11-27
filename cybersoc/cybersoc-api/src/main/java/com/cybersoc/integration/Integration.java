package com.cybersoc.integration;

import com.cybersoc.common.exception.Conflicts;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.DynamicUpdate;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * A configured connector (write model). Counters and {@code last_event_at} are updated with SQL by ingestion, so busy
 * ingestion never conflicts with an administrator editing the configuration ({@code version}).
 */
@Entity
@Table(name = "integrations")
@DynamicUpdate
public class Integration {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(nullable = false)
    private String name;

    @Column(nullable = false, updatable = false)
    private String category;

    @Column(name = "connector_type", nullable = false, updatable = false)
    private String connectorType;

    @Column(nullable = false)
    private String vendor;

    @Column(nullable = false)
    private String status;

    @Column(nullable = false, updatable = false)
    private boolean simulated;

    @Column(nullable = false)
    private boolean enabled;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false)
    private Map<String, String> config;

    @Column(name = "secret_ciphertext")
    private String secretCiphertext;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "secret_fields", nullable = false)
    private List<String> secretFields;

    @Column(name = "ingest_token_hash")
    private String ingestTokenHash;

    @Column(name = "ingest_token_hint")
    private String ingestTokenHint;

    @Column(name = "health_message")
    private String healthMessage;

    @Column(name = "health_checked_at")
    private Instant healthCheckedAt;

    @Column(name = "consecutive_failures", nullable = false)
    private int consecutiveFailures;

    @Column(name = "created_by", updatable = false)
    private UUID createdBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Version
    private long version;

    protected Integration() {
        // for JPA
    }

    public Integration(UUID tenantId, String name, String category, String connectorType, String vendor,
                       Map<String, String> config, UUID createdBy, Instant now) {
        this.tenantId = tenantId;
        this.name = name;
        this.category = category;
        this.connectorType = connectorType;
        this.vendor = vendor;
        this.config = Map.copyOf(config);
        this.secretFields = List.of();
        this.status = "DEGRADED"; // until the first health check
        this.healthMessage = "Not checked yet";
        this.simulated = true;
        this.enabled = true;
        this.createdBy = createdBy;
        this.createdAt = now;
        this.updatedAt = now;
    }

    // ---- behaviour -----------------------------------------------------------------

    public void configure(String name, Map<String, String> config, Instant now) {
        if (name != null) {
            this.name = name;
        }
        if (config != null) {
            this.config = Map.copyOf(config);
        }
        this.updatedAt = now;
    }

    public void storeSecrets(String ciphertext, List<String> fields, Instant now) {
        this.secretCiphertext = fields.isEmpty() ? null : ciphertext;
        this.secretFields = List.copyOf(fields);
        this.updatedAt = now;
    }

    public void rotateToken(String hash, String hint, Instant now) {
        this.ingestTokenHash = hash;
        this.ingestTokenHint = hint;
        this.updatedAt = now;
    }

    public void enable(Instant now) {
        if (enabled) {
            throw Conflicts.invalidTransition("an integration", "ENABLED", "enable");
        }
        this.enabled = true;
        this.status = "DEGRADED";
        this.healthMessage = "Enabled; waiting for a health check";
        this.updatedAt = now;
    }

    public void disable(Instant now) {
        if (!enabled) {
            throw Conflicts.invalidTransition("an integration", "DISABLED", "disable");
        }
        this.enabled = false;
        this.status = "DISABLED";
        this.healthMessage = "Disabled";
        this.updatedAt = now;
    }

    // ---- accessors -----------------------------------------------------------------

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public String getName() { return name; }
    public String getCategory() { return category; }
    public String getConnectorType() { return connectorType; }
    public String getStatus() { return status; }
    public boolean isEnabled() { return enabled; }
    public Map<String, String> getConfig() { return config; }
    public String getSecretCiphertext() { return secretCiphertext; }
    public List<String> getSecretFields() { return secretFields; }
    public long getVersion() { return version; }
}

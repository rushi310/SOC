package com.cybersoc.intel;

import com.cybersoc.common.domain.ObservableNormalizer.HashAlgorithm;
import com.cybersoc.common.domain.ObservableNormalizer.Normalized;
import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.intel.IndicatorScoring.Score;
import com.cybersoc.intel.IntelEnums.IndicatorStatus;
import com.cybersoc.intel.IntelEnums.ScoreSource;
import com.cybersoc.intel.IntelEnums.Tlp;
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
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.hibernate.annotations.DynamicUpdate;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.springframework.http.HttpStatus;

/**
 * An indicator of compromise: write model with its scoring rules. Type and value are fixed at creation (they are
 * the indicator's identity; the value is always normalised). Never returned from a controller.
 */
@Entity
@Table(name = "indicators")
@DynamicUpdate
public class Indicator {

    static final int UNSCORED_REPUTATION = 50;

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private ObservableType type;

    @Column(nullable = false, updatable = false)
    private String value;

    @Enumerated(EnumType.STRING)
    @Column(name = "hash_algorithm", updatable = false)
    private HashAlgorithm hashAlgorithm;

    @JdbcTypeCode(SqlTypes.SMALLINT)
    @Column(nullable = false)
    private int reputation;

    @JdbcTypeCode(SqlTypes.SMALLINT)
    @Column(nullable = false)
    private int confidence;

    @Enumerated(EnumType.STRING)
    @Column(name = "score_source", nullable = false)
    private ScoreSource scoreSource;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private IndicatorStatus status;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Tlp tlp;

    private String description;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false)
    private List<String> tags;

    @Column(nullable = false, updatable = false)
    private String source;

    @Column(name = "actor_id")
    private UUID actorId;

    @Column(name = "campaign_id")
    private UUID campaignId;

    @Column(name = "first_seen")
    private Instant firstSeen;

    @Column(name = "last_seen")
    private Instant lastSeen;

    @Column(name = "expires_at")
    private Instant expiresAt;

    @Column(name = "last_enriched_at")
    private Instant lastEnrichedAt;

    @Column(name = "created_by", nullable = false, updatable = false)
    private UUID createdBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Version
    private long version;

    protected Indicator() {
        // for JPA
    }

    /**
     * A new ACTIVE indicator. If the analyst gives a reputation it is pinned (ANALYST); otherwise the indicator is
     * unscored (NONE) until enrichment scores it.
     */
    public Indicator(UUID tenantId, Normalized normalized, String source, Tlp tlp, String description, List<String> tags,
                     UUID actorId, UUID campaignId, Integer reputation, Integer confidence, Instant expiresAt,
                     UUID createdBy, Instant now) {
        if (!normalized.type().isIndicatorType()) {
            throw notAnIndicatorType(normalized.type());
        }
        this.tenantId = tenantId;
        this.type = normalized.type();
        this.value = normalized.value();
        this.hashAlgorithm = normalized.hashAlgorithm();
        this.source = source;
        this.tlp = tlp;
        this.description = description;
        this.tags = List.copyOf(tags);
        this.actorId = actorId;
        this.campaignId = campaignId;
        this.expiresAt = expiresAt;
        this.status = IndicatorStatus.ACTIVE;
        if (reputation != null) {
            this.reputation = reputation;
            this.confidence = confidence == null ? 50 : confidence;
            this.scoreSource = ScoreSource.ANALYST;
        } else {
            this.reputation = UNSCORED_REPUTATION;
            this.confidence = 0;
            this.scoreSource = ScoreSource.NONE;
        }
        this.createdBy = createdBy;
        this.createdAt = now;
        this.updatedAt = now;
    }

    static BusinessException notAnIndicatorType(ObservableType type) {
        return new BusinessException(HttpStatus.BAD_REQUEST, "NOT_AN_INDICATOR_TYPE",
                "Only IP addresses, domains, URLs and file hashes can be indicators (got " + type + ").");
    }

    // ---- behaviour -----------------------------------------------------------------

    public void update(Tlp tlp, String description, List<String> tags, UUID actorId, UUID campaignId,
                       Instant expiresAt, Instant now) {
        this.tlp = tlp;
        this.description = description;
        this.tags = List.copyOf(tags);
        this.actorId = actorId;
        this.campaignId = campaignId;
        this.expiresAt = expiresAt;
        this.updatedAt = now;
    }

    /** The analyst's own assessment. Pinned: later enrichment records results but keeps this score. */
    public void scoreByAnalyst(int reputation, int confidence, Instant now) {
        this.reputation = reputation;
        this.confidence = confidence;
        this.scoreSource = ScoreSource.ANALYST;
        this.updatedAt = now;
    }

    /** Unpins the analyst score and goes back to the enrichment score (or unscored if there is none). */
    public void useEnrichmentScore(Optional<Score> score, Instant now) {
        if (score.isPresent()) {
            this.reputation = score.get().reputation();
            this.confidence = score.get().confidence();
            this.scoreSource = ScoreSource.ENRICHMENT;
        } else {
            this.reputation = UNSCORED_REPUTATION;
            this.confidence = 0;
            this.scoreSource = ScoreSource.NONE;
        }
        this.updatedAt = now;
    }

    /** @return true if the enrichment score was applied (false when an analyst score is pinned or nothing scored) */
    public boolean applyEnrichment(Optional<Score> score, Instant now) {
        this.lastEnrichedAt = now;
        this.updatedAt = now;
        if (scoreSource == ScoreSource.ANALYST || score.isEmpty()) {
            return false;
        }
        this.reputation = score.get().reputation();
        this.confidence = score.get().confidence();
        this.scoreSource = ScoreSource.ENRICHMENT;
        return true;
    }

    public void changeStatus(IndicatorStatus target, Instant now) {
        if (target == status) {
            throw new BusinessException(HttpStatus.CONFLICT, "INVALID_TRANSITION", "The indicator is already " + status + ".");
        }
        this.status = target;
        this.updatedAt = now;
    }

    /** Records that the indicator was seen (an alert was linked to it). */
    public void seen(Instant at, Instant now) {
        if (firstSeen == null || at.isBefore(firstSeen)) {
            firstSeen = at;
        }
        if (lastSeen == null || at.isAfter(lastSeen)) {
            lastSeen = at;
        }
        this.updatedAt = now;
    }

    // ---- accessors -----------------------------------------------------------------

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public ObservableType getType() { return type; }
    public String getValue() { return value; }
    public int getReputation() { return reputation; }
    public int getConfidence() { return confidence; }
    public ScoreSource getScoreSource() { return scoreSource; }
    public IndicatorStatus getStatus() { return status; }
    public Tlp getTlp() { return tlp; }
    public long getVersion() { return version; }
}

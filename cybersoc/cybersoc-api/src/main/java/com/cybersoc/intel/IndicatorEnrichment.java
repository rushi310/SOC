package com.cybersoc.intel;

import com.cybersoc.intel.IntelEnums.IntelVerdict;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** One provider's answer about an indicator at one point in time. Append-only history. */
@Entity
@Table(name = "indicator_enrichments")
public class IndicatorEnrichment {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Column(name = "indicator_id", nullable = false, updatable = false)
    private UUID indicatorId;

    @Column(nullable = false, updatable = false)
    private String provider;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private IntelVerdict verdict;

    @JdbcTypeCode(SqlTypes.SMALLINT)
    @Column(updatable = false)
    private Integer score;

    @Column(nullable = false, updatable = false)
    private String summary;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(updatable = false)
    private Map<String, Object> details;

    @Column(nullable = false, updatable = false)
    private boolean simulated;

    @Column(name = "requested_by", nullable = false, updatable = false)
    private UUID requestedBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected IndicatorEnrichment() {
        // for JPA
    }

    public IndicatorEnrichment(Indicator indicator, String provider, IntelVerdict verdict, Integer score, String summary,
                               Map<String, Object> details, boolean simulated, UUID requestedBy, Instant now) {
        this.tenantId = indicator.getTenantId();
        this.indicatorId = indicator.getId();
        this.provider = provider;
        this.verdict = verdict;
        this.score = score;
        this.summary = summary.length() > 500 ? summary.substring(0, 497) + "..." : summary;
        this.details = details == null || details.isEmpty() ? null : Map.copyOf(details);
        this.simulated = simulated;
        this.requestedBy = requestedBy;
        this.createdAt = now;
    }

    public UUID getId() { return id; }
}

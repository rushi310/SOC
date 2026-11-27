package com.cybersoc.hunting;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.Immutable;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** One run of a hunt: the query as it was run, the window, the counts and a snapshot of up to 100 result rows. */
@Entity
@Immutable
@Table(name = "hunt_runs")
public class HuntRun {

    public static final int SNAPSHOT_ROWS = 100;

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false)
    private UUID tenantId;

    @Column(name = "hunt_id", nullable = false)
    private UUID huntId;

    @Column(nullable = false)
    private String query;

    @Column(name = "from_at", nullable = false)
    private Instant fromAt;

    @Column(name = "to_at", nullable = false)
    private Instant toAt;

    @Column(name = "match_count", nullable = false)
    private long matchCount;

    @Column(nullable = false)
    private boolean aggregated;

    @Column(nullable = false)
    private boolean truncated;

    @Column(name = "duration_ms", nullable = false)
    private int durationMs;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false)
    private List<Map<String, Object>> results;

    @Column(name = "run_by", nullable = false)
    private UUID runBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected HuntRun() {
        // for JPA
    }

    @SuppressWarnings("java:S107") // a flat record of one run
    public HuntRun(Hunt hunt, String query, Instant fromAt, Instant toAt, long matchCount, boolean aggregated,
                   boolean truncated, long durationMs, List<Map<String, Object>> results, UUID runBy, Instant now) {
        this.tenantId = hunt.getTenantId();
        this.huntId = hunt.getId();
        this.query = query;
        this.fromAt = fromAt;
        this.toAt = toAt;
        this.matchCount = matchCount;
        this.aggregated = aggregated;
        this.truncated = truncated;
        this.durationMs = (int) Math.min(Integer.MAX_VALUE, durationMs);
        this.results = results.size() > SNAPSHOT_ROWS ? List.copyOf(results.subList(0, SNAPSHOT_ROWS)) : List.copyOf(results);
        this.runBy = runBy;
        this.createdAt = now;
    }

    public UUID getId() { return id; }
    public long getMatchCount() { return matchCount; }
}

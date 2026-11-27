package com.cybersoc.detection;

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

/** The outcome of testing one rule version: its test cases plus a backtest over synthetic telemetry. Append-only. */
@Entity
@Immutable
@Table(name = "detection_rule_tests")
public class DetectionTestRun {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "tenant_id", nullable = false)
    private UUID tenantId;

    @Column(name = "rule_id", nullable = false)
    private UUID ruleId;

    @Column(name = "version_no", nullable = false)
    private int versionNo;

    @Column(nullable = false)
    private boolean passed;

    @Column(name = "cases_total", nullable = false)
    private int casesTotal;

    @Column(name = "cases_passed", nullable = false)
    private int casesPassed;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "case_results", nullable = false)
    private List<Map<String, Object>> caseResults;

    @Column(name = "backtest_from", nullable = false)
    private Instant backtestFrom;

    @Column(name = "backtest_to", nullable = false)
    private Instant backtestTo;

    @Column(name = "backtest_matches", nullable = false)
    private long backtestMatches;

    @Column(name = "backtest_alerts", nullable = false)
    private int backtestAlerts;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "backtest_samples", nullable = false)
    private List<Map<String, Object>> backtestSamples;

    @Column(name = "run_by", nullable = false)
    private UUID runBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected DetectionTestRun() {
        // for JPA
    }

    @SuppressWarnings("java:S107") // a flat record of one run
    public DetectionTestRun(DetectionRule rule, int versionNo, int casesTotal, int casesPassed,
                            List<Map<String, Object>> caseResults, Instant backtestFrom, Instant backtestTo,
                            long backtestMatches, int backtestAlerts, List<Map<String, Object>> backtestSamples,
                            UUID runBy, Instant now) {
        this.tenantId = rule.getTenantId();
        this.ruleId = rule.getId();
        this.versionNo = versionNo;
        this.casesTotal = casesTotal;
        this.casesPassed = casesPassed;
        this.passed = passes(casesTotal, casesPassed);
        this.caseResults = caseResults;
        this.backtestFrom = backtestFrom;
        this.backtestTo = backtestTo;
        this.backtestMatches = backtestMatches;
        this.backtestAlerts = backtestAlerts;
        this.backtestSamples = backtestSamples;
        this.runBy = runBy;
        this.createdAt = now;
    }

    /** A run passes only with at least one test case, every case passing (the database checks the same rule). */
    static boolean passes(int casesTotal, int casesPassed) {
        return casesTotal > 0 && casesPassed == casesTotal;
    }

    public UUID getId() { return id; }
    public boolean isPassed() { return passed; }
    public int getVersionNo() { return versionNo; }
    public int getCasesTotal() { return casesTotal; }
    public int getCasesPassed() { return casesPassed; }
    public int getBacktestAlerts() { return backtestAlerts; }
}

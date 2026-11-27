package com.cybersoc.dashboard;

import com.cybersoc.dashboard.DashboardDtos.AnalystWorkload;
import com.cybersoc.dashboard.DashboardDtos.IntegrationHealth;
import com.cybersoc.dashboard.DashboardDtos.Kpi;
import com.cybersoc.dashboard.DashboardDtos.LiveAlert;
import com.cybersoc.dashboard.DashboardDtos.RecentIncident;
import com.cybersoc.dashboard.DashboardDtos.SeverityCount;
import com.cybersoc.dashboard.DashboardDtos.SummaryResponse;
import com.cybersoc.dashboard.DashboardDtos.TrendPoint;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Dashboard business rules: time windows, period-over-period change, rounding.
 * Takes the tenant id explicitly; the controller passes the one from the caller's JWT.
 */
@Service
@Transactional(readOnly = true)
public class DashboardService {

    static final Duration DAY = Duration.ofDays(1);
    static final Duration METRICS_WINDOW = Duration.ofDays(30);
    static final int WORKLOAD_LIMIT = 10;

    private final DashboardQueryRepository queries;
    private final Clock clock;

    public DashboardService(DashboardQueryRepository queries, Clock clock) {
        this.queries = queries;
        this.clock = clock;
    }

    public SummaryResponse summary(UUID tenantId) {
        Instant now = clock.instant();
        Instant last24h = now.minus(DAY);
        DashboardQueryRepository.PeriodCounts counts = queries.alertCounts(tenantId, last24h.minus(DAY), last24h, now);
        DashboardQueryRepository.ResponseMetrics metrics = queries.responseMetrics(tenantId, now.minus(METRICS_WINDOW));
        return new SummaryResponse(
                kpi(counts.current(), counts.previous()),
                kpi(counts.criticalCurrent(), counts.criticalPrevious()),
                queries.openIncidents(tenantId),
                queries.incidentsCreatedSince(tenantId, last24h),
                queries.activeAssets(tenantId),
                metrics.mttdMinutes(),
                metrics.mttrMinutes(),
                metrics.slaCompliancePercent(),
                now);
    }

    /** {@code days} UTC calendar days ending today (today is partial). */
    public List<TrendPoint> alertTrend(UUID tenantId, int days) {
        LocalDate today = LocalDate.ofInstant(clock.instant(), ZoneOffset.UTC);
        Instant firstDay = today.minusDays(days - 1L).atStartOfDay(ZoneOffset.UTC).toInstant();
        Instant lastDay = today.atStartOfDay(ZoneOffset.UTC).toInstant();
        return queries.dailyAlertTrend(tenantId, firstDay, lastDay);
    }

    public List<SeverityCount> severityDistribution(UUID tenantId, int hours) {
        return queries.severityDistribution(tenantId, clock.instant().minus(Duration.ofHours(hours)));
    }

    public List<AnalystWorkload> analystWorkload(UUID tenantId) {
        return queries.analystWorkload(tenantId, WORKLOAD_LIMIT);
    }

    public List<IntegrationHealth> integrationHealth(UUID tenantId) {
        return queries.integrationHealth(tenantId, clock.instant().minus(DAY));
    }

    public List<RecentIncident> recentIncidents(UUID tenantId, int limit) {
        return queries.recentIncidents(tenantId, limit);
    }

    public List<LiveAlert> liveAlerts(UUID tenantId, Instant since, int limit) {
        return queries.liveAlerts(tenantId, since, limit);
    }

    /** Percentage change rounded to one decimal; null when there is no previous value to compare with. */
    static Kpi kpi(long current, long previous) {
        Double change = previous == 0 ? null : Math.round((current - previous) * 1000.0 / previous) / 10.0;
        return new Kpi(current, previous, change);
    }
}

package com.cybersoc.dashboard;

import com.cybersoc.dashboard.DashboardDtos.AnalystWorkload;
import com.cybersoc.dashboard.DashboardDtos.IntegrationHealth;
import com.cybersoc.dashboard.DashboardDtos.LiveAlert;
import com.cybersoc.dashboard.DashboardDtos.RecentIncident;
import com.cybersoc.dashboard.DashboardDtos.SeverityCount;
import com.cybersoc.dashboard.DashboardDtos.SummaryResponse;
import com.cybersoc.dashboard.DashboardDtos.TrendPoint;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Security Command Center data. Class-level @PreAuthorize: every endpoint needs dashboard.read.
 * The tenant is never a parameter; it always comes from the caller's token.
 */
@RestController
@RequestMapping("/api/v1/dashboard")
@PreAuthorize("hasAuthority('" + Permissions.DASHBOARD_READ + "')")
@Tag(name = "Dashboard")
public class DashboardController {

    private final DashboardService dashboard;
    private final CurrentUserProvider currentUserProvider;

    public DashboardController(DashboardService dashboard, CurrentUserProvider currentUserProvider) {
        this.dashboard = dashboard;
        this.currentUserProvider = currentUserProvider;
    }

    @GetMapping("/summary")
    @Operation(summary = "KPIs: alerts, incidents, assets, MTTD, MTTR, SLA compliance")
    public SummaryResponse summary() {
        return dashboard.summary(tenant());
    }

    @GetMapping("/alert-trend")
    @Operation(summary = "Alerts per UTC day (zero-filled)")
    public List<TrendPoint> alertTrend(@RequestParam(defaultValue = "7") @Min(1) @Max(30) int days) {
        return dashboard.alertTrend(tenant(), days);
    }

    @GetMapping("/severity-distribution")
    @Operation(summary = "Alerts per severity over the last N hours")
    public List<SeverityCount> severityDistribution(@RequestParam(defaultValue = "24") @Min(1) @Max(720) int hours) {
        return dashboard.severityDistribution(tenant(), hours);
    }

    @GetMapping("/analyst-workload")
    @Operation(summary = "Open alerts and incidents per analyst")
    public List<AnalystWorkload> analystWorkload() {
        return dashboard.analystWorkload(tenant());
    }

    @GetMapping("/integration-health")
    @Operation(summary = "Connector status (all connectors are simulated in this release)")
    public List<IntegrationHealth> integrationHealth() {
        return dashboard.integrationHealth(tenant());
    }

    @GetMapping("/recent-incidents")
    @Operation(summary = "Most recently created incidents")
    public List<RecentIncident> recentIncidents(@RequestParam(defaultValue = "5") @Min(1) @Max(20) int limit) {
        return dashboard.recentIncidents(tenant(), limit);
    }

    @GetMapping("/live-alerts")
    @Operation(summary = "Newest alerts; pass `since` (ISO-8601) to poll only for new ones")
    public List<LiveAlert> liveAlerts(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant since,
            @RequestParam(defaultValue = "10") @Min(1) @Max(50) int limit) {
        return dashboard.liveAlerts(tenant(), since, limit);
    }

    private UUID tenant() {
        return currentUserProvider.require().tenantId();
    }
}

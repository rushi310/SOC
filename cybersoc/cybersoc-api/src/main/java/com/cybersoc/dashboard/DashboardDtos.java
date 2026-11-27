package com.cybersoc.dashboard;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

/** Response DTOs of the dashboard API (see documentation/API_SPEC.md). */
public final class DashboardDtos {

    private DashboardDtos() {}

    /** A count with its previous-period value; changePercent is null when previous is 0. */
    public record Kpi(long value, long previous, Double changePercent) {}

    public record SummaryResponse(
            Kpi totalAlerts,
            Kpi criticalAlerts,
            long openIncidents,
            long incidentsOpenedLast24h,
            long monitoredAssets,
            Double mttdMinutes,
            Double mttrMinutes,
            Double slaCompliancePercent,
            Instant generatedAt) {}

    public record TrendPoint(LocalDate date, long total, long critical) {}

    public record SeverityCount(String severity, long count) {}

    public record AnalystWorkload(UUID userId, String displayName, long openAlerts, long openIncidents) {}

    public record IntegrationHealth(
            UUID id, String name, String category, String vendor, String status, boolean simulated,
            Instant lastEventAt, long alertsLast24h) {}

    public record RecentIncident(
            UUID id, String reference, String title, String severity, String status, String assigneeName,
            Instant createdAt) {}

    public record LiveAlert(
            UUID id, String reference, String title, String severity, String source, String sourceIp,
            String destinationIp, Instant detectedAt) {}
}

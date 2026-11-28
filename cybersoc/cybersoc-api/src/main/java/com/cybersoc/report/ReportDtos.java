package com.cybersoc.report;

import com.cybersoc.common.domain.Severity;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Contracts of /api/v1/reports, /report-runs and /dashboards. */
public final class ReportDtos {

    private ReportDtos() {}

    public enum Schedule { NONE, DAILY, WEEKLY, MONTHLY }

    public enum Trigger { MANUAL, SCHEDULED }

    public enum RunStatus { SUCCEEDED, FAILED }

    public enum WidgetView { METRICS, CHART, TABLE }

    /** What a report covers: the last {@code periodDays} days, optionally some severities, at most {@code limit} rows. */
    public record Parameters(@Min(1) @Max(365) Integer periodDays, @Size(max = 4) List<Severity> severities,
                             @Min(1) @Max(500) Integer limit) {

        public Parameters normalised() {
            return new Parameters(periodDays == null ? 30 : periodDays, severities == null ? List.of() : List.copyOf(severities),
                    limit == null ? 50 : limit);
        }
    }

    // ---- result (stored as the run's snapshot) -------------------------------------------

    public record Metric(String label, String value) {}

    public record Point(String label, double value) {}

    public record ReportResult(String title, Instant from, Instant to, List<Metric> metrics, String seriesLabel,
                               List<Point> series, List<String> columns, List<List<String>> rows) {}

    // ---- catalogue -----------------------------------------------------------------------

    public record TypeView(ReportType type, String label, String description, String permission, boolean severityFilter,
                           boolean available) {}

    // ---- definitions ---------------------------------------------------------------------

    public record ReportRequest(
            @NotBlank @Size(max = 150) String name,
            @Size(max = 2000) String description,
            @NotNull ReportType reportType,
            @Valid Parameters parameters,
            Schedule schedule,
            @Min(0) @Max(23) Integer scheduleHour,
            @Min(1) @Max(28) Integer scheduleDay,
            Boolean shared,
            Long version) {}

    public record ReportSummary(
            UUID id, String reference, String name, ReportType reportType, String typeLabel, Schedule schedule,
            Instant nextRunAt, boolean shared, UUID ownerId, String ownerName, Instant lastRunAt, RunStatus lastRunStatus,
            long runCount) {}

    public record ReportDetail(ReportSummary summary, String description, Parameters parameters, int scheduleHour,
                               Integer scheduleDay, Instant createdAt, Instant updatedAt, long version, boolean canManage,
                               List<RunSummary> runs) {}

    public record RunSummary(UUID id, String reference, UUID reportId, String reportName, ReportType reportType,
                             Trigger trigger, RunStatus status, Instant periodFrom, Instant periodTo, int rowCount,
                             String error, String generatedByName, Instant generatedAt, int durationMs) {}

    public record RunDetail(RunSummary summary, Parameters parameters, ReportResult result) {}

    // ---- dashboards ----------------------------------------------------------------------

    public record Widget(
            @Size(max = 40) String key,
            @NotBlank @Size(max = 100) String title,
            @NotNull ReportType reportType,
            @Min(1) @Max(365) Integer periodDays,
            @Size(max = 4) List<Severity> severities,
            @NotNull WidgetView view,
            Boolean wide) {}

    public record DashboardRequest(
            @NotBlank @Size(max = 120) String name,
            @Size(max = 500) String description,
            Boolean shared,
            @NotNull @Size(max = 12) List<@Valid @NotNull Widget> widgets,
            Long version) {}

    public record DashboardSummary(UUID id, String name, String description, boolean shared, UUID ownerId, String ownerName,
                                   int widgetCount, Instant updatedAt) {}

    public record DashboardDetail(DashboardSummary summary, List<Widget> widgets, long version, boolean canManage) {}

    /** A widget's live data, or {@code denied} when the viewer may not read that report type. */
    public record WidgetData(String key, boolean denied, ReportResult result) {}

    public record DashboardData(UUID id, Instant generatedAt, List<WidgetData> widgets) {}
}

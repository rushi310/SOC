package com.cybersoc.report;

import com.cybersoc.common.scheduling.JobLocks;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import com.cybersoc.report.ReportDtos.DashboardData;
import com.cybersoc.report.ReportDtos.DashboardDetail;
import com.cybersoc.report.ReportDtos.DashboardRequest;
import com.cybersoc.report.ReportDtos.DashboardSummary;
import com.cybersoc.report.ReportDtos.ReportDetail;
import com.cybersoc.report.ReportDtos.ReportRequest;
import com.cybersoc.report.ReportDtos.ReportSummary;
import com.cybersoc.report.ReportDtos.RunDetail;
import com.cybersoc.report.ReportDtos.TypeView;
import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Reports (definitions, generation, runs, exports) and custom dashboards. Rules live in {@link ReportService}. */
@RestController
@RequestMapping("/api/v1")
@Tag(name = "Reports")
public class ReportController {

    private static final String READ = "hasAuthority('" + Permissions.REPORTS_READ + "')";
    private static final String MANAGE = "hasAuthority('" + Permissions.REPORTS_MANAGE + "')";

    private final ReportService reports;

    public ReportController(ReportService reports) {
        this.reports = reports;
    }

    @GetMapping("/report-types")
    @PreAuthorize(READ)
    @Operation(summary = "The report catalogue, with whether the caller may read each type's data")
    public List<TypeView> types() {
        return reports.types();
    }

    @GetMapping("/reports")
    @PreAuthorize(READ)
    @Operation(summary = "Shared reports and the caller's own, limited to types the caller may read")
    public List<ReportSummary> list() {
        return reports.list();
    }

    @PostMapping("/reports")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public ReportDetail create(@Valid @RequestBody ReportRequest request) {
        return reports.create(request);
    }

    @GetMapping("/reports/{id}")
    @PreAuthorize(READ)
    public ReportDetail detail(@PathVariable UUID id) {
        return reports.detail(id);
    }

    @PutMapping("/reports/{id}")
    @PreAuthorize(MANAGE)
    public ReportDetail update(@PathVariable UUID id, @Valid @RequestBody ReportRequest request) {
        return reports.update(id, request);
    }

    @DeleteMapping("/reports/{id}")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable UUID id, @RequestParam Long version) {
        reports.delete(id, version);
    }

    @PostMapping("/reports/{id}/runs")
    @PreAuthorize(READ)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Generate the report now and store a snapshot")
    public RunDetail generate(@PathVariable UUID id) {
        return reports.generate(id);
    }

    @GetMapping("/report-runs/{runId}")
    @PreAuthorize(READ)
    public RunDetail run(@PathVariable UUID runId) {
        return reports.runDetail(runId);
    }

    @GetMapping("/report-runs/{runId}/export")
    @PreAuthorize(READ)
    @Operation(summary = "Download a run as CSV (formula-safe) or JSON")
    public ResponseEntity<byte[]> export(@PathVariable UUID runId, @RequestParam(defaultValue = "csv") String format) {
        ReportService.Export export = reports.export(runId, format);
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType(export.contentType()))
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(export.filename()).build().toString())
                .header("X-Content-Type-Options", "nosniff")
                .body(export.body());
    }

    // ---- dashboards ----------------------------------------------------------------------

    @GetMapping("/dashboards")
    @PreAuthorize(READ)
    public List<DashboardSummary> dashboards() {
        return reports.dashboards();
    }

    @PostMapping("/dashboards")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public DashboardDetail createDashboard(@Valid @RequestBody DashboardRequest request) {
        return reports.createDashboard(request);
    }

    @GetMapping("/dashboards/{id}")
    @PreAuthorize(READ)
    public DashboardDetail dashboard(@PathVariable UUID id) {
        return reports.dashboard(id);
    }

    @PutMapping("/dashboards/{id}")
    @PreAuthorize(MANAGE)
    public DashboardDetail updateDashboard(@PathVariable UUID id, @Valid @RequestBody DashboardRequest request) {
        return reports.updateDashboard(id, request);
    }

    @DeleteMapping("/dashboards/{id}")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteDashboard(@PathVariable UUID id, @RequestParam Long version) {
        reports.deleteDashboard(id, version);
    }

    @GetMapping("/dashboards/{id}/data")
    @PreAuthorize(READ)
    @Operation(summary = "Live data of every widget (widgets the caller may not read are marked denied)")
    public DashboardData dashboardData(@PathVariable UUID id) {
        return reports.dashboardData(id);
    }

    /** Scheduled reports, every minute, when {@code cybersoc.reports.scheduler.enabled=true}. */
    @Component
    @ConditionalOnProperty(prefix = "cybersoc.reports.scheduler", name = "enabled", havingValue = "true")
    static class ReportScheduler {

        private final ReportService reports;
        private final JobLocks locks;
        private final Duration interval;

        ReportScheduler(ReportService reports, JobLocks locks,
                        @Value("${cybersoc.reports.scheduler.interval-ms:60000}") long intervalMs) {
            this.reports = reports;
            this.locks = locks;
            this.interval = Duration.ofMillis(intervalMs);
        }

        @Scheduled(initialDelayString = "PT30S", fixedDelayString = "${cybersoc.reports.scheduler.interval-ms:60000}")
        void run() {
            // runDue() also claims each definition with FOR UPDATE SKIP LOCKED, so an overlap stays correct.
            locks.runExclusive("report-scheduler", Duration.ofMinutes(10), interval.multipliedBy(9).dividedBy(10), reports::runDue);
        }
    }
}

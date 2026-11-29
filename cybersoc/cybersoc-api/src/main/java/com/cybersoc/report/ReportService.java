package com.cybersoc.report;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.common.export.CsvExport;
import com.cybersoc.report.ReportDtos.DashboardData;
import com.cybersoc.report.ReportDtos.DashboardDetail;
import com.cybersoc.report.ReportDtos.DashboardRequest;
import com.cybersoc.report.ReportDtos.DashboardSummary;
import com.cybersoc.report.ReportDtos.Parameters;
import com.cybersoc.report.ReportDtos.ReportDetail;
import com.cybersoc.report.ReportDtos.ReportRequest;
import com.cybersoc.report.ReportDtos.ReportResult;
import com.cybersoc.report.ReportDtos.ReportSummary;
import com.cybersoc.report.ReportDtos.RunDetail;
import com.cybersoc.report.ReportDtos.RunSummary;
import com.cybersoc.report.ReportDtos.Schedule;
import com.cybersoc.report.ReportDtos.Trigger;
import com.cybersoc.report.ReportDtos.TypeView;
import com.cybersoc.report.ReportDtos.Widget;
import com.cybersoc.report.ReportDtos.WidgetData;
import com.cybersoc.report.ReportRepository.DefinitionRow;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import com.cybersoc.tenant.TenantDirectory;
import com.cybersoc.user.UserDirectoryService;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Reports and dashboards. A report type is only listed, generated or rendered for someone holding its data
 * permission; scheduled runs check the owner's current roles in the database. Every definition change, generation and
 * export is audited.
 */
@Service
public class ReportService {

    /** An export: file name, media type and bytes. */
    public record Export(String filename, String contentType, byte[] body) {}

    private static final Logger log = LoggerFactory.getLogger(ReportService.class);
    static final int KEEP_RUNS = 50;
    private static final int DASHBOARD_ROWS = 10;

    private final ReportRepository repository;
    private final ReportEngine engine;
    private final UserDirectoryService directory;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final ObjectMapper json;
    private final TransactionTemplate transactions;
    private final Clock clock;
    private final TenantDirectory tenants;

    @SuppressWarnings("java:S107")
    public ReportService(ReportRepository repository, ReportEngine engine, UserDirectoryService directory, AuditService audit,
                         CurrentUserProvider currentUser, ObjectMapper json, PlatformTransactionManager transactionManager,
                         Clock clock, TenantDirectory tenants) {
        this.tenants = tenants;
        this.repository = repository;
        this.engine = engine;
        this.directory = directory;
        this.audit = audit;
        this.currentUser = currentUser;
        this.json = json;
        this.transactions = new TransactionTemplate(transactionManager);
        this.transactions.setPropagationBehavior(TransactionTemplate.PROPAGATION_REQUIRES_NEW);
        this.clock = clock;
    }

    // ---- catalogue -----------------------------------------------------------------------

    public List<TypeView> types() {
        return Arrays.stream(ReportType.values()).map(t -> new TypeView(t, t.label(), t.description(), t.permission(),
                t.severityFilter(), currentUser.hasPermission(t.permission()))).toList();
    }

    // ---- definitions ---------------------------------------------------------------------

    @Transactional(readOnly = true)
    public List<ReportSummary> list() {
        CurrentUser user = currentUser.require();
        return repository.visible(user.tenantId(), user.userId()).stream()
                .filter(d -> currentUser.hasPermission(d.summary().reportType().permission()))
                .map(DefinitionRow::summary).toList();
    }

    @Transactional(readOnly = true)
    public ReportDetail detail(UUID id) {
        CurrentUser user = currentUser.require();
        DefinitionRow d = loadVisible(user, id);
        return new ReportDetail(d.summary(), d.description(), d.parameters(), d.scheduleHour(), d.scheduleDay(), d.createdAt(),
                d.updatedAt(), d.version(), canManage(user, d), repository.runs(user.tenantId(), id, KEEP_RUNS));
    }

    @Transactional
    public ReportDetail create(ReportRequest r) {
        CurrentUser user = currentUser.require();
        requireTypeAccess(r.reportType());
        String name = r.name().trim();
        if (repository.nameTaken(user.tenantId(), name, null)) {
            throw nameTaken();
        }
        Schedule schedule = r.schedule() == null ? Schedule.NONE : r.schedule();
        int hour = r.scheduleHour() == null ? 6 : r.scheduleHour();
        Integer day = ReportSchedule.validate(schedule, hour, r.scheduleDay());
        Parameters parameters = parameters(r);
        UUID id = repository.insertDefinition(user.tenantId(), name, blank(r.description()), r.reportType(), parameters, schedule,
                hour, day, ReportSchedule.next(schedule, hour, day, clock.instant()), Boolean.TRUE.equals(r.shared()), user.userId(),
                clock.instant());
        record(user, "REPORT_CREATED", "report", id, Map.of("name", name, "type", r.reportType().name(), "schedule", schedule.name()));
        return detail(id);
    }

    @Transactional
    public ReportDetail update(UUID id, ReportRequest r) {
        CurrentUser user = currentUser.require();
        DefinitionRow d = loadManageable(user, id);
        requireTypeAccess(r.reportType());
        String name = r.name().trim();
        if (repository.nameTaken(user.tenantId(), name, id)) {
            throw nameTaken();
        }
        Schedule schedule = r.schedule() == null ? Schedule.NONE : r.schedule();
        int hour = r.scheduleHour() == null ? d.scheduleHour() : r.scheduleHour();
        Integer day = ReportSchedule.validate(schedule, hour, r.scheduleDay());
        int updated = repository.updateDefinition(user.tenantId(), id, version(r.version()), name, blank(r.description()),
                r.reportType(), parameters(r), schedule, hour, day, ReportSchedule.next(schedule, hour, day, clock.instant()),
                Boolean.TRUE.equals(r.shared()), clock.instant());
        if (updated == 0) {
            throw conflict();
        }
        record(user, "REPORT_UPDATED", "report", id, Map.of("name", name, "type", r.reportType().name(), "schedule", schedule.name()));
        return detail(id);
    }

    @Transactional
    public void delete(UUID id, Long version) {
        CurrentUser user = currentUser.require();
        DefinitionRow d = loadManageable(user, id);
        if (repository.deleteDefinition(user.tenantId(), id, version(version)) == 0) {
            throw conflict();
        }
        record(user, "REPORT_DELETED", "report", id, Map.of("name", d.summary().name()));
    }

    // ---- generation ----------------------------------------------------------------------

    @Transactional
    public RunDetail generate(UUID id) {
        CurrentUser user = currentUser.require();
        DefinitionRow d = loadVisible(user, id);
        UUID runId = run(user.tenantId(), d, Trigger.MANUAL, user.userId());
        record(user, "REPORT_GENERATED", "report_run", runId, Map.of("report", d.summary().reference(), "trigger", "MANUAL"));
        return runDetail(runId);
    }

    /** Generates every due scheduled report, each in its own transaction (scheduler; tests call it directly). */
    public int runDue() {
        int done = 0;
        for (int i = 0; i < 20; i++) {
            Boolean ran = transactions.execute(status -> {
                List<UUID> due = repository.lockDue(clock.instant(), 1);
                if (due.isEmpty()) {
                    return false;
                }
                UUID id = due.get(0);
                UUID tenantId = repository.tenantOf(id);
                DefinitionRow d = repository.definition(tenantId, id).orElseThrow();
                if (!tenants.isActive(tenantId)) {
                    // Suspended: skip this time; the schedule goes on when the organisation is active again.
                    repository.setNextRun(id, ReportSchedule.next(d.summary().schedule(), d.scheduleHour(), d.scheduleDay(), clock.instant()));
                    return true;
                }
                UUID owner = d.summary().ownerId();
                String reason = null;
                if (!directory.hasPermission(tenantId, owner, Permissions.REPORTS_READ)
                        || !directory.hasPermission(tenantId, owner, d.summary().reportType().permission())) {
                    reason = "The report's owner is no longer active or no longer has access to this report type.";
                }
                UUID runId = reason == null ? run(tenantId, d, Trigger.SCHEDULED, null)
                        : failedRun(tenantId, d, reason);
                Instant next = ReportSchedule.next(d.summary().schedule(), d.scheduleHour(), d.scheduleDay(), clock.instant());
                repository.setNextRun(id, next);
                audit.record(new AuditEvent(tenantId, null, null, "REPORT_GENERATED",
                        reason == null ? AuditLog.Outcome.SUCCESS : AuditLog.Outcome.FAILURE, "report_run", runId.toString(),
                        ClientInfo.unknown(), Map.of("report", d.summary().reference(), "trigger", "SCHEDULED",
                        "owner", owner.toString())));
                return true;
            });
            if (!Boolean.TRUE.equals(ran)) {
                break;
            }
            done++;
        }
        return done;
    }

    private UUID run(UUID tenantId, DefinitionRow d, Trigger trigger, UUID generatedBy) {
        Instant now = clock.instant();
        Instant from = now.minus(Duration.ofDays(d.parameters().normalised().periodDays()));
        long started = System.nanoTime();
        ReportResult result = null;
        String error = null;
        try {
            result = engine.generate(tenantId, d.summary().reportType(), d.parameters(), now);
        } catch (RuntimeException e) {
            log.warn("Report {} failed: {}", d.summary().reference(), e.getMessage());
            error = "The report could not be generated.";
        }
        UUID runId = repository.insertRun(tenantId, d, trigger, result, error, generatedBy, from, now, now,
                (int) ((System.nanoTime() - started) / 1_000_000));
        repository.prune(d.summary().id(), KEEP_RUNS);
        return runId;
    }

    private UUID failedRun(UUID tenantId, DefinitionRow d, String reason) {
        Instant now = clock.instant();
        return repository.insertRun(tenantId, d, Trigger.SCHEDULED, null, reason, null,
                now.minus(Duration.ofDays(d.parameters().normalised().periodDays())), now, now, 0);
    }

    @Transactional(readOnly = true)
    public RunDetail runDetail(UUID runId) {
        CurrentUser user = currentUser.require();
        RunSummary run = repository.run(user.tenantId(), runId).orElseThrow(() -> new ResourceNotFoundException("Report run", runId));
        loadVisible(user, run.reportId());
        ReportRepository.RunPayload payload = repository.payload(runId);
        return new RunDetail(run, payload.parameters(), payload.result());
    }

    @Transactional
    public Export export(UUID runId, String format) {
        CurrentUser user = currentUser.require();
        RunDetail run = runDetail(runId);
        if (run.result() == null) {
            throw new BusinessException(HttpStatus.CONFLICT, "REPORT_FAILED", "A failed run has nothing to export.");
        }
        String base = run.summary().reference() + "-" + run.summary().reportType().name().toLowerCase().replace('_', '-');
        Export export = switch (format == null ? "csv" : format.toLowerCase()) {
            case "csv" -> new Export(base + ".csv", "text/csv;charset=UTF-8", csv(run.result()).getBytes(StandardCharsets.UTF_8));
            case "json" -> new Export(base + ".json", "application/json", jsonBytes(run));
            default -> throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_FORMAT", "Export as csv or json.");
        };
        record(user, "REPORT_EXPORTED", "report_run", runId, Map.of("format", export.filename().endsWith(".csv") ? "csv" : "json",
                "rows", run.result().rows().size()));
        return export;
    }

    static String csv(ReportResult result) {
        StringBuilder out = new StringBuilder(CsvExport.BOM);
        out.append(CsvExport.row(List.of(result.title())));
        out.append(CsvExport.row(List.of("Period (UTC)", result.from().toString(), result.to().toString())));
        out.append("\r\n");
        for (ReportDtos.Metric m : result.metrics()) {
            out.append(CsvExport.row(List.of(m.label(), m.value())));
        }
        out.append("\r\n").append(CsvExport.row(result.columns()));
        for (List<String> row : result.rows()) {
            out.append(CsvExport.row(row));
        }
        return out.toString();
    }

    private byte[] jsonBytes(RunDetail run) {
        try {
            return json.writerWithDefaultPrettyPrinter().writeValueAsBytes(run);
        } catch (JacksonException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- dashboards ----------------------------------------------------------------------

    @Transactional(readOnly = true)
    public List<DashboardSummary> dashboards() {
        CurrentUser user = currentUser.require();
        return repository.dashboards(user.tenantId(), user.userId()).stream().map(ReportRepository.DashboardRow::summary).toList();
    }

    @Transactional(readOnly = true)
    public DashboardDetail dashboard(UUID id) {
        CurrentUser user = currentUser.require();
        ReportRepository.DashboardRow b = loadDashboard(user, id);
        return new DashboardDetail(b.summary(), b.widgets(), b.version(), canManageDashboard(user, b));
    }

    @Transactional
    public DashboardDetail createDashboard(DashboardRequest r) {
        CurrentUser user = currentUser.require();
        String name = r.name().trim();
        if (repository.dashboardNameTaken(user.tenantId(), user.userId(), name, null)) {
            throw new BusinessException(HttpStatus.CONFLICT, "DASHBOARD_NAME_TAKEN", "You already have a dashboard with this name.");
        }
        List<Widget> widgets = widgets(r.widgets());
        UUID id = repository.insertDashboard(user.tenantId(), name, blank(r.description()), Boolean.TRUE.equals(r.shared()), widgets,
                user.userId(), clock.instant());
        record(user, "DASHBOARD_CREATED", "dashboard", id, Map.of("name", name, "widgets", widgets.size()));
        return dashboard(id);
    }

    @Transactional
    public DashboardDetail updateDashboard(UUID id, DashboardRequest r) {
        CurrentUser user = currentUser.require();
        ReportRepository.DashboardRow b = loadDashboard(user, id);
        if (!canManageDashboard(user, b)) {
            throw notOwner();
        }
        String name = r.name().trim();
        if (repository.dashboardNameTaken(user.tenantId(), b.summary().ownerId(), name, id)) {
            throw new BusinessException(HttpStatus.CONFLICT, "DASHBOARD_NAME_TAKEN", "A dashboard with this name already exists.");
        }
        List<Widget> widgets = widgets(r.widgets());
        if (repository.updateDashboard(user.tenantId(), id, version(r.version()), name, blank(r.description()),
                Boolean.TRUE.equals(r.shared()), widgets, clock.instant()) == 0) {
            throw conflict();
        }
        record(user, "DASHBOARD_UPDATED", "dashboard", id, Map.of("name", name, "widgets", widgets.size()));
        return dashboard(id);
    }

    @Transactional
    public void deleteDashboard(UUID id, Long version) {
        CurrentUser user = currentUser.require();
        ReportRepository.DashboardRow b = loadDashboard(user, id);
        if (!canManageDashboard(user, b)) {
            throw notOwner();
        }
        if (repository.deleteDashboard(user.tenantId(), id, version(version)) == 0) {
            throw conflict();
        }
        record(user, "DASHBOARD_DELETED", "dashboard", id, Map.of("name", b.summary().name()));
    }

    /** Live data of every widget; widgets of report types the viewer may not read come back as denied. */
    @Transactional(readOnly = true)
    public DashboardData dashboardData(UUID id) {
        CurrentUser user = currentUser.require();
        ReportRepository.DashboardRow b = loadDashboard(user, id);
        Instant now = clock.instant();
        List<WidgetData> data = new ArrayList<>();
        for (Widget w : b.widgets()) {
            if (!currentUser.hasPermission(w.reportType().permission())) {
                data.add(new WidgetData(w.key(), true, null));
                continue;
            }
            data.add(new WidgetData(w.key(), false, engine.generate(user.tenantId(), w.reportType(),
                    new Parameters(w.periodDays(), w.severities(), DASHBOARD_ROWS), now)));
        }
        return new DashboardData(id, now, data);
    }

    private List<Widget> widgets(List<Widget> raw) {
        List<Widget> widgets = new ArrayList<>();
        Map<String, Boolean> keys = new HashMap<>();
        int i = 0;
        for (Widget w : raw) {
            requireTypeAccess(w.reportType());
            String key = w.key() == null || w.key().isBlank() ? "w" + (++i) : w.key().trim();
            if (!key.matches("^[A-Za-z0-9_-]{1,40}$") || keys.put(key, true) != null) {
                throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_DASHBOARD", "Widget keys must be unique: '" + key + "'.");
            }
            widgets.add(new Widget(key, w.title().trim(), w.reportType(), w.periodDays() == null ? 30 : w.periodDays(),
                    w.reportType().severityFilter() && w.severities() != null ? List.copyOf(w.severities()) : List.of(), w.view(),
                    Boolean.TRUE.equals(w.wide())));
        }
        return widgets;
    }

    // ---- helpers -------------------------------------------------------------------------

    private DefinitionRow loadVisible(CurrentUser user, UUID id) {
        DefinitionRow d = repository.definition(user.tenantId(), id).orElseThrow(() -> new ResourceNotFoundException("Report", id));
        if (!d.summary().shared() && !Objects.equals(d.summary().ownerId(), user.userId())) {
            throw new ResourceNotFoundException("Report", id); // a private report of someone else does not exist for you
        }
        requireTypeAccess(d.summary().reportType());
        return d;
    }

    private DefinitionRow loadManageable(CurrentUser user, UUID id) {
        DefinitionRow d = loadVisible(user, id);
        if (!canManage(user, d)) {
            throw notOwner();
        }
        return d;
    }

    private boolean canManage(CurrentUser user, DefinitionRow d) {
        return currentUser.hasPermission(Permissions.REPORTS_MANAGE)
                && (d.summary().shared() || Objects.equals(d.summary().ownerId(), user.userId()));
    }

    private ReportRepository.DashboardRow loadDashboard(CurrentUser user, UUID id) {
        ReportRepository.DashboardRow b = repository.dashboard(user.tenantId(), id)
                .orElseThrow(() -> new ResourceNotFoundException("Dashboard", id));
        if (!b.summary().shared() && !Objects.equals(b.summary().ownerId(), user.userId())) {
            throw new ResourceNotFoundException("Dashboard", id);
        }
        return b;
    }

    private boolean canManageDashboard(CurrentUser user, ReportRepository.DashboardRow b) {
        return currentUser.hasPermission(Permissions.REPORTS_MANAGE) && Objects.equals(b.summary().ownerId(), user.userId());
    }

    private void requireTypeAccess(ReportType type) {
        if (!currentUser.hasPermission(type.permission())) {
            throw new BusinessException(HttpStatus.FORBIDDEN, "FORBIDDEN",
                    "You do not have access to the data of the '" + type.label() + "' report.");
        }
    }

    private static Parameters parameters(ReportRequest r) {
        Parameters p = (r.parameters() == null ? new Parameters(null, null, null) : r.parameters()).normalised();
        return r.reportType().severityFilter() ? p : new Parameters(p.periodDays(), List.of(), p.limit());
    }

    private void record(CurrentUser user, String action, String targetType, UUID id, Map<String, Object> details) {
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), action, AuditLog.Outcome.SUCCESS, targetType,
                id.toString(), ClientInfo.current(), new LinkedHashMap<>(details)));
    }

    private static long version(Long version) {
        if (version == null) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED", "The version is required.");
        }
        return version;
    }

    private static String blank(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }

    private static BusinessException nameTaken() {
        return new BusinessException(HttpStatus.CONFLICT, "REPORT_NAME_TAKEN", "A report with this name already exists.");
    }

    private static BusinessException notOwner() {
        return new BusinessException(HttpStatus.FORBIDDEN, "FORBIDDEN", "Only its owner can change this.");
    }

    private static BusinessException conflict() {
        return new BusinessException(HttpStatus.CONFLICT, "CONCURRENT_MODIFICATION",
                "This record was changed by someone else. Reload it and try again.");
    }
}

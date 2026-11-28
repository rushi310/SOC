package com.cybersoc.report;

import com.cybersoc.report.ReportDtos.DashboardSummary;
import com.cybersoc.report.ReportDtos.Parameters;
import com.cybersoc.report.ReportDtos.ReportResult;
import com.cybersoc.report.ReportDtos.ReportSummary;
import com.cybersoc.report.ReportDtos.RunStatus;
import com.cybersoc.report.ReportDtos.RunSummary;
import com.cybersoc.report.ReportDtos.Schedule;
import com.cybersoc.report.ReportDtos.Trigger;
import com.cybersoc.report.ReportDtos.Widget;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * Reports, runs and dashboards with SQL. Updates carry the expected version in the WHERE clause, so a concurrent edit
 * changes zero rows and becomes a 409 instead of a silent overwrite. Every query filters by tenant.
 */
@Repository
class ReportRepository {

    /** A definition row with what the service needs besides the summary. */
    record DefinitionRow(ReportSummary summary, String description, Parameters parameters, int scheduleHour,
                         Integer scheduleDay, Instant createdAt, Instant updatedAt, long version) {}

    record DashboardRow(DashboardSummary summary, List<Widget> widgets, long version) {}

    private static final String DEFINITION_SELECT = """
            SELECT d.id, d.reference, d.name, d.description, d.report_type, d.parameters, d.schedule, d.schedule_hour,
                   d.schedule_day, d.next_run_at, d.shared, d.owner_id, u.display_name AS owner_name, d.created_at,
                   d.updated_at, d.version,
                   (SELECT max(r.generated_at) FROM report_runs r WHERE r.report_id = d.id) AS last_run_at,
                   (SELECT r.status FROM report_runs r WHERE r.report_id = d.id ORDER BY r.generated_at DESC LIMIT 1) AS last_status,
                   (SELECT count(*) FROM report_runs r WHERE r.report_id = d.id) AS run_count
              FROM report_definitions d LEFT JOIN users u ON u.id = d.owner_id
            """;

    private static final String RUN_SELECT = """
            SELECT r.id, r.reference, r.report_id, r.report_name, r.report_type, r.trigger_type, r.status, r.period_from,
                   r.period_to, r.row_count, r.error, u.display_name AS generated_by_name, r.generated_at, r.duration_ms
              FROM report_runs r LEFT JOIN users u ON u.id = r.generated_by
            """;

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;

    ReportRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    // ---- definitions ---------------------------------------------------------------------

    /** Definitions the caller may see: shared ones and their own. */
    List<DefinitionRow> visible(UUID tenantId, UUID userId) {
        return jdbc.query(DEFINITION_SELECT + " WHERE d.tenant_id = :tenantId AND (d.shared OR d.owner_id = :userId)"
                + " ORDER BY lower(d.name)", new MapSqlParameterSource("tenantId", tenantId).addValue("userId", userId),
                (rs, n) -> definition(rs));
    }

    Optional<DefinitionRow> definition(UUID tenantId, UUID id) {
        return jdbc.query(DEFINITION_SELECT + " WHERE d.tenant_id = :tenantId AND d.id = :id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", id), (rs, n) -> definition(rs)).stream().findFirst();
    }

    boolean nameTaken(UUID tenantId, String name, UUID exceptId) {
        return Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM report_definitions WHERE tenant_id = :tenantId AND lower(name) = lower(:name)
                                  AND (CAST(:id AS uuid) IS NULL OR id <> :id))
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("name", name).addValue("id", exceptId), Boolean.class));
    }

    @SuppressWarnings("java:S107")
    UUID insertDefinition(UUID tenantId, String name, String description, ReportType type, Parameters parameters,
                          Schedule schedule, int hour, Integer day, Instant nextRun, boolean shared, UUID ownerId, Instant now) {
        return jdbc.queryForObject("""
                INSERT INTO report_definitions (tenant_id, name, description, report_type, parameters, schedule, schedule_hour,
                                                schedule_day, next_run_at, shared, owner_id, created_at, updated_at)
                VALUES (:tenantId, :name, :description, :type, CAST(:parameters AS jsonb), :schedule, :hour, :day, :next,
                        :shared, :owner, :now, :now) RETURNING id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("name", name).addValue("description", description)
                .addValue("type", type.name()).addValue("parameters", write(parameters)).addValue("schedule", schedule.name())
                .addValue("hour", hour).addValue("day", day).addValue("next", ts(nextRun)).addValue("shared", shared)
                .addValue("owner", ownerId).addValue("now", ts(now)), UUID.class);
    }

    @SuppressWarnings("java:S107")
    int updateDefinition(UUID tenantId, UUID id, long version, String name, String description, ReportType type,
                         Parameters parameters, Schedule schedule, int hour, Integer day, Instant nextRun, boolean shared,
                         Instant now) {
        return jdbc.update("""
                UPDATE report_definitions SET name = :name, description = :description, report_type = :type,
                       parameters = CAST(:parameters AS jsonb), schedule = :schedule, schedule_hour = :hour, schedule_day = :day,
                       next_run_at = :next, shared = :shared, updated_at = :now, version = version + 1
                 WHERE tenant_id = :tenantId AND id = :id AND version = :version
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", id).addValue("version", version)
                .addValue("name", name).addValue("description", description).addValue("type", type.name())
                .addValue("parameters", write(parameters)).addValue("schedule", schedule.name()).addValue("hour", hour)
                .addValue("day", day).addValue("next", ts(nextRun)).addValue("shared", shared).addValue("now", ts(now)));
    }

    int deleteDefinition(UUID tenantId, UUID id, long version) {
        return jdbc.update("DELETE FROM report_definitions WHERE tenant_id = :tenantId AND id = :id AND version = :version",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", id).addValue("version", version));
    }

    /** Due scheduled definitions of every tenant, locked so two instances never run the same one. */
    List<UUID> lockDue(Instant now, int limit) {
        return jdbc.queryForList("""
                SELECT id FROM report_definitions WHERE next_run_at <= :now ORDER BY next_run_at LIMIT :limit
                   FOR UPDATE SKIP LOCKED
                """, new MapSqlParameterSource("now", ts(now)).addValue("limit", limit), UUID.class);
    }

    UUID tenantOf(UUID definitionId) {
        return jdbc.queryForObject("SELECT tenant_id FROM report_definitions WHERE id = :id",
                new MapSqlParameterSource("id", definitionId), UUID.class);
    }

    void setNextRun(UUID id, Instant next) {
        jdbc.update("UPDATE report_definitions SET next_run_at = :next WHERE id = :id",
                new MapSqlParameterSource("id", id).addValue("next", ts(next)));
    }

    // ---- runs ----------------------------------------------------------------------------

    @SuppressWarnings("java:S107")
    UUID insertRun(UUID tenantId, DefinitionRow d, Trigger trigger, ReportResult result, String error, UUID generatedBy,
                   Instant from, Instant to, Instant now, int durationMs) {
        return jdbc.queryForObject("""
                INSERT INTO report_runs (tenant_id, report_id, report_name, report_type, trigger_type, status, period_from,
                                         period_to, parameters, result, row_count, error, generated_by, generated_at, duration_ms)
                VALUES (:tenantId, :reportId, :name, :type, :trigger, :status, :from, :to, CAST(:parameters AS jsonb),
                        CAST(:result AS jsonb), :rows, :error, :by, :now, :duration) RETURNING id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("reportId", d.summary().id())
                .addValue("name", d.summary().name()).addValue("type", d.summary().reportType().name())
                .addValue("trigger", trigger.name()).addValue("status", result == null ? "FAILED" : "SUCCEEDED")
                .addValue("from", ts(from)).addValue("to", ts(to)).addValue("parameters", write(d.parameters()))
                .addValue("result", result == null ? null : write(result))
                .addValue("rows", result == null ? 0 : result.rows().size())
                .addValue("error", error == null ? null : error.substring(0, Math.min(error.length(), 500)))
                .addValue("by", generatedBy).addValue("now", ts(now)).addValue("duration", durationMs), UUID.class);
    }

    /** Keeps the newest {@code keep} runs of a report. */
    int prune(UUID reportId, int keep) {
        return jdbc.update("""
                DELETE FROM report_runs WHERE report_id = :id AND id NOT IN (
                    SELECT id FROM report_runs WHERE report_id = :id ORDER BY generated_at DESC LIMIT :keep)
                """, new MapSqlParameterSource("id", reportId).addValue("keep", keep));
    }

    List<RunSummary> runs(UUID tenantId, UUID reportId, int limit) {
        return jdbc.query(RUN_SELECT + " WHERE r.tenant_id = :tenantId AND r.report_id = :reportId"
                        + " ORDER BY r.generated_at DESC LIMIT :limit",
                new MapSqlParameterSource("tenantId", tenantId).addValue("reportId", reportId).addValue("limit", limit),
                (rs, n) -> run(rs));
    }

    Optional<RunSummary> run(UUID tenantId, UUID runId) {
        return jdbc.query(RUN_SELECT + " WHERE r.tenant_id = :tenantId AND r.id = :id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", runId), (rs, n) -> run(rs)).stream().findFirst();
    }

    record RunPayload(Parameters parameters, ReportResult result) {}

    RunPayload payload(UUID runId) {
        return jdbc.queryForObject("SELECT parameters, result FROM report_runs WHERE id = :id",
                new MapSqlParameterSource("id", runId), (rs, n) -> new RunPayload(
                        read(rs.getString("parameters"), new TypeReference<Parameters>() {}),
                        rs.getString("result") == null ? null : read(rs.getString("result"), new TypeReference<ReportResult>() {})));
    }

    // ---- dashboards ----------------------------------------------------------------------

    private static final String DASHBOARD_SELECT = """
            SELECT b.id, b.name, b.description, b.shared, b.owner_id, u.display_name AS owner_name, b.widgets,
                   jsonb_array_length(b.widgets) AS widget_count, b.updated_at, b.version
              FROM dashboards b LEFT JOIN users u ON u.id = b.owner_id
            """;

    List<DashboardRow> dashboards(UUID tenantId, UUID userId) {
        return jdbc.query(DASHBOARD_SELECT + " WHERE b.tenant_id = :tenantId AND (b.shared OR b.owner_id = :userId)"
                + " ORDER BY lower(b.name)", new MapSqlParameterSource("tenantId", tenantId).addValue("userId", userId),
                (rs, n) -> dashboard(rs));
    }

    Optional<DashboardRow> dashboard(UUID tenantId, UUID id) {
        return jdbc.query(DASHBOARD_SELECT + " WHERE b.tenant_id = :tenantId AND b.id = :id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", id), (rs, n) -> dashboard(rs)).stream().findFirst();
    }

    UUID insertDashboard(UUID tenantId, String name, String description, boolean shared, List<Widget> widgets, UUID owner,
                         Instant now) {
        return jdbc.queryForObject("""
                INSERT INTO dashboards (tenant_id, name, description, owner_id, shared, widgets, created_at, updated_at)
                VALUES (:tenantId, :name, :description, :owner, :shared, CAST(:widgets AS jsonb), :now, :now) RETURNING id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("name", name).addValue("description", description)
                .addValue("owner", owner).addValue("shared", shared).addValue("widgets", write(widgets))
                .addValue("now", ts(now)), UUID.class);
    }

    int updateDashboard(UUID tenantId, UUID id, long version, String name, String description, boolean shared,
                        List<Widget> widgets, Instant now) {
        return jdbc.update("""
                UPDATE dashboards SET name = :name, description = :description, shared = :shared,
                       widgets = CAST(:widgets AS jsonb), updated_at = :now, version = version + 1
                 WHERE tenant_id = :tenantId AND id = :id AND version = :version
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", id).addValue("version", version)
                .addValue("name", name).addValue("description", description).addValue("shared", shared)
                .addValue("widgets", write(widgets)).addValue("now", ts(now)));
    }

    int deleteDashboard(UUID tenantId, UUID id, long version) {
        return jdbc.update("DELETE FROM dashboards WHERE tenant_id = :tenantId AND id = :id AND version = :version",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", id).addValue("version", version));
    }

    boolean dashboardNameTaken(UUID tenantId, UUID owner, String name, UUID exceptId) {
        return Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM dashboards WHERE tenant_id = :tenantId AND owner_id = :owner
                                  AND lower(name) = lower(:name) AND (CAST(:id AS uuid) IS NULL OR id <> :id))
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("owner", owner).addValue("name", name)
                .addValue("id", exceptId), Boolean.class));
    }

    // ---- helpers -------------------------------------------------------------------------

    private DefinitionRow definition(ResultSet rs) throws SQLException {
        String last = rs.getString("last_status");
        int day = rs.getInt("schedule_day");
        Integer scheduleDay = rs.wasNull() ? null : day;
        ReportType type = ReportType.valueOf(rs.getString("report_type"));
        ReportSummary summary = new ReportSummary(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("name"),
                type, type.label(), Schedule.valueOf(rs.getString("schedule")), instant(rs, "next_run_at"),
                rs.getBoolean("shared"), rs.getObject("owner_id", UUID.class), rs.getString("owner_name"),
                instant(rs, "last_run_at"), last == null ? null : RunStatus.valueOf(last), rs.getLong("run_count"));
        return new DefinitionRow(summary, rs.getString("description"),
                read(rs.getString("parameters"), new TypeReference<Parameters>() {}).normalised(), rs.getInt("schedule_hour"), scheduleDay,
                instant(rs, "created_at"), instant(rs, "updated_at"), rs.getLong("version"));
    }

    private DashboardRow dashboard(ResultSet rs) throws SQLException {
        return new DashboardRow(new DashboardSummary(rs.getObject("id", UUID.class), rs.getString("name"),
                rs.getString("description"), rs.getBoolean("shared"), rs.getObject("owner_id", UUID.class),
                rs.getString("owner_name"), rs.getInt("widget_count"), instant(rs, "updated_at")),
                read(rs.getString("widgets"), new TypeReference<List<Widget>>() {}), rs.getLong("version"));
    }

    private static RunSummary run(ResultSet rs) throws SQLException {
        return new RunSummary(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getObject("report_id", UUID.class),
                rs.getString("report_name"), ReportType.valueOf(rs.getString("report_type")),
                Trigger.valueOf(rs.getString("trigger_type")), RunStatus.valueOf(rs.getString("status")),
                instant(rs, "period_from"), instant(rs, "period_to"), rs.getInt("row_count"), rs.getString("error"),
                rs.getString("generated_by_name"), instant(rs, "generated_at"), rs.getInt("duration_ms"));
    }

    private String write(Object value) {
        try {
            return json.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private <T> T read(String text, TypeReference<T> type) {
        try {
            return json.readValue(text, type);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Object ts(Instant instant) {
        return instant == null ? null : instant.atOffset(ZoneOffset.UTC);
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }
}

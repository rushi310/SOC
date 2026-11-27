package com.cybersoc.telemetry;

import com.cybersoc.telemetry.TelemetryDtos.AlertGroup;
import com.cybersoc.telemetry.TelemetryDtos.EventRow;
import com.cybersoc.telemetry.TelemetryDtos.GroupRow;
import com.cybersoc.telemetry.query.SqlCompiler;
import com.cybersoc.telemetry.query.SqlCompiler.CompiledFilter;
import com.cybersoc.telemetry.query.TelemetryField;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * SQL over {@code telemetry_events}. Every statement is bounded by tenant and time range; the filter fragment comes
 * from {@link SqlCompiler} (trusted SQL + named parameters), never from raw input.
 */
@Repository
class TelemetryRepository {

    private static final String COLUMNS = """
            id, occurred_at, event_type, sensor, action, host_name, user_name, host(source_ip) AS source_ip,
            host(destination_ip) AS destination_ip, destination_port, protocol, bytes_out, process_name, command_line,
            parent_process, file_path, file_hash, dns_query, auth_outcome, auth_method, simulated
            """;

    private final NamedParameterJdbcTemplate jdbc;

    TelemetryRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Caps the statements of the current transaction, so one expensive query cannot hold a connection. */
    void limitStatementTime(int milliseconds) {
        jdbc.getJdbcTemplate().execute("SET LOCAL statement_timeout = " + Math.max(100, milliseconds));
    }

    List<EventRow> events(UUID tenantId, CompiledFilter filter, TimeWindow window, int limit) {
        return jdbc.query("SELECT " + COLUMNS + " FROM telemetry_events WHERE " + scope(filter)
                        + " ORDER BY occurred_at DESC, id LIMIT :limit",
                params(tenantId, filter, window).addValue("limit", limit), (rs, i) -> event(rs));
    }

    long count(UUID tenantId, CompiledFilter filter, TimeWindow window) {
        Long count = jdbc.queryForObject("SELECT count(*) FROM telemetry_events WHERE " + scope(filter),
                params(tenantId, filter, window), Long.class);
        return count == null ? 0 : count;
    }

    List<GroupRow> groups(UUID tenantId, CompiledFilter filter, List<TelemetryField> groupBy, TimeWindow window,
                          int limit) {
        String columns = SqlCompiler.groupColumns(groupBy);
        return jdbc.query("SELECT " + aliased(groupBy) + ", count(*) AS n, min(occurred_at) AS first_seen,"
                        + " max(occurred_at) AS last_seen FROM telemetry_events WHERE " + scope(filter)
                        + " GROUP BY " + columns + " ORDER BY n DESC, first_seen LIMIT :limit",
                params(tenantId, filter, window).addValue("limit", limit),
                (rs, i) -> new GroupRow(keys(rs, groupBy), rs.getLong("n"), instant(rs, "first_seen"),
                        instant(rs, "last_seen")));
    }

    /**
     * Groups whose matching events reach {@code threshold} within one window of {@code windowMinutes}. Windows are
     * fixed buckets aligned on {@code window.from()} (date_bin), so a backtest and the live engine count alike.
     */
    List<AlertGroup> alertGroups(UUID tenantId, CompiledFilter filter, List<TelemetryField> groupBy, TimeWindow window,
                                 int windowMinutes, int threshold, int limit) {
        String bucket = "date_bin(CAST(:bucket AS interval), occurred_at, :from)";
        String groupColumns = groupBy.isEmpty() ? "" : SqlCompiler.groupColumns(groupBy) + ", ";
        String select = groupBy.isEmpty() ? "" : aliased(groupBy) + ", ";
        return jdbc.query("SELECT " + select + bucket + " AS window_start, count(*) AS n,"
                        + " min(occurred_at) AS first_seen, max(occurred_at) AS last_seen"
                        + " FROM telemetry_events WHERE " + scope(filter)
                        + " GROUP BY " + groupColumns + "window_start HAVING count(*) >= :threshold"
                        + " ORDER BY window_start, n DESC LIMIT :limit",
                params(tenantId, filter, window).addValue("bucket", windowMinutes + " minutes")
                        .addValue("threshold", threshold).addValue("limit", limit),
                (rs, i) -> new AlertGroup(keys(rs, groupBy), instant(rs, "window_start"), rs.getLong("n"),
                        instant(rs, "first_seen"), instant(rs, "last_seen")));
    }

    /** Batch insert of mapped events; every row is marked simulated (the V7 CHECK requires it). */
    int store(UUID tenantId, List<TelemetryDtos.NewEvent> events) {
        MapSqlParameterSource[] batch = events.stream().map(e -> new MapSqlParameterSource()
                .addValue("tenantId", tenantId).addValue("occurredAt", e.occurredAt().atOffset(ZoneOffset.UTC))
                .addValue("type", e.eventType()).addValue("sensor", e.sensor()).addValue("action", e.action())
                .addValue("host", e.hostName()).addValue("user", e.userName()).addValue("sourceIp", e.sourceIp())
                .addValue("destinationIp", e.destinationIp()).addValue("port", e.destinationPort())
                .addValue("protocol", e.protocol()).addValue("bytes", e.bytesOut()).addValue("process", e.processName())
                .addValue("commandLine", e.commandLine()).addValue("parent", e.parentProcess())
                .addValue("filePath", e.filePath()).addValue("fileHash", e.fileHash()).addValue("dnsQuery", e.dnsQuery())
                .addValue("authOutcome", e.authOutcome()).addValue("authMethod", e.authMethod()))
                .toArray(MapSqlParameterSource[]::new);
        jdbc.batchUpdate("""
                INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, action, host_name, user_name,
                                              source_ip, destination_ip, destination_port, protocol, bytes_out,
                                              process_name, command_line, parent_process, file_path, file_hash,
                                              dns_query, auth_outcome, auth_method, simulated)
                VALUES (:tenantId, :occurredAt, :type, :sensor, :action, :host, :user, CAST(:sourceIp AS inet),
                        CAST(:destinationIp AS inet), :port, :protocol, :bytes, :process, :commandLine, :parent,
                        :filePath, :fileHash, :dnsQuery, :authOutcome, :authMethod, TRUE)
                """, batch);
        return batch.length;
    }

    /** Deletes a tenant's events older than {@code cutoff} (retention). */
    int purge(UUID tenantId, Instant cutoff) {
        return jdbc.update("DELETE FROM telemetry_events WHERE tenant_id = :tenantId AND occurred_at < :cutoff",
                new MapSqlParameterSource("tenantId", tenantId).addValue("cutoff", cutoff.atOffset(ZoneOffset.UTC)));
    }

    Optional<EventRow> event(UUID tenantId, UUID eventId) {
        return jdbc.query("SELECT " + COLUMNS + " FROM telemetry_events WHERE tenant_id = :tenantId AND id = :id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", eventId),
                (rs, i) -> event(rs)).stream().findFirst();
    }

    /** Event counts per type since {@code since}. */
    Map<String, Long> volumeByType(UUID tenantId, Instant since) {
        Map<String, Long> volume = new LinkedHashMap<>();
        jdbc.query("""
                SELECT event_type, count(*) AS n FROM telemetry_events
                 WHERE tenant_id = :tenantId AND occurred_at >= :since GROUP BY event_type ORDER BY n DESC
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("since", since.atOffset(ZoneOffset.UTC)),
                rs -> {
                    volume.put(rs.getString("event_type"), rs.getLong("n"));
                });
        return volume;
    }

    /** Event counts per UTC day since {@code since}. */
    Map<LocalDate, Long> dailyVolume(UUID tenantId, Instant since) {
        Map<LocalDate, Long> volume = new LinkedHashMap<>();
        jdbc.query("""
                SELECT (occurred_at AT TIME ZONE 'UTC')::date AS day, count(*) AS n FROM telemetry_events
                 WHERE tenant_id = :tenantId AND occurred_at >= :since GROUP BY day ORDER BY day
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("since", since.atOffset(ZoneOffset.UTC)),
                rs -> {
                    volume.put(rs.getDate("day").toLocalDate(), rs.getLong("n"));
                });
        return volume;
    }

    // ---- helpers ---------------------------------------------------------------------

    private static String scope(CompiledFilter filter) {
        return "tenant_id = :tenantId AND occurred_at >= :from AND occurred_at < :to AND " + filter.sql();
    }

    private static MapSqlParameterSource params(UUID tenantId, CompiledFilter filter, TimeWindow window) {
        return new MapSqlParameterSource(filter.parameters())
                .addValue("tenantId", tenantId)
                .addValue("from", window.from().atOffset(ZoneOffset.UTC))
                .addValue("to", window.to().atOffset(ZoneOffset.UTC));
    }

    private static String aliased(List<TelemetryField> groupBy) {
        StringBuilder sql = new StringBuilder();
        for (int i = 0; i < groupBy.size(); i++) {
            sql.append(i == 0 ? "" : ", ").append(groupBy.get(i).selectExpression()).append(" AS g").append(i);
        }
        return sql.toString();
    }

    private static Map<String, String> keys(ResultSet rs, List<TelemetryField> groupBy) throws SQLException {
        Map<String, String> keys = new LinkedHashMap<>();
        for (int i = 0; i < groupBy.size(); i++) {
            keys.put(groupBy.get(i).fieldName(), rs.getString("g" + i));
        }
        return keys;
    }

    private static EventRow event(ResultSet rs) throws SQLException {
        return new EventRow(rs.getObject("id", UUID.class), instant(rs, "occurred_at"), rs.getString("event_type"),
                rs.getString("sensor"), rs.getString("action"), rs.getString("host_name"), rs.getString("user_name"),
                rs.getString("source_ip"), rs.getString("destination_ip"),
                (Integer) rs.getObject("destination_port"), rs.getString("protocol"),
                rs.getObject("bytes_out") == null ? null : rs.getLong("bytes_out"), rs.getString("process_name"),
                rs.getString("command_line"), rs.getString("parent_process"), rs.getString("file_path"),
                rs.getString("file_hash"), rs.getString("dns_query"), rs.getString("auth_outcome"),
                rs.getString("auth_method"), rs.getBoolean("simulated"));
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }
}

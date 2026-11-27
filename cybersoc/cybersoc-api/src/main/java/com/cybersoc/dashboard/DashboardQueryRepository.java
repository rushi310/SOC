package com.cybersoc.dashboard;

import com.cybersoc.dashboard.DashboardDtos.AnalystWorkload;
import com.cybersoc.dashboard.DashboardDtos.IntegrationHealth;
import com.cybersoc.dashboard.DashboardDtos.LiveAlert;
import com.cybersoc.dashboard.DashboardDtos.RecentIncident;
import com.cybersoc.dashboard.DashboardDtos.SeverityCount;
import com.cybersoc.dashboard.DashboardDtos.TrendPoint;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * Read-only aggregate queries behind the dashboard.
 *
 * <p>Plain SQL through NamedParameterJdbcTemplate rather than JPA: these are reporting queries
 * (FILTER aggregates, generate_series zero-filling) that SQL expresses directly. All values are bound
 * parameters (no string concatenation), and EVERY query filters by {@code tenant_id}.
 */
@Repository
public class DashboardQueryRepository {

    /** Counts of alerts in a period and in the period before it. */
    public record PeriodCounts(long current, long previous, long criticalCurrent, long criticalPrevious) {}

    /** Aggregate time-to-detect / time-to-resolve metrics over a window. */
    public record ResponseMetrics(Double mttdMinutes, Double mttrMinutes, Double slaCompliancePercent) {}

    private final NamedParameterJdbcTemplate jdbc;

    public DashboardQueryRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public PeriodCounts alertCounts(UUID tenantId, Instant previousStart, Instant currentStart, Instant end) {
        String sql = """
                SELECT count(*) FILTER (WHERE detected_at >= :currentStart)                         AS cur,
                       count(*) FILTER (WHERE detected_at <  :currentStart)                         AS prev,
                       count(*) FILTER (WHERE detected_at >= :currentStart AND severity = 'CRITICAL') AS crit_cur,
                       count(*) FILTER (WHERE detected_at <  :currentStart AND severity = 'CRITICAL') AS crit_prev
                  FROM alerts
                 WHERE tenant_id = :tenantId AND detected_at >= :previousStart AND detected_at < :end
                """;
        MapSqlParameterSource params = tenant(tenantId)
                .addValue("previousStart", ts(previousStart))
                .addValue("currentStart", ts(currentStart))
                .addValue("end", ts(end));
        return jdbc.queryForObject(sql, params, (rs, i) -> new PeriodCounts(
                rs.getLong("cur"), rs.getLong("prev"), rs.getLong("crit_cur"), rs.getLong("crit_prev")));
    }

    public long openIncidents(UUID tenantId) {
        return count("SELECT count(*) FROM incidents WHERE tenant_id = :tenantId AND status <> 'CLOSED'", tenant(tenantId));
    }

    public long incidentsCreatedSince(UUID tenantId, Instant since) {
        return count("SELECT count(*) FROM incidents WHERE tenant_id = :tenantId AND created_at >= :since",
                tenant(tenantId).addValue("since", ts(since)));
    }

    public long activeAssets(UUID tenantId) {
        return count("SELECT count(*) FROM assets WHERE tenant_id = :tenantId AND status = 'ACTIVE'", tenant(tenantId));
    }

    public ResponseMetrics responseMetrics(UUID tenantId, Instant since) {
        MapSqlParameterSource params = tenant(tenantId).addValue("since", ts(since));
        Double mttd = jdbc.queryForObject("""
                SELECT round(avg(extract(epoch FROM detected_at - occurred_at)) / 60.0, 1)
                  FROM alerts
                 WHERE tenant_id = :tenantId AND detected_at >= :since AND occurred_at IS NOT NULL
                """, params, Double.class);
        Double mttr = jdbc.queryForObject("""
                SELECT round(avg(extract(epoch FROM resolved_at - created_at)) / 60.0, 1)
                  FROM incidents
                 WHERE tenant_id = :tenantId AND resolved_at >= :since
                """, params, Double.class);
        Double sla = jdbc.queryForObject("""
                SELECT round(100.0 * count(*) FILTER (WHERE resolved_at <= sla_due_at) / nullif(count(*), 0), 1)
                  FROM incidents
                 WHERE tenant_id = :tenantId AND resolved_at >= :since AND sla_due_at IS NOT NULL
                """, params, Double.class);
        return new ResponseMetrics(mttd, mttr, sla);
    }

    /** One row per UTC day from {@code firstDay} to {@code lastDay}, including days with no alerts. */
    public List<TrendPoint> dailyAlertTrend(UUID tenantId, Instant firstDay, Instant lastDay) {
        String sql = """
                SELECT (d AT TIME ZONE 'UTC')::date                         AS day,
                       count(a.id)                                           AS total,
                       count(a.id) FILTER (WHERE a.severity = 'CRITICAL')    AS critical
                  FROM generate_series(CAST(:firstDay AS timestamptz), CAST(:lastDay AS timestamptz), interval '1 day') AS d
                  LEFT JOIN alerts a
                         ON a.tenant_id = :tenantId
                        AND a.detected_at >= d
                        AND a.detected_at <  d + interval '1 day'
                 GROUP BY d
                 ORDER BY d
                """;
        MapSqlParameterSource params = tenant(tenantId)
                .addValue("firstDay", ts(firstDay))
                .addValue("lastDay", ts(lastDay));
        return jdbc.query(sql, params, (rs, i) -> new TrendPoint(
                rs.getObject("day", LocalDate.class), rs.getLong("total"), rs.getLong("critical")));
    }

    /** Always four rows, CRITICAL → LOW, zero-filled. */
    public List<SeverityCount> severityDistribution(UUID tenantId, Instant since) {
        String sql = """
                SELECT s.severity, count(a.id) AS cnt
                  FROM unnest(ARRAY['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']) WITH ORDINALITY AS s (severity, ord)
                  LEFT JOIN alerts a
                         ON a.tenant_id = :tenantId AND a.severity = s.severity AND a.detected_at >= :since
                 GROUP BY s.severity, s.ord
                 ORDER BY s.ord
                """;
        return jdbc.query(sql, tenant(tenantId).addValue("since", ts(since)),
                (rs, i) -> new SeverityCount(rs.getString("severity"), rs.getLong("cnt")));
    }

    /** Active users who can be assigned alerts, busiest first. */
    public List<AnalystWorkload> analystWorkload(UUID tenantId, int limit) {
        // Wrapped in a subquery: PostgreSQL cannot use output aliases inside an ORDER BY expression.
        String sql = """
                SELECT * FROM (
                    SELECT u.id, u.display_name,
                           (SELECT count(*) FROM alerts a
                             WHERE a.tenant_id = u.tenant_id AND a.assignee_id = u.id AND a.status <> 'CLOSED') AS open_alerts,
                           (SELECT count(*) FROM incidents i
                             WHERE i.tenant_id = u.tenant_id AND i.assignee_id = u.id AND i.status <> 'CLOSED') AS open_incidents
                      FROM users u
                     WHERE u.tenant_id = :tenantId
                       AND u.status = 'ACTIVE'
                       AND EXISTS (SELECT 1
                                     FROM user_roles ur
                                     JOIN role_permissions rp ON rp.role_id = ur.role_id
                                     JOIN permissions p       ON p.id = rp.permission_id
                                    WHERE ur.user_id = u.id AND p.code = 'alerts.assign')
                ) w
                 ORDER BY w.open_alerts + w.open_incidents DESC, w.display_name
                 LIMIT :limit
                """;
        return jdbc.query(sql, tenant(tenantId).addValue("limit", limit), (rs, i) -> new AnalystWorkload(
                rs.getObject("id", UUID.class), rs.getString("display_name"),
                rs.getLong("open_alerts"), rs.getLong("open_incidents")));
    }

    public List<IntegrationHealth> integrationHealth(UUID tenantId, Instant since) {
        String sql = """
                SELECT i.id, i.name, i.category, i.vendor, i.status, i.simulated, i.last_event_at,
                       (SELECT count(*) FROM alerts a WHERE a.integration_id = i.id AND a.detected_at >= :since) AS alerts_24h
                  FROM integrations i
                 WHERE i.tenant_id = :tenantId
                 ORDER BY i.name
                """;
        return jdbc.query(sql, tenant(tenantId).addValue("since", ts(since)), (rs, i) -> new IntegrationHealth(
                rs.getObject("id", UUID.class), rs.getString("name"), rs.getString("category"),
                rs.getString("vendor"), rs.getString("status"), rs.getBoolean("simulated"),
                instant(rs, "last_event_at"), rs.getLong("alerts_24h")));
    }

    public List<RecentIncident> recentIncidents(UUID tenantId, int limit) {
        String sql = """
                SELECT i.id, i.reference, i.title, i.severity, i.status, u.display_name AS assignee, i.created_at
                  FROM incidents i
                  LEFT JOIN users u ON u.id = i.assignee_id
                 WHERE i.tenant_id = :tenantId
                 ORDER BY i.created_at DESC
                 LIMIT :limit
                """;
        return jdbc.query(sql, tenant(tenantId).addValue("limit", limit), (rs, i) -> new RecentIncident(
                rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("title"),
                rs.getString("severity"), rs.getString("status"), rs.getString("assignee"),
                instant(rs, "created_at")));
    }

    /** Newest first. With {@code since}, only alerts detected strictly after it (polling cursor). */
    public List<LiveAlert> liveAlerts(UUID tenantId, Instant since, int limit) {
        String sql = """
                SELECT id, reference, title, severity, source,
                       host(source_ip) AS source_ip, host(destination_ip) AS destination_ip, detected_at
                  FROM alerts
                 WHERE tenant_id = :tenantId
                """
                + (since == null ? "" : " AND detected_at > :since ")
                + " ORDER BY detected_at DESC LIMIT :limit";
        MapSqlParameterSource params = tenant(tenantId).addValue("limit", limit);
        if (since != null) {
            params.addValue("since", ts(since));
        }
        return jdbc.query(sql, params, (rs, i) -> new LiveAlert(
                rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("title"),
                rs.getString("severity"), rs.getString("source"), rs.getString("source_ip"),
                rs.getString("destination_ip"), instant(rs, "detected_at")));
    }

    // ---- helpers -------------------------------------------------------------------------------

    private long count(String sql, MapSqlParameterSource params) {
        Long value = jdbc.queryForObject(sql, params, Long.class);
        return value == null ? 0 : value;
    }

    private static MapSqlParameterSource tenant(UUID tenantId) {
        return new MapSqlParameterSource("tenantId", tenantId);
    }

    private static OffsetDateTime ts(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        OffsetDateTime value = rs.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }
}

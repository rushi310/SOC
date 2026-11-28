package com.cybersoc.report;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.report.ReportDtos.Metric;
import com.cybersoc.report.ReportDtos.Parameters;
import com.cybersoc.report.ReportDtos.Point;
import com.cybersoc.report.ReportDtos.ReportResult;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Computes report results: one aggregate SQL read model per {@link ReportType}, always filtered by tenant and period,
 * with bound parameters only. Results are plain strings so a snapshot renders and exports the same way forever.
 * It never checks permissions: callers do (manual, scheduled and dashboard paths alike).
 */
@Component
public class ReportEngine {

    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);

    private final NamedParameterJdbcTemplate jdbc;

    public ReportEngine(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public ReportResult generate(UUID tenantId, ReportType type, Parameters raw, Instant now) {
        Parameters p = raw == null ? new Parameters(null, null, null).normalised() : raw.normalised();
        Instant from = now.minus(Duration.ofDays(p.periodDays()));
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId).addValue("from", ts(from))
                .addValue("to", ts(now)).addValue("limit", p.limit());
        boolean severities = type.severityFilter() && !p.severities().isEmpty();
        if (severities) {
            params.addValue("severities", p.severities().stream().map(Enum::name).toList());
        }
        String title = type.label() + " · last " + p.periodDays() + " day" + (p.periodDays() == 1 ? "" : "s")
                + (severities ? " · " + String.join(", ", p.severities().stream().map(s -> s.name().toLowerCase()).toList()) : "");
        return switch (type) {
            case ALERT_SUMMARY -> alerts(title, from, now, params, severities);
            case INCIDENT_SUMMARY -> incidents(title, from, now, params, severities);
            case EXPOSURE_SUMMARY -> exposures(title, from, now, params, severities);
            case ASSET_INVENTORY -> assets(title, from, now, params);
            case SOC_PERFORMANCE -> performance(title, from, now, params);
            case AUDIT_ACTIVITY -> audit(title, from, now, params);
        };
    }

    private ReportResult alerts(String title, Instant from, Instant to, MapSqlParameterSource params, boolean severities) {
        String where = " WHERE tenant_id = :tenantId AND detected_at >= :from AND detected_at < :to"
                + (severities ? " AND severity IN (:severities)" : "");
        Map<String, Object> m = jdbc.queryForMap("""
                SELECT count(*) AS total, count(*) FILTER (WHERE status <> 'CLOSED') AS open,
                       count(*) FILTER (WHERE status = 'CLOSED') AS closed,
                       count(*) FILTER (WHERE status = 'ESCALATED') AS escalated,
                       count(*) FILTER (WHERE disposition = 'TRUE_POSITIVE') AS true_positive,
                       count(*) FILTER (WHERE disposition = 'FALSE_POSITIVE') AS false_positive
                  FROM alerts""" + where, params);
        List<Metric> metrics = List.of(metric("Alerts", m, "total"), metric("Open", m, "open"), metric("Closed", m, "closed"),
                metric("Escalated", m, "escalated"), metric("True positives", m, "true_positive"),
                metric("False positives", m, "false_positive"));
        List<Point> series = severitySeries("SELECT severity, count(*) AS n FROM alerts" + where + " GROUP BY severity", params);
        List<List<String>> rows = jdbc.query("""
                SELECT source, count(*) AS total, count(*) FILTER (WHERE severity = 'CRITICAL') AS critical,
                       count(*) FILTER (WHERE severity = 'HIGH') AS high, count(*) FILTER (WHERE status <> 'CLOSED') AS open,
                       count(*) FILTER (WHERE disposition = 'TRUE_POSITIVE') AS tp
                  FROM alerts""" + where + " GROUP BY source ORDER BY total DESC, source LIMIT :limit", params,
                (rs, n) -> List.of(rs.getString("source"), str(rs, "total"), str(rs, "critical"), str(rs, "high"),
                        str(rs, "open"), str(rs, "tp")));
        return new ReportResult(title, from, to, metrics, "Alerts by severity", series,
                List.of("Source", "Alerts", "Critical", "High", "Open", "True positives"), rows);
    }

    private ReportResult incidents(String title, Instant from, Instant to, MapSqlParameterSource params, boolean severities) {
        String where = " WHERE tenant_id = :tenantId AND created_at >= :from AND created_at < :to"
                + (severities ? " AND severity IN (:severities)" : "");
        Map<String, Object> m = jdbc.queryForMap("""
                SELECT count(*) AS total, count(*) FILTER (WHERE status <> 'CLOSED') AS open,
                       count(*) FILTER (WHERE status = 'CLOSED') AS closed,
                       avg(EXTRACT(EPOCH FROM (resolved_at - created_at)) / 3600.0) FILTER (WHERE resolved_at IS NOT NULL) AS mttr,
                       count(*) FILTER (WHERE severity = 'CRITICAL') AS critical
                  FROM incidents""" + where, params);
        List<Metric> metrics = List.of(metric("Incidents opened", m, "total"), metric("Still open", m, "open"),
                metric("Closed", m, "closed"), metric("Critical", m, "critical"),
                new Metric("Mean time to resolve", hours(m.get("mttr"))));
        List<Point> series = jdbc.query("SELECT category, count(*) AS n FROM incidents" + where
                + " GROUP BY category ORDER BY n DESC, category", params, (rs, n) -> new Point(rs.getString("category"), rs.getLong("n")));
        List<List<String>> rows = jdbc.query("SELECT reference, title, severity, status, category, created_at, resolved_at FROM incidents"
                + where + " ORDER BY created_at DESC LIMIT :limit", params, (rs, n) -> List.of(rs.getString("reference"),
                rs.getString("title"), rs.getString("severity"), rs.getString("status"), rs.getString("category"),
                date(rs, "created_at"), date(rs, "resolved_at")));
        return new ReportResult(title, from, to, metrics, "Incidents by category", series,
                List.of("Incident", "Title", "Severity", "Status", "Category", "Created (UTC)", "Resolved (UTC)"), rows);
    }

    private ReportResult exposures(String title, Instant from, Instant to, MapSqlParameterSource params, boolean severities) {
        String sev = severities ? " AND e.severity IN (:severities)" : "";
        Map<String, Object> m = jdbc.queryForMap("""
                SELECT count(*) FILTER (WHERE e.status IN ('OPEN', 'IN_REMEDIATION')) AS open,
                       count(*) FILTER (WHERE e.status IN ('OPEN', 'IN_REMEDIATION') AND e.due_at < :to) AS overdue,
                       count(*) FILTER (WHERE e.status = 'RISK_ACCEPTED') AS accepted,
                       count(*) FILTER (WHERE e.first_seen_at >= :from) AS found,
                       count(*) FILTER (WHERE e.status = 'REMEDIATED' AND e.resolved_at >= :from) AS remediated,
                       avg(EXTRACT(EPOCH FROM (e.resolved_at - e.first_seen_at)) / 86400.0)
                           FILTER (WHERE e.status = 'REMEDIATED' AND e.resolved_at >= :from) AS mttr
                  FROM exposures e WHERE e.tenant_id = :tenantId""" + sev, params);
        List<Metric> metrics = List.of(metric("Open", m, "open"), metric("Past due", m, "overdue"),
                metric("Risk accepted", m, "accepted"), metric("Found in period", m, "found"),
                metric("Remediated in period", m, "remediated"), new Metric("Mean time to remediate", days(m.get("mttr"))));
        List<Point> series = severitySeries("SELECT e.severity, count(*) AS n FROM exposures e WHERE e.tenant_id = :tenantId"
                + " AND e.status IN ('OPEN', 'IN_REMEDIATION')" + sev + " GROUP BY e.severity", params);
        List<List<String>> rows = jdbc.query("""
                SELECT a.reference, a.hostname, a.criticality, a.risk_score, count(*) AS open,
                       count(*) FILTER (WHERE e.due_at < :to) AS overdue
                  FROM exposures e JOIN assets a ON a.id = e.asset_id
                 WHERE e.tenant_id = :tenantId AND e.status IN ('OPEN', 'IN_REMEDIATION')""" + sev + """
                 GROUP BY a.id ORDER BY a.risk_score DESC, open DESC, a.hostname LIMIT :limit
                """, params, (rs, n) -> List.of(rs.getString("reference"), rs.getString("hostname"),
                rs.getString("criticality"), str(rs, "risk_score"), str(rs, "open"), str(rs, "overdue")));
        return new ReportResult(title, from, to, metrics, "Open exposures by severity", series,
                List.of("Asset", "Host", "Criticality", "Risk", "Open exposures", "Past due"), rows);
    }

    private ReportResult assets(String title, Instant from, Instant to, MapSqlParameterSource params) {
        Map<String, Object> m = jdbc.queryForMap("""
                SELECT count(*) FILTER (WHERE status = 'ACTIVE') AS active,
                       count(*) FILTER (WHERE status = 'ACTIVE' AND criticality = 'CRITICAL') AS critical,
                       count(*) FILTER (WHERE status = 'ACTIVE' AND internet_facing) AS internet,
                       count(*) FILTER (WHERE status = 'ACTIVE' AND owner_id IS NULL AND owner_team IS NULL) AS unowned,
                       count(*) FILTER (WHERE created_at >= :from) AS added,
                       count(*) FILTER (WHERE status = 'ACTIVE' AND (last_seen_at IS NULL OR last_seen_at < :from)) AS stale
                  FROM assets WHERE tenant_id = :tenantId
                """, params);
        List<Metric> metrics = List.of(metric("Active assets", m, "active"), metric("Critical", m, "critical"),
                metric("Internet-facing", m, "internet"), metric("Without an owner", m, "unowned"),
                metric("Added in period", m, "added"), metric("Not seen in period", m, "stale"));
        List<Point> series = jdbc.query("SELECT asset_type, count(*) AS n FROM assets WHERE tenant_id = :tenantId"
                + " AND status = 'ACTIVE' GROUP BY asset_type ORDER BY n DESC", params,
                (rs, n) -> new Point(rs.getString("asset_type"), rs.getLong("n")));
        List<List<String>> rows = jdbc.query("""
                SELECT a.reference, a.hostname, a.asset_type, a.criticality, a.environment, a.data_classification,
                       coalesce(u.display_name, a.owner_team, '') AS owner, a.risk_score
                  FROM assets a LEFT JOIN users u ON u.id = a.owner_id
                 WHERE a.tenant_id = :tenantId AND a.status = 'ACTIVE'
                 ORDER BY a.risk_score DESC, a.hostname LIMIT :limit
                """, params, (rs, n) -> List.of(rs.getString("reference"), rs.getString("hostname"), rs.getString("asset_type"),
                rs.getString("criticality"), rs.getString("environment"), rs.getString("data_classification"),
                rs.getString("owner"), str(rs, "risk_score")));
        return new ReportResult(title, from, to, metrics, "Active assets by type", series,
                List.of("Asset", "Host", "Type", "Criticality", "Environment", "Data", "Owner", "Risk"), rows);
    }

    private ReportResult performance(String title, Instant from, Instant to, MapSqlParameterSource params) {
        Map<String, Object> m = jdbc.queryForMap("""
                SELECT count(*) AS alerts,
                       avg(EXTRACT(EPOCH FROM (detected_at - occurred_at)) / 60.0) FILTER (WHERE occurred_at IS NOT NULL) AS mttd,
                       avg(EXTRACT(EPOCH FROM (closed_at - detected_at)) / 3600.0) FILTER (WHERE closed_at IS NOT NULL) AS mttr,
                       count(*) FILTER (WHERE status = 'CLOSED') AS closed
                  FROM alerts WHERE tenant_id = :tenantId AND detected_at >= :from AND detected_at < :to
                """, params);
        Map<String, Object> sla = jdbc.queryForMap("""
                SELECT count(*) FILTER (WHERE resolved_at IS NOT NULL AND sla_due_at IS NOT NULL) AS measured,
                       count(*) FILTER (WHERE resolved_at IS NOT NULL AND sla_due_at IS NOT NULL AND resolved_at <= sla_due_at) AS met
                  FROM incidents WHERE tenant_id = :tenantId AND created_at >= :from AND created_at < :to
                """, params);
        long measured = ((Number) sla.get("measured")).longValue();
        long met = ((Number) sla.get("met")).longValue();
        List<Metric> metrics = List.of(metric("Alerts", m, "alerts"), metric("Alerts closed", m, "closed"),
                new Metric("Mean time to detect", minutes(m.get("mttd"))), new Metric("Mean time to close an alert", hours(m.get("mttr"))),
                new Metric("Incident SLA met", measured == 0 ? "—" : Math.round(met * 100.0 / measured) + " %"));
        List<List<String>> rows = jdbc.query("""
                SELECT u.display_name,
                       count(*) FILTER (WHERE a.status <> 'CLOSED') AS open,
                       count(*) FILTER (WHERE a.status = 'CLOSED' AND a.closed_at >= :from) AS closed,
                       count(*) FILTER (WHERE a.status = 'ESCALATED') AS escalated
                  FROM alerts a JOIN users u ON u.id = a.assignee_id
                 WHERE a.tenant_id = :tenantId AND (a.status <> 'CLOSED' OR a.closed_at >= :from)
                 GROUP BY u.display_name ORDER BY closed DESC, open DESC, u.display_name LIMIT :limit
                """, params, (rs, n) -> List.of(rs.getString("display_name"), str(rs, "open"), str(rs, "closed"),
                str(rs, "escalated")));
        List<Point> series = rows.stream().limit(10).map(r -> new Point(r.get(0), Double.parseDouble(r.get(2)))).toList();
        return new ReportResult(title, from, to, metrics, "Alerts closed per analyst", series,
                List.of("Analyst", "Open assigned", "Closed in period", "Escalated"), rows);
    }

    private ReportResult audit(String title, Instant from, Instant to, MapSqlParameterSource params) {
        String where = " WHERE tenant_id = :tenantId AND created_at >= :from AND created_at < :to";
        Map<String, Object> m = jdbc.queryForMap("""
                SELECT count(*) AS total, count(*) FILTER (WHERE outcome = 'FAILURE') AS failures,
                       count(DISTINCT actor_email) AS actors, count(*) FILTER (WHERE action = 'AUTHZ_ACCESS_DENIED') AS denied,
                       count(*) FILTER (WHERE action = 'AUTH_LOGIN' AND outcome = 'FAILURE') AS failed_logins
                  FROM audit_logs""" + where, params);
        List<Metric> metrics = List.of(metric("Audited events", m, "total"), metric("Failures", m, "failures"),
                metric("Accounts", m, "actors"), metric("Access denied", m, "denied"), metric("Failed sign-ins", m, "failed_logins"));
        List<Point> series = jdbc.query("SELECT action, count(*) AS n FROM audit_logs" + where
                + " GROUP BY action ORDER BY n DESC, action LIMIT 10", params, (rs, n) -> new Point(rs.getString("action"), rs.getLong("n")));
        List<List<String>> rows = jdbc.query("""
                SELECT coalesce(actor_email, '(system)') AS actor, count(*) AS total,
                       count(*) FILTER (WHERE outcome = 'FAILURE') AS failures, max(created_at) AS last_at
                  FROM audit_logs""" + where + " GROUP BY 1 ORDER BY total DESC, 1 LIMIT :limit", params,
                (rs, n) -> List.of(rs.getString("actor"), str(rs, "total"), str(rs, "failures"), date(rs, "last_at")));
        return new ReportResult(title, from, to, metrics, "Top audited actions", series,
                List.of("Account", "Events", "Failures", "Last activity (UTC)"), rows);
    }

    // ---- helpers -------------------------------------------------------------------------

    private List<Point> severitySeries(String sql, MapSqlParameterSource params) {
        Map<String, Long> counts = new java.util.HashMap<>();
        jdbc.query(sql, params, rs -> {
            counts.put(rs.getString(1), rs.getLong("n"));
        });
        List<Point> points = new ArrayList<>();
        for (Severity s : Severity.values()) {
            points.add(new Point(s.name(), counts.getOrDefault(s.name(), 0L)));
        }
        return points;
    }

    private static Metric metric(String label, Map<String, Object> row, String key) {
        Object value = row.get(key);
        return new Metric(label, value == null ? "0" : String.valueOf(((Number) value).longValue()));
    }

    private static String hours(Object value) {
        return value == null ? "—" : round(value) + " h";
    }

    private static String days(Object value) {
        return value == null ? "—" : round(value) + " d";
    }

    private static String minutes(Object value) {
        return value == null ? "—" : round(value) + " min";
    }

    private static String round(Object value) {
        return new BigDecimal(value.toString()).setScale(1, RoundingMode.HALF_UP).toPlainString();
    }

    private static String str(ResultSet rs, String column) throws SQLException {
        return String.valueOf(rs.getLong(column));
    }

    private static String date(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? "" : DATE.format(ts.toInstant());
    }

    private static Object ts(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }
}

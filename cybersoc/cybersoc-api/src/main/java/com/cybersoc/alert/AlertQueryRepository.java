package com.cybersoc.alert;

import com.cybersoc.alert.AlertDtos.AlertEventResponse;
import com.cybersoc.alert.AlertDtos.AlertQuery;
import com.cybersoc.alert.AlertDtos.AlertSummary;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.api.SortSpec;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * Read model of the alert queue: search, filters, sorting and paging in SQL, with the assignee and incident joined
 * in one query (no N+1). Every query filters by {@code tenant_id}; every value is a bound parameter and the sort
 * expression comes from a server-side whitelist.
 */
@Repository
class AlertQueryRepository {

    /** Raw detail row; the service adds the allowed actions. */
    record AlertRow(AlertSummary summary, String description, String integrationName, AlertDisposition disposition,
                    String resolutionNote, Instant occurredAt, Instant closedAt, Instant updatedAt, long version) {}

    static final Map<String, String> SORTS;

    static {
        Map<String, String> sorts = new LinkedHashMap<>();
        sorts.put("detectedAt", "a.detected_at");
        sorts.put("severity", Severity.rankSql("a.severity"));
        sorts.put("status", AlertStatus.rankSql("a.status"));
        sorts.put("riskScore", "a.risk_score");
        sorts.put("reference", "a.number");
        sorts.put("title", "lower(a.title)");
        SORTS = Map.copyOf(sorts);
    }

    private static final String SELECT = """
            SELECT a.id, a.reference, a.title, a.severity, a.status, a.source,
                   host(a.source_ip) AS source_ip, host(a.destination_ip) AS destination_ip, a.risk_score,
                   a.assignee_id, u.display_name AS assignee_name, a.incident_id, i.reference AS incident_reference,
                   a.detected_at
            """;
    private static final String FROM = """
              FROM alerts a
              LEFT JOIN users u     ON u.id = a.assignee_id
              LEFT JOIN incidents i ON i.id = a.incident_id
            """;

    private final NamedParameterJdbcTemplate jdbc;

    AlertQueryRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    PageResponse<AlertSummary> search(UUID tenantId, UUID callerId, AlertQuery query) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        String where = where(query, callerId, params);
        SortSpec sort = SortSpec.parse(query.sort(), SORTS, "detectedAt", false);

        long total = jdbc.queryForObject("SELECT count(*) FROM alerts a " + where, params, Long.class);
        params.addValue("limit", query.size()).addValue("offset", (long) query.page() * query.size());
        List<AlertSummary> content = jdbc.query(
                SELECT + FROM + where + " ORDER BY " + sort.orderBy("a.number DESC") + " LIMIT :limit OFFSET :offset",
                params, (rs, i) -> summary(rs));
        int totalPages = (int) ((total + query.size() - 1) / query.size());
        return new PageResponse<>(content, query.page(), query.size(), total, totalPages);
    }

    Optional<AlertRow> detail(UUID tenantId, UUID alertId) {
        List<AlertRow> rows = jdbc.query(SELECT + """
                       , a.description, g.name AS integration_name, a.disposition, a.resolution_note,
                       a.occurred_at, a.closed_at, a.updated_at, a.version
                """ + FROM + """
                  LEFT JOIN integrations g ON g.id = a.integration_id
                 WHERE a.tenant_id = :tenantId AND a.id = :id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", alertId),
                (rs, i) -> new AlertRow(summary(rs), rs.getString("description"), rs.getString("integration_name"),
                        rs.getString("disposition") == null ? null : AlertDisposition.valueOf(rs.getString("disposition")),
                        rs.getString("resolution_note"), instant(rs, "occurred_at"), instant(rs, "closed_at"),
                        instant(rs, "updated_at"), rs.getLong("version")));
        return rows.stream().findFirst();
    }

    List<AlertEventResponse> events(UUID tenantId, UUID alertId) {
        return jdbc.query("""
                SELECT e.id, e.event_type, e.actor_user_id, u.display_name, e.from_value, e.to_value, e.note, e.created_at
                  FROM alert_events e
                  LEFT JOIN users u ON u.id = e.actor_user_id
                 WHERE e.tenant_id = :tenantId AND e.alert_id = :id
                 ORDER BY e.created_at DESC, e.id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", alertId),
                (rs, i) -> new AlertEventResponse(rs.getObject("id", UUID.class),
                        AlertEvent.Type.valueOf(rs.getString("event_type")), rs.getObject("actor_user_id", UUID.class),
                        rs.getString("display_name"), rs.getString("from_value"), rs.getString("to_value"),
                        rs.getString("note"), instant(rs, "created_at")));
    }

    /** All alerts linked to an incident (used by the incident workspace), most severe first. */
    List<AlertSummary> forIncident(UUID tenantId, UUID incidentId) {
        return jdbc.query(SELECT + FROM + """
                 WHERE a.tenant_id = :tenantId AND a.incident_id = :incidentId
                 ORDER BY """ + " " + Severity.rankSql("a.severity") + " DESC, a.detected_at DESC",
                new MapSqlParameterSource("tenantId", tenantId).addValue("incidentId", incidentId),
                (rs, i) -> summary(rs));
    }

    // ---- query building ------------------------------------------------------------

    private static String where(AlertQuery q, UUID callerId, MapSqlParameterSource params) {
        List<String> clauses = new ArrayList<>();
        clauses.add("a.tenant_id = :tenantId");
        if (q.text() != null && !q.text().isBlank()) {
            String text = q.text().trim();
            params.addValue("contains", "%" + escapeLike(text) + "%");
            params.addValue("prefix", escapeLike(text) + "%");
            clauses.add("""
                    (a.reference ILIKE :contains ESCAPE '\\' OR a.title ILIKE :contains ESCAPE '\\'
                     OR host(a.source_ip) LIKE :prefix ESCAPE '\\' OR host(a.destination_ip) LIKE :prefix ESCAPE '\\')""");
        }
        if (q.severities() != null && !q.severities().isEmpty()) {
            params.addValue("severities", q.severities().stream().map(Enum::name).toList());
            clauses.add("a.severity IN (:severities)");
        }
        if (q.statuses() != null && !q.statuses().isEmpty()) {
            params.addValue("statuses", q.statuses().stream().map(Enum::name).toList());
            clauses.add("a.status IN (:statuses)");
        }
        if (q.assignee() != null && !q.assignee().isBlank()) {
            switch (q.assignee()) {
                case "unassigned" -> clauses.add("a.assignee_id IS NULL");
                case "me" -> {
                    params.addValue("assigneeId", callerId);
                    clauses.add("a.assignee_id = :assigneeId");
                }
                default -> {
                    params.addValue("assigneeId", parseUuid(q.assignee(), "assignee"));
                    clauses.add("a.assignee_id = :assigneeId");
                }
            }
        }
        if (q.source() != null && !q.source().isBlank()) {
            params.addValue("source", q.source().trim().toLowerCase());
            clauses.add("lower(a.source) = :source");
        }
        if (q.incidentId() != null) {
            params.addValue("incidentId", q.incidentId());
            clauses.add("a.incident_id = :incidentId");
        }
        if (q.from() != null) {
            params.addValue("from", Timestamp.from(q.from()));
            clauses.add("a.detected_at >= :from");
        }
        if (q.to() != null) {
            params.addValue("to", Timestamp.from(q.to()));
            clauses.add("a.detected_at < :to");
        }
        return " WHERE " + String.join(" AND ", clauses) + " ";
    }

    /** LIKE wildcards typed by the user are matched literally. */
    static String escapeLike(String text) {
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    private static UUID parseUuid(String value, String field) {
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException e) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_FILTER",
                    "'" + field + "' must be 'me', 'unassigned' or a user id.");
        }
    }

    private static AlertSummary summary(ResultSet rs) throws SQLException {
        return new AlertSummary(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("title"),
                Severity.valueOf(rs.getString("severity")), AlertStatus.valueOf(rs.getString("status")),
                rs.getString("source"), rs.getString("source_ip"), rs.getString("destination_ip"), rs.getInt("risk_score"),
                rs.getObject("assignee_id", UUID.class), rs.getString("assignee_name"),
                rs.getObject("incident_id", UUID.class), rs.getString("incident_reference"), instant(rs, "detected_at"));
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }

    /** Inserts a platform-raised alert (detection rule or hunt finding). */
    AlertService.RaisedAlert insert(AlertService.NewAlert alert, int risk, Instant occurredAt, Instant now) {
        MapSqlParameterSource params = new MapSqlParameterSource()
                .addValue("tenantId", alert.tenantId())
                .addValue("title", alert.title().length() > 200 ? alert.title().substring(0, 197) + "..." : alert.title())
                .addValue("description", alert.description())
                .addValue("severity", alert.severity().name())
                .addValue("source", alert.source())
                .addValue("sourceIp", alert.sourceIp())
                .addValue("destinationIp", alert.destinationIp())
                .addValue("risk", risk)
                .addValue("occurredAt", occurredAt.atOffset(java.time.ZoneOffset.UTC))
                .addValue("now", now.atOffset(java.time.ZoneOffset.UTC))
                .addValue("integrationId", alert.integrationId());
        return jdbc.queryForObject("""
                INSERT INTO alerts (tenant_id, title, description, severity, status, source, integration_id, source_ip,
                                    destination_ip, risk_score, occurred_at, detected_at, created_at, updated_at)
                VALUES (:tenantId, :title, :description, :severity, 'NEW', :source, :integrationId,
                        CAST(:sourceIp AS inet), CAST(:destinationIp AS inet), :risk, :occurredAt, :now, :now, :now)
                RETURNING id, reference
                """, params, (rs, n) -> new AlertService.RaisedAlert(rs.getObject("id", UUID.class),
                rs.getString("reference")));
    }
}

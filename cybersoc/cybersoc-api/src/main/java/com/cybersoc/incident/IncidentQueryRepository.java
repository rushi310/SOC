package com.cybersoc.incident;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.api.SortSpec;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.incident.IncidentDtos.ContainmentResponse;
import com.cybersoc.incident.IncidentDtos.EvidenceResponse;
import com.cybersoc.incident.IncidentDtos.IncidentQuery;
import com.cybersoc.incident.IncidentDtos.IncidentSummary;
import com.cybersoc.incident.IncidentDtos.TaskResponse;
import com.cybersoc.incident.IncidentDtos.TimelineEntry;
import com.cybersoc.incident.IncidentEnums.Category;
import com.cybersoc.incident.IncidentEnums.ContainmentStatus;
import com.cybersoc.incident.IncidentEnums.ContainmentType;
import com.cybersoc.incident.IncidentEnums.EventType;
import com.cybersoc.incident.IncidentEnums.EvidenceKind;
import com.cybersoc.incident.IncidentEnums.TaskStatus;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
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
 * Read model of incidents and their workspace (tasks, evidence, timeline, containment). Names are joined in SQL;
 * every query filters by {@code tenant_id}; sort expressions come from a whitelist.
 */
@Repository
class IncidentQueryRepository {

    /** Raw detail row; the service adds allowed transitions and capabilities. */
    record IncidentRow(IncidentSummary summary, String description, UUID createdById, String createdByName,
                       String resolutionSummary, Instant resolvedAt, Instant closedAt, long version,
                       int openTaskCount, int evidenceCount, int outstandingContainmentCount) {}

    static final Map<String, String> SORTS;

    static {
        Map<String, String> sorts = new LinkedHashMap<>();
        sorts.put("createdAt", "i.created_at");
        sorts.put("updatedAt", "i.updated_at");
        sorts.put("severity", Severity.rankSql("i.severity"));
        sorts.put("status", IncidentStatus.rankSql("i.status"));
        sorts.put("slaDueAt", "i.sla_due_at");
        sorts.put("reference", "i.number");
        sorts.put("title", "lower(i.title)");
        SORTS = Map.copyOf(sorts);
    }

    private static final String SELECT = """
            SELECT i.id, i.reference, i.title, i.severity, i.status, i.category, i.assignee_id,
                   u.display_name AS assignee_name, i.sla_due_at, i.created_at, i.updated_at, i.resolved_at,
                   (SELECT count(*) FROM alerts a WHERE a.tenant_id = i.tenant_id AND a.incident_id = i.id) AS alert_count
              FROM incidents i
              LEFT JOIN users u ON u.id = i.assignee_id
            """;

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;
    private final Clock clock;

    IncidentQueryRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json, Clock clock) {
        this.jdbc = jdbc;
        this.json = json;
        this.clock = clock;
    }

    PageResponse<IncidentSummary> search(UUID tenantId, UUID callerId, IncidentQuery q) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        String where = where(q, callerId, params);
        SortSpec sort = SortSpec.parse(q.sort(), SORTS, "createdAt", false);
        long total = jdbc.queryForObject("SELECT count(*) FROM incidents i " + where, params, Long.class);
        params.addValue("limit", q.size()).addValue("offset", (long) q.page() * q.size());
        List<IncidentSummary> content = jdbc.query(
                SELECT + where + " ORDER BY " + sort.orderBy("i.number DESC") + " LIMIT :limit OFFSET :offset",
                params, (rs, n) -> summary(rs));
        return new PageResponse<>(content, q.page(), q.size(), total, (int) ((total + q.size() - 1) / q.size()));
    }

    Optional<IncidentRow> detail(UUID tenantId, UUID incidentId) {
        // Summary columns from the shared SELECT (inner query s), plus detail-only columns and workspace counts.
        String sql = """
                SELECT s.*, d.description, d.created_by, d.resolution_summary, d.closed_at, d.version,
                       c.display_name AS created_by_name,
                       (SELECT count(*) FROM incident_tasks t
                         WHERE t.incident_id = d.id AND t.status IN ('OPEN', 'IN_PROGRESS')) AS open_tasks,
                       (SELECT count(*) FROM incident_evidence e WHERE e.incident_id = d.id) AS evidence,
                       (SELECT count(*) FROM containment_actions ca
                         WHERE ca.incident_id = d.id AND ca.status IN ('PENDING_APPROVAL', 'APPROVED')) AS outstanding
                  FROM (""" + SELECT + """
                         WHERE i.tenant_id = :tenantId AND i.id = :id) s
                  JOIN incidents d ON d.id = s.id
                  LEFT JOIN users c ON c.id = d.created_by
                """;
        List<IncidentRow> rows = jdbc.query(sql, new MapSqlParameterSource("tenantId", tenantId).addValue("id", incidentId),
                (rs, n) -> new IncidentRow(summary(rs), rs.getString("description"),
                        rs.getObject("created_by", UUID.class), rs.getString("created_by_name"),
                        rs.getString("resolution_summary"), instant(rs, "resolved_at"), instant(rs, "closed_at"),
                        rs.getLong("version"), rs.getInt("open_tasks"), rs.getInt("evidence"), rs.getInt("outstanding")));
        return rows.stream().findFirst();
    }

    List<TaskResponse> tasks(UUID tenantId, UUID incidentId) {
        return jdbc.query("""
                SELECT t.*, a.display_name AS assignee_name, c.display_name AS created_by_name
                  FROM incident_tasks t
                  LEFT JOIN users a ON a.id = t.assignee_id
                  LEFT JOIN users c ON c.id = t.created_by
                 WHERE t.tenant_id = :tenantId AND t.incident_id = :id
                 ORDER BY CASE WHEN t.status IN ('OPEN', 'IN_PROGRESS') THEN 0 ELSE 1 END, t.created_at
                """, ids(tenantId, incidentId),
                (rs, n) -> new TaskResponse(rs.getObject("id", UUID.class), rs.getString("title"), rs.getString("description"),
                        TaskStatus.valueOf(rs.getString("status")), rs.getObject("assignee_id", UUID.class),
                        rs.getString("assignee_name"), instant(rs, "due_at"), instant(rs, "completed_at"),
                        rs.getString("created_by_name"), instant(rs, "created_at"), rs.getLong("version")));
    }

    List<EvidenceResponse> evidence(UUID tenantId, UUID incidentId) {
        return jdbc.query("""
                SELECT e.*, u.display_name AS collected_by_name
                  FROM incident_evidence e
                  LEFT JOIN users u ON u.id = e.collected_by
                 WHERE e.tenant_id = :tenantId AND e.incident_id = :id
                 ORDER BY e.collected_at DESC
                """, ids(tenantId, incidentId),
                (rs, n) -> new EvidenceResponse(rs.getObject("id", UUID.class), EvidenceKind.valueOf(rs.getString("kind")),
                        rs.getString("label"), rs.getString("value"), rs.getString("sha256"),
                        rs.getObject("collected_by", UUID.class), rs.getString("collected_by_name"),
                        instant(rs, "collected_at")));
    }

    List<TimelineEntry> timeline(UUID tenantId, UUID incidentId) {
        return jdbc.query("""
                SELECT e.id, e.event_type, e.actor_user_id, u.display_name, e.summary, e.details::text AS details,
                       e.created_at
                  FROM incident_events e
                  LEFT JOIN users u ON u.id = e.actor_user_id
                 WHERE e.tenant_id = :tenantId AND e.incident_id = :id
                 ORDER BY e.created_at DESC, e.id
                """, ids(tenantId, incidentId),
                (rs, n) -> new TimelineEntry(rs.getObject("id", UUID.class), EventType.valueOf(rs.getString("event_type")),
                        rs.getObject("actor_user_id", UUID.class), rs.getString("display_name"), rs.getString("summary"),
                        parse(rs.getString("details")), instant(rs, "created_at")));
    }

    List<ContainmentResponse> containment(UUID tenantId, UUID incidentId) {
        return jdbc.query("""
                SELECT c.*, r.display_name AS requested_by_name, d.display_name AS decided_by_name,
                       x.display_name AS executed_by_name
                  FROM containment_actions c
                  LEFT JOIN users r ON r.id = c.requested_by
                  LEFT JOIN users d ON d.id = c.decided_by
                  LEFT JOIN users x ON x.id = c.executed_by
                 WHERE c.tenant_id = :tenantId AND c.incident_id = :id
                 ORDER BY c.requested_at DESC
                """, ids(tenantId, incidentId),
                (rs, n) -> new ContainmentResponse(rs.getObject("id", UUID.class),
                        ContainmentType.valueOf(rs.getString("action_type")), rs.getString("target"), rs.getString("reason"),
                        ContainmentStatus.valueOf(rs.getString("status")), rs.getObject("requested_by", UUID.class),
                        rs.getString("requested_by_name"), instant(rs, "requested_at"),
                        rs.getObject("decided_by", UUID.class), rs.getString("decided_by_name"), instant(rs, "decided_at"),
                        rs.getString("decision_note"), rs.getString("executed_by_name"), instant(rs, "executed_at"),
                        rs.getString("execution_result"), rs.getBoolean("simulated"), rs.getLong("version")));
    }

    // ---- helpers -------------------------------------------------------------------

    private String where(IncidentQuery q, UUID callerId, MapSqlParameterSource params) {
        List<String> clauses = new ArrayList<>();
        clauses.add("i.tenant_id = :tenantId");
        if (q.text() != null && !q.text().isBlank()) {
            params.addValue("contains", "%" + escapeLike(q.text().trim()) + "%");
            clauses.add("(i.reference ILIKE :contains ESCAPE '\\' OR i.title ILIKE :contains ESCAPE '\\')");
        }
        if (q.statuses() != null && !q.statuses().isEmpty()) {
            params.addValue("statuses", q.statuses().stream().map(Enum::name).toList());
            clauses.add("i.status IN (:statuses)");
        }
        if (q.severities() != null && !q.severities().isEmpty()) {
            params.addValue("severities", q.severities().stream().map(Enum::name).toList());
            clauses.add("i.severity IN (:severities)");
        }
        if (q.categories() != null && !q.categories().isEmpty()) {
            params.addValue("categories", q.categories().stream().map(Category::name).toList());
            clauses.add("i.category IN (:categories)");
        }
        if (q.assignee() != null && !q.assignee().isBlank()) {
            switch (q.assignee()) {
                case "unassigned" -> clauses.add("i.assignee_id IS NULL");
                case "me" -> {
                    params.addValue("assigneeId", callerId);
                    clauses.add("i.assignee_id = :assigneeId");
                }
                default -> {
                    try {
                        params.addValue("assigneeId", UUID.fromString(q.assignee()));
                    } catch (IllegalArgumentException e) {
                        throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_FILTER",
                                "'assignee' must be 'me', 'unassigned' or a user id.");
                    }
                    clauses.add("i.assignee_id = :assigneeId");
                }
            }
        }
        return " WHERE " + String.join(" AND ", clauses) + " ";
    }

    private IncidentSummary summary(ResultSet rs) throws SQLException {
        Instant slaDue = instant(rs, "sla_due_at");
        Instant resolved = instant(rs, "resolved_at");
        Instant measuredAt = resolved != null ? resolved : clock.instant();
        boolean breached = slaDue != null && measuredAt.isAfter(slaDue);
        return new IncidentSummary(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("title"),
                Severity.valueOf(rs.getString("severity")), IncidentStatus.valueOf(rs.getString("status")),
                Category.valueOf(rs.getString("category")), rs.getObject("assignee_id", UUID.class),
                rs.getString("assignee_name"), slaDue, breached, rs.getInt("alert_count"), instant(rs, "created_at"),
                instant(rs, "updated_at"));
    }

    private Map<String, Object> parse(String details) {
        if (details == null) {
            return Map.of();
        }
        try {
            return json.readValue(details, new TypeReference<Map<String, Object>>() {});
        } catch (Exception e) {
            return Map.of();
        }
    }

    private static MapSqlParameterSource ids(UUID tenantId, UUID incidentId) {
        return new MapSqlParameterSource("tenantId", tenantId).addValue("id", incidentId);
    }

    static String escapeLike(String text) {
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }
}

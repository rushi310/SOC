package com.cybersoc.audit;

import com.cybersoc.common.api.PageResponse;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/** Search over the caller's audit trail (filters, paging, distinct actions, bounded export). */
@Repository
class AuditQueryRepository {

    record Filter(String text, String action, String outcome, String targetType, String targetId, Instant from, Instant to) {}

    record Row(UUID id, String action, String outcome, UUID actorUserId, String actorEmail, String targetType, String targetId,
               String ipAddress, String traceId, Map<String, Object> details, Instant createdAt) {}

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;

    AuditQueryRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    PageResponse<Row> search(UUID tenantId, Filter f, int page, int size) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        String where = where(f, params);
        long total = jdbc.queryForObject("SELECT count(*) FROM audit_logs" + where, params, Long.class);
        params.addValue("limit", size).addValue("offset", (long) page * size);
        List<Row> rows = jdbc.query(SELECT + where + " ORDER BY created_at DESC, id LIMIT :limit OFFSET :offset", params,
                (rs, n) -> row(rs));
        return new PageResponse<>(rows, page, size, total, (int) ((total + size - 1) / size));
    }

    List<Row> export(UUID tenantId, Filter f, int limit) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId).addValue("limit", limit);
        return jdbc.query(SELECT + where(f, params) + " ORDER BY created_at DESC, id LIMIT :limit", params, (rs, n) -> row(rs));
    }

    List<String> actions(UUID tenantId) {
        return jdbc.queryForList("SELECT DISTINCT action FROM audit_logs WHERE tenant_id = :tenantId ORDER BY action",
                new MapSqlParameterSource("tenantId", tenantId), String.class);
    }

    private static final String SELECT = "SELECT id, action, " + AuditLog.READABLE_OUTCOME_SQL + " " + """
             AS readable_outcome, actor_user_id, actor_email, target_type, target_id, ip_address, trace_id, details, created_at
              FROM audit_logs""";

    private static String where(Filter f, MapSqlParameterSource params) {
        List<String> clauses = new ArrayList<>(List.of("tenant_id = :tenantId"));
        if (f.text() != null && !f.text().isBlank()) {
            clauses.add("(lower(coalesce(actor_email, '')) LIKE :q ESCAPE '\\' OR lower(action) LIKE :q ESCAPE '\\'"
                    + " OR coalesce(target_id, '') = :exact OR lower(details::text) LIKE :q ESCAPE '\\')");
            String text = f.text().trim().toLowerCase();
            params.addValue("q", "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
                    .addValue("exact", f.text().trim());
        }
        if (f.action() != null && !f.action().isBlank()) {
            clauses.add("action = :action");
            params.addValue("action", f.action().trim());
        }
        if (f.outcome() != null && !f.outcome().isBlank()) {
            // Filters on what people read: SUCCESS never finds a request that was only recorded.
            clauses.add(AuditLog.READABLE_OUTCOME_SQL + " = :outcome");
            params.addValue("outcome", f.outcome().trim().toUpperCase());
        }
        if (f.targetType() != null && !f.targetType().isBlank()) {
            clauses.add("target_type = :targetType");
            params.addValue("targetType", f.targetType().trim());
        }
        if (f.targetId() != null && !f.targetId().isBlank()) {
            clauses.add("target_id = :targetId");
            params.addValue("targetId", f.targetId().trim());
        }
        if (f.from() != null) {
            clauses.add("created_at >= :from");
            params.addValue("from", f.from().atOffset(ZoneOffset.UTC));
        }
        if (f.to() != null) {
            clauses.add("created_at < :to");
            params.addValue("to", f.to().atOffset(ZoneOffset.UTC));
        }
        return " WHERE " + String.join(" AND ", clauses);
    }

    private Row row(ResultSet rs) throws SQLException {
        Timestamp created = rs.getTimestamp("created_at");
        return new Row(rs.getObject("id", UUID.class), rs.getString("action"), rs.getString("readable_outcome"),
                rs.getObject("actor_user_id", UUID.class), rs.getString("actor_email"), rs.getString("target_type"),
                rs.getString("target_id"), rs.getString("ip_address"), rs.getString("trace_id"), details(rs.getString("details")),
                created.toInstant());
    }

    private Map<String, Object> details(String text) {
        try {
            return text == null ? Map.of() : json.readValue(text, new TypeReference<Map<String, Object>>() {});
        } catch (JacksonException e) {
            return Map.of();
        }
    }
}

package com.cybersoc.investigation;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.api.SortSpec;
import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.investigation.InvestigationDtos.EvidenceResponse;
import com.cybersoc.investigation.InvestigationDtos.InvestigationQuery;
import com.cybersoc.investigation.InvestigationDtos.InvestigationSummary;
import com.cybersoc.investigation.InvestigationDtos.LinkedAlert;
import com.cybersoc.investigation.InvestigationDtos.LinkedIncident;
import com.cybersoc.investigation.InvestigationDtos.LinkedIndicator;
import com.cybersoc.investigation.InvestigationDtos.NoteResponse;
import com.cybersoc.investigation.InvestigationDtos.ObservableResponse;
import com.cybersoc.investigation.InvestigationDtos.RelationshipResponse;
import com.cybersoc.investigation.InvestigationDtos.TimelineEntry;
import com.cybersoc.investigation.InvestigationEnums.EventType;
import com.cybersoc.investigation.InvestigationEnums.EvidenceKind;
import com.cybersoc.investigation.InvestigationEnums.Relation;
import com.cybersoc.investigation.InvestigationEnums.Verdict;
import com.cybersoc.intel.IndicatorScoring;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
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
 * Read model of investigations and their workspace. Every query filters by {@code tenant_id}; sort expressions come
 * from a whitelist. Read-only joins to alerts and incidents are allowed here (display data); writes to those tables
 * only ever go through their own modules.
 */
@Repository
class InvestigationQueryRepository {

    /** Raw detail row; the service adds allowed transitions and capabilities. */
    record InvestigationRow(InvestigationSummary summary, String hypothesis, String conclusion, UUID createdById,
                            String createdByName, Instant concludedAt, long version, int relationshipCount,
                            int evidenceCount, int noteCount, int indicatorCount) {}

    /** Threat-intel verdict of indicator row {@code n}, the same rule the intel module uses. */
    private static final String VERDICT = IndicatorScoring.verdictSql("n.reputation", "n.score_source");

    static final Map<String, String> SORTS;

    static {
        Map<String, String> sorts = new LinkedHashMap<>();
        sorts.put("createdAt", "v.created_at");
        sorts.put("updatedAt", "v.updated_at");
        sorts.put("priority", Severity.rankSql("v.priority"));
        sorts.put("status", InvestigationStatus.rankSql("v.status"));
        sorts.put("reference", "v.number");
        sorts.put("title", "lower(v.title)");
        SORTS = Map.copyOf(sorts);
    }

    private static final String SELECT = """
            SELECT v.id, v.reference, v.title, v.status, v.priority, v.verdict, v.owner_id,
                   o.display_name AS owner_name, v.created_at, v.updated_at,
                   (SELECT count(*) FROM investigation_alerts l WHERE l.investigation_id = v.id) AS alert_count,
                   (SELECT count(*) FROM investigation_incidents l WHERE l.investigation_id = v.id) AS incident_count,
                   (SELECT count(*) FROM investigation_observables b WHERE b.investigation_id = v.id) AS observable_count
              FROM investigations v
              LEFT JOIN users o ON o.id = v.owner_id
            """;

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;

    InvestigationQueryRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    PageResponse<InvestigationSummary> search(UUID tenantId, UUID callerId, InvestigationQuery q) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        String where = where(q, callerId, params);
        SortSpec sort = SortSpec.parse(q.sort(), SORTS, "updatedAt", false);
        long total = jdbc.queryForObject("SELECT count(*) FROM investigations v " + where, params, Long.class);
        params.addValue("limit", q.size()).addValue("offset", (long) q.page() * q.size());
        List<InvestigationSummary> content = jdbc.query(
                SELECT + where + " ORDER BY " + sort.orderBy("v.number DESC") + " LIMIT :limit OFFSET :offset",
                params, (rs, n) -> summary(rs));
        return new PageResponse<>(content, q.page(), q.size(), total, (int) ((total + q.size() - 1) / q.size()));
    }

    Optional<InvestigationRow> detail(UUID tenantId, UUID investigationId) {
        String sql = """
                SELECT s.*, d.hypothesis, d.conclusion, d.created_by, d.concluded_at, d.version,
                       c.display_name AS created_by_name,
                       (SELECT count(*) FROM investigation_relationships r WHERE r.investigation_id = d.id) AS relationships,
                       (SELECT count(*) FROM investigation_evidence e WHERE e.investigation_id = d.id) AS evidence,
                       (SELECT count(*) FROM investigation_notes n WHERE n.investigation_id = d.id) AS notes,
                       (SELECT count(*) FROM investigation_indicators x WHERE x.investigation_id = d.id) AS indicators
                  FROM (""" + SELECT + """
                         WHERE v.tenant_id = :tenantId AND v.id = :id) s
                  JOIN investigations d ON d.id = s.id
                  LEFT JOIN users c ON c.id = d.created_by
                """;
        return jdbc.query(sql, ids(tenantId, investigationId),
                (rs, n) -> new InvestigationRow(summary(rs), rs.getString("hypothesis"), rs.getString("conclusion"),
                        rs.getObject("created_by", UUID.class), rs.getString("created_by_name"),
                        instant(rs, "concluded_at"), rs.getLong("version"), rs.getInt("relationships"),
                        rs.getInt("evidence"), rs.getInt("notes"), rs.getInt("indicators"))).stream().findFirst();
    }

    List<LinkedAlert> alerts(UUID tenantId, UUID investigationId) {
        return jdbc.query("""
                SELECT a.id, a.reference, a.title, a.severity, a.status, u.display_name AS linked_by_name, l.linked_at
                  FROM investigation_alerts l
                  JOIN alerts a ON a.id = l.alert_id AND a.tenant_id = l.tenant_id
                  LEFT JOIN users u ON u.id = l.linked_by
                 WHERE l.tenant_id = :tenantId AND l.investigation_id = :id
                 ORDER BY l.linked_at DESC, a.number DESC
                """, ids(tenantId, investigationId),
                (rs, n) -> new LinkedAlert(rs.getObject("id", UUID.class), rs.getString("reference"),
                        rs.getString("title"), Severity.valueOf(rs.getString("severity")), rs.getString("status"),
                        rs.getString("linked_by_name"), instant(rs, "linked_at")));
    }

    List<LinkedIncident> incidents(UUID tenantId, UUID investigationId) {
        return jdbc.query("""
                SELECT i.id, i.reference, i.title, i.severity, i.status, u.display_name AS linked_by_name, l.linked_at
                  FROM investigation_incidents l
                  JOIN incidents i ON i.id = l.incident_id AND i.tenant_id = l.tenant_id
                  LEFT JOIN users u ON u.id = l.linked_by
                 WHERE l.tenant_id = :tenantId AND l.investigation_id = :id
                 ORDER BY l.linked_at DESC, i.number DESC
                """, ids(tenantId, investigationId),
                (rs, n) -> new LinkedIncident(rs.getObject("id", UUID.class), rs.getString("reference"),
                        rs.getString("title"), Severity.valueOf(rs.getString("severity")), rs.getString("status"),
                        rs.getString("linked_by_name"), instant(rs, "linked_at")));
    }

    /** Each observable with the threat-intel indicator of the same type and value, when one exists. */
    List<ObservableResponse> observables(UUID tenantId, UUID investigationId) {
        return jdbc.query("""
                SELECT b.*, u.display_name AS added_by_name, n.id AS indicator_id, n.reputation AS indicator_reputation,
                """ + VERDICT + """
                       AS indicator_verdict,
                       (SELECT count(*) FROM investigation_relationships r
                         WHERE r.source_id = b.id OR r.target_id = b.id) AS relationship_count
                  FROM investigation_observables b
                  LEFT JOIN users u ON u.id = b.added_by
                  LEFT JOIN indicators n ON n.tenant_id = b.tenant_id AND n.type = b.type AND n.value = b.value
                 WHERE b.tenant_id = :tenantId AND b.investigation_id = :id
                 ORDER BY b.type, b.value
                """, ids(tenantId, investigationId),
                (rs, n) -> new ObservableResponse(rs.getObject("id", UUID.class),
                        ObservableType.valueOf(rs.getString("type")), rs.getString("value"), rs.getString("note"),
                        rs.getString("added_by_name"), instant(rs, "added_at"), rs.getInt("relationship_count"),
                        rs.getObject("indicator_id", UUID.class), (Integer) rs.getObject("indicator_reputation"),
                        rs.getObject("indicator_id") == null ? null : rs.getString("indicator_verdict")));
    }

    List<LinkedIndicator> indicators(UUID tenantId, UUID investigationId) {
        return jdbc.query("""
                SELECT n.id, n.type, n.value, n.reputation, n.status, n.tlp,
                """ + VERDICT + """
                       AS verdict,
                       u.display_name AS linked_by_name, l.linked_at
                  FROM investigation_indicators l
                  JOIN indicators n ON n.id = l.indicator_id AND n.tenant_id = l.tenant_id
                  LEFT JOIN users u ON u.id = l.linked_by
                 WHERE l.tenant_id = :tenantId AND l.investigation_id = :id
                 ORDER BY n.reputation DESC, n.value
                """, ids(tenantId, investigationId),
                (rs, n) -> new LinkedIndicator(rs.getObject("id", UUID.class), ObservableType.valueOf(rs.getString("type")),
                        rs.getString("value"), rs.getInt("reputation"), rs.getString("verdict"), rs.getString("status"),
                        rs.getString("tlp"), rs.getString("linked_by_name"), instant(rs, "linked_at")));
    }

    List<RelationshipResponse> relationships(UUID tenantId, UUID investigationId) {
        return jdbc.query("""
                SELECT r.id, r.source_id, s.type AS source_type, s.value AS source_value, r.relation, r.target_id,
                       t.type AS target_type, t.value AS target_value, r.note, u.display_name AS created_by_name,
                       r.created_at
                  FROM investigation_relationships r
                  JOIN investigation_observables s ON s.id = r.source_id
                  JOIN investigation_observables t ON t.id = r.target_id
                  LEFT JOIN users u ON u.id = r.created_by
                 WHERE r.tenant_id = :tenantId AND r.investigation_id = :id
                 ORDER BY s.value, r.relation, t.value
                """, ids(tenantId, investigationId),
                (rs, n) -> new RelationshipResponse(rs.getObject("id", UUID.class),
                        rs.getObject("source_id", UUID.class), ObservableType.valueOf(rs.getString("source_type")),
                        rs.getString("source_value"), Relation.valueOf(rs.getString("relation")),
                        rs.getObject("target_id", UUID.class), ObservableType.valueOf(rs.getString("target_type")),
                        rs.getString("target_value"), rs.getString("note"), rs.getString("created_by_name"),
                        instant(rs, "created_at")));
    }

    List<EvidenceResponse> evidence(UUID tenantId, UUID investigationId) {
        return jdbc.query("""
                SELECT e.*, u.display_name AS collected_by_name
                  FROM investigation_evidence e
                  LEFT JOIN users u ON u.id = e.collected_by
                 WHERE e.tenant_id = :tenantId AND e.investigation_id = :id
                 ORDER BY e.collected_at DESC
                """, ids(tenantId, investigationId),
                (rs, n) -> new EvidenceResponse(rs.getObject("id", UUID.class), EvidenceKind.valueOf(rs.getString("kind")),
                        rs.getString("label"), rs.getString("value"), rs.getString("sha256"),
                        rs.getString("collected_by_name"), instant(rs, "collected_at")));
    }

    List<NoteResponse> notes(UUID tenantId, UUID investigationId) {
        return jdbc.query("""
                SELECT n.id, n.body, n.author_id, u.display_name AS author_name, n.created_at
                  FROM investigation_notes n
                  LEFT JOIN users u ON u.id = n.author_id
                 WHERE n.tenant_id = :tenantId AND n.investigation_id = :id
                 ORDER BY n.created_at DESC, n.id
                """, ids(tenantId, investigationId),
                (rs, n) -> new NoteResponse(rs.getObject("id", UUID.class), rs.getString("body"),
                        rs.getObject("author_id", UUID.class), rs.getString("author_name"), instant(rs, "created_at")));
    }

    List<TimelineEntry> timeline(UUID tenantId, UUID investigationId) {
        return jdbc.query("""
                SELECT e.id, e.event_type, e.actor_user_id, u.display_name, e.summary, e.details::text AS details,
                       e.created_at
                  FROM investigation_events e
                  LEFT JOIN users u ON u.id = e.actor_user_id
                 WHERE e.tenant_id = :tenantId AND e.investigation_id = :id
                 ORDER BY e.created_at DESC, e.id
                """, ids(tenantId, investigationId),
                (rs, n) -> new TimelineEntry(rs.getObject("id", UUID.class), EventType.valueOf(rs.getString("event_type")),
                        rs.getObject("actor_user_id", UUID.class), rs.getString("display_name"), rs.getString("summary"),
                        parse(rs.getString("details")), instant(rs, "created_at")));
    }

    // ---- helpers -------------------------------------------------------------------

    private static String where(InvestigationQuery q, UUID callerId, MapSqlParameterSource params) {
        List<String> clauses = new ArrayList<>();
        clauses.add("v.tenant_id = :tenantId");
        if (q.text() != null && !q.text().isBlank()) {
            params.addValue("contains", "%" + escapeLike(q.text().trim()) + "%");
            clauses.add("(v.reference ILIKE :contains ESCAPE '\\' OR v.title ILIKE :contains ESCAPE '\\')");
        }
        if (q.statuses() != null && !q.statuses().isEmpty()) {
            params.addValue("statuses", q.statuses().stream().map(Enum::name).toList());
            clauses.add("v.status IN (:statuses)");
        }
        if (q.priorities() != null && !q.priorities().isEmpty()) {
            params.addValue("priorities", q.priorities().stream().map(Enum::name).toList());
            clauses.add("v.priority IN (:priorities)");
        }
        if (q.verdicts() != null && !q.verdicts().isEmpty()) {
            params.addValue("verdicts", q.verdicts().stream().map(Verdict::name).toList());
            clauses.add("v.verdict IN (:verdicts)");
        }
        if (q.owner() != null && !q.owner().isBlank()) {
            switch (q.owner()) {
                case "unassigned" -> clauses.add("v.owner_id IS NULL");
                case "me" -> {
                    params.addValue("ownerId", callerId);
                    clauses.add("v.owner_id = :ownerId");
                }
                default -> {
                    try {
                        params.addValue("ownerId", UUID.fromString(q.owner()));
                    } catch (IllegalArgumentException e) {
                        throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_FILTER",
                                "'owner' must be 'me', 'unassigned' or a user id.");
                    }
                    clauses.add("v.owner_id = :ownerId");
                }
            }
        }
        return " WHERE " + String.join(" AND ", clauses) + " ";
    }

    private static InvestigationSummary summary(ResultSet rs) throws SQLException {
        String verdict = rs.getString("verdict");
        return new InvestigationSummary(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("title"),
                InvestigationStatus.valueOf(rs.getString("status")), Severity.valueOf(rs.getString("priority")),
                verdict == null ? null : Verdict.valueOf(verdict), rs.getObject("owner_id", UUID.class),
                rs.getString("owner_name"), rs.getInt("alert_count"), rs.getInt("incident_count"),
                rs.getInt("observable_count"), instant(rs, "created_at"), instant(rs, "updated_at"));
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

    private static MapSqlParameterSource ids(UUID tenantId, UUID investigationId) {
        return new MapSqlParameterSource("tenantId", tenantId).addValue("id", investigationId);
    }

    static String escapeLike(String text) {
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }
}

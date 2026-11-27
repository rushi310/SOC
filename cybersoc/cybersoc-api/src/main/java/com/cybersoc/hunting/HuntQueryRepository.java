package com.cybersoc.hunting;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.api.SortSpec;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.hunting.HuntDtos.DayCount;
import com.cybersoc.hunting.HuntDtos.HuntAlert;
import com.cybersoc.hunting.HuntDtos.HuntCounts;
import com.cybersoc.hunting.HuntDtos.HuntInvestigation;
import com.cybersoc.hunting.HuntDtos.HuntQuery;
import com.cybersoc.hunting.HuntDtos.HuntRule;
import com.cybersoc.hunting.HuntDtos.HuntSummary;
import com.cybersoc.hunting.HuntDtos.RecentRun;
import com.cybersoc.hunting.HuntDtos.RunSummary;
import com.cybersoc.hunting.HuntDtos.TechniqueFocus;
import com.cybersoc.hunting.HuntDtos.TechniqueRef;
import com.cybersoc.hunting.HuntDtos.TimelineEntry;
import com.cybersoc.hunting.HuntEnums.AlertOrigin;
import com.cybersoc.hunting.HuntEnums.HuntStatus;
import com.cybersoc.hunting.HuntEnums.Outcome;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * Read model of threat hunting plus the link tables (techniques, alerts, investigations, rules). Every query filters
 * by tenant; sort expressions come from a whitelist. Joins to alerts, investigations and detection rules are read-only
 * display data: those records are only ever created or changed through their own modules.
 */
@Repository
class HuntQueryRepository {

    /** Raw detail row; the service adds techniques and capabilities. */
    record HuntRow(HuntSummary summary, String hypothesis, String query, String conclusion, String createdByName,
                   Instant concludedAt, Instant createdAt, long version) {}

    /** A stored run including its raw result snapshot. */
    record RunRow(RunSummary summary, String results) {}

    static final Map<String, String> SORTS;

    static {
        Map<String, String> sorts = new LinkedHashMap<>();
        sorts.put("updatedAt", "h.updated_at");
        sorts.put("createdAt", "h.created_at");
        sorts.put("lastRunAt", "h.last_run_at");
        sorts.put("reference", "h.number");
        sorts.put("title", "lower(h.title)");
        SORTS = Map.copyOf(sorts);
    }

    private static final String SELECT = """
            SELECT h.id, h.reference, h.title, h.status, h.outcome, h.last_run_at, h.updated_at,
                   o.display_name AS owner_name,
                   (SELECT count(*) FROM hunt_runs r WHERE r.hunt_id = h.id) AS run_count,
                   (SELECT r.match_count FROM hunt_runs r WHERE r.hunt_id = h.id
                     ORDER BY r.created_at DESC LIMIT 1) AS last_match_count,
                   (SELECT count(*) FROM hunt_alerts a WHERE a.hunt_id = h.id) AS alert_count,
                   (SELECT count(*) FROM hunt_investigations i WHERE i.hunt_id = h.id) AS investigation_count,
                   (SELECT count(*) FROM hunt_rules x WHERE x.hunt_id = h.id) AS rule_count,
                   COALESCE((SELECT json_agg(t.technique_id ORDER BY t.technique_id)::text
                               FROM hunt_techniques t WHERE t.hunt_id = h.id), '[]') AS techniques
              FROM hunts h
              LEFT JOIN users o ON o.id = h.owner_id
            """;

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;

    HuntQueryRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    // ---- hunts ---------------------------------------------------------------------------

    PageResponse<HuntSummary> search(UUID tenantId, HuntQuery q) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        List<String> clauses = new ArrayList<>(List.of("h.tenant_id = :tenantId"));
        if (q.q() != null && !q.q().isBlank()) {
            clauses.add("(lower(h.title) LIKE :q ESCAPE '\\' OR lower(h.reference) LIKE :q ESCAPE '\\'"
                    + " OR lower(coalesce(h.hypothesis, '')) LIKE :q ESCAPE '\\' OR lower(h.query) LIKE :q ESCAPE '\\')");
            params.addValue("q", "%" + escape(q.q().trim().toLowerCase()) + "%");
        }
        if (q.status() != null && !q.status().isEmpty()) {
            clauses.add("h.status IN (:status)");
            params.addValue("status", q.status().stream().map(Enum::name).toList());
        }
        if (q.outcome() != null && !q.outcome().isEmpty()) {
            clauses.add("h.outcome IN (:outcome)");
            params.addValue("outcome", q.outcome().stream().map(Enum::name).toList());
        }
        if (q.technique() != null && !q.technique().isBlank()) {
            clauses.add("EXISTS (SELECT 1 FROM hunt_techniques t WHERE t.hunt_id = h.id"
                    + " AND (t.technique_id = :technique OR t.technique_id LIKE :techniquePrefix))");
            String technique = q.technique().trim().toUpperCase();
            params.addValue("technique", technique).addValue("techniquePrefix", technique + ".%");
        }
        String where = " WHERE " + String.join(" AND ", clauses);
        SortSpec sort = SortSpec.parse(q.sort(), SORTS, "updatedAt", false);
        Long total = jdbc.queryForObject("SELECT count(*) FROM hunts h" + where, params, Long.class);
        params.addValue("limit", q.size()).addValue("offset", (long) q.page() * q.size());
        List<HuntSummary> content = jdbc.query(SELECT + where + " ORDER BY " + sort.orderBy("h.number DESC")
                .replace("h.last_run_at ASC", "h.last_run_at ASC NULLS FIRST")
                .replace("h.last_run_at DESC", "h.last_run_at DESC NULLS LAST")
                + " LIMIT :limit OFFSET :offset", params, (rs, n) -> summary(rs));
        long count = total == null ? 0 : total;
        return new PageResponse<>(content, q.page(), q.size(), count, (int) ((count + q.size() - 1) / q.size()));
    }

    Optional<HuntRow> detail(UUID tenantId, UUID huntId) {
        String sql = """
                SELECT s.*, d.hypothesis, d.query, d.conclusion, d.concluded_at, d.created_at, d.version,
                       c.display_name AS created_by_name
                  FROM (""" + SELECT + """
                         WHERE h.tenant_id = :tenantId AND h.id = :id) s
                  JOIN hunts d ON d.id = s.id
                  LEFT JOIN users c ON c.id = d.created_by
                """;
        return jdbc.query(sql, ids(tenantId, huntId),
                (rs, n) -> new HuntRow(summary(rs), rs.getString("hypothesis"), rs.getString("query"),
                        rs.getString("conclusion"), rs.getString("created_by_name"), instant(rs, "concluded_at"),
                        instant(rs, "created_at"), rs.getLong("version"))).stream().findFirst();
    }

    // ---- techniques ------------------------------------------------------------------

    List<TechniqueRef> techniques(UUID huntId) {
        return jdbc.query("""
                SELECT t.id, t.name FROM hunt_techniques x JOIN attack_techniques t ON t.id = x.technique_id
                 WHERE x.hunt_id = :id ORDER BY t.id
                """, new MapSqlParameterSource("id", huntId),
                (rs, n) -> new TechniqueRef(rs.getString("id"), rs.getString("name")));
    }

    void replaceTechniques(UUID tenantId, UUID huntId, List<String> techniqueIds) {
        jdbc.update("DELETE FROM hunt_techniques WHERE hunt_id = :id AND tenant_id = :tenantId", ids(tenantId, huntId));
        for (String techniqueId : techniqueIds) {
            jdbc.update("INSERT INTO hunt_techniques (tenant_id, hunt_id, technique_id) VALUES (:tenantId, :id, :t)",
                    ids(tenantId, huntId).addValue("t", techniqueId));
        }
    }

    // ---- runs ------------------------------------------------------------------------

    private static final String RUN_SELECT = """
            SELECT r.id, r.query, r.from_at, r.to_at, r.match_count, r.aggregated, r.truncated, r.duration_ms,
                   u.display_name AS run_by_name, r.created_at, r.results::text AS results
              FROM hunt_runs r LEFT JOIN users u ON u.id = r.run_by
            """;

    List<RunSummary> runs(UUID tenantId, UUID huntId, int limit) {
        return jdbc.query(RUN_SELECT + " WHERE r.tenant_id = :tenantId AND r.hunt_id = :id"
                        + " ORDER BY r.created_at DESC LIMIT :limit", ids(tenantId, huntId).addValue("limit", limit),
                (rs, n) -> runSummary(rs));
    }

    Optional<RunRow> run(UUID tenantId, UUID huntId, UUID runId) {
        return jdbc.query(RUN_SELECT + " WHERE r.tenant_id = :tenantId AND r.hunt_id = :id AND r.id = :runId",
                ids(tenantId, huntId).addValue("runId", runId),
                (rs, n) -> new RunRow(runSummary(rs), rs.getString("results"))).stream().findFirst();
    }

    private static RunSummary runSummary(ResultSet rs) throws SQLException {
        return new RunSummary(rs.getObject("id", UUID.class), rs.getString("query"), instant(rs, "from_at"),
                instant(rs, "to_at"), rs.getLong("match_count"), rs.getBoolean("aggregated"), rs.getBoolean("truncated"),
                rs.getInt("duration_ms"), rs.getString("run_by_name"), instant(rs, "created_at"));
    }

    // ---- alerts ----------------------------------------------------------------------

    List<HuntAlert> alerts(UUID tenantId, UUID huntId) {
        return jdbc.query("""
                SELECT a.id, a.reference, a.title, a.severity, a.status, l.origin, l.event_id,
                       u.display_name AS linked_by_name, l.linked_at
                  FROM hunt_alerts l JOIN alerts a ON a.id = l.alert_id LEFT JOIN users u ON u.id = l.linked_by
                 WHERE l.tenant_id = :tenantId AND l.hunt_id = :id ORDER BY l.linked_at DESC
                """, ids(tenantId, huntId),
                (rs, n) -> new HuntAlert(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("title"),
                        Severity.valueOf(rs.getString("severity")), rs.getString("status"),
                        AlertOrigin.valueOf(rs.getString("origin")), rs.getObject("event_id", UUID.class),
                        rs.getString("linked_by_name"), instant(rs, "linked_at")));
    }

    List<UUID> alertIds(UUID huntId) {
        return jdbc.queryForList("SELECT alert_id FROM hunt_alerts WHERE hunt_id = :id",
                new MapSqlParameterSource("id", huntId), UUID.class);
    }

    /** Links an alert; false if it was already linked. */
    boolean linkAlert(UUID tenantId, UUID huntId, UUID alertId, AlertOrigin origin, UUID eventId, UUID userId, Instant now) {
        return jdbc.update("""
                INSERT INTO hunt_alerts (tenant_id, hunt_id, alert_id, origin, event_id, linked_by, linked_at)
                VALUES (:tenantId, :id, :alertId, :origin, :eventId, :userId, :now) ON CONFLICT DO NOTHING
                """, ids(tenantId, huntId).addValue("alertId", alertId).addValue("origin", origin.name())
                .addValue("eventId", eventId).addValue("userId", userId).addValue("now", ts(now))) == 1;
    }

    boolean unlinkAlert(UUID tenantId, UUID huntId, UUID alertId) {
        return jdbc.update("DELETE FROM hunt_alerts WHERE tenant_id = :tenantId AND hunt_id = :id AND alert_id = :alertId",
                ids(tenantId, huntId).addValue("alertId", alertId)) == 1;
    }

    // ---- investigations and rules ----------------------------------------------------

    List<HuntInvestigation> investigations(UUID tenantId, UUID huntId) {
        return jdbc.query("""
                SELECT v.id, v.reference, v.title, v.status, v.verdict, u.display_name AS linked_by_name, l.linked_at
                  FROM hunt_investigations l JOIN investigations v ON v.id = l.investigation_id
                  LEFT JOIN users u ON u.id = l.linked_by
                 WHERE l.tenant_id = :tenantId AND l.hunt_id = :id ORDER BY l.linked_at DESC
                """, ids(tenantId, huntId),
                (rs, n) -> new HuntInvestigation(rs.getObject("id", UUID.class), rs.getString("reference"),
                        rs.getString("title"), rs.getString("status"), rs.getString("verdict"),
                        rs.getString("linked_by_name"), instant(rs, "linked_at")));
    }

    boolean linkInvestigation(UUID tenantId, UUID huntId, UUID investigationId, UUID userId, Instant now) {
        return jdbc.update("""
                INSERT INTO hunt_investigations (tenant_id, hunt_id, investigation_id, linked_by, linked_at)
                VALUES (:tenantId, :id, :investigationId, :userId, :now) ON CONFLICT DO NOTHING
                """, ids(tenantId, huntId).addValue("investigationId", investigationId).addValue("userId", userId)
                .addValue("now", ts(now))) == 1;
    }

    boolean unlinkInvestigation(UUID tenantId, UUID huntId, UUID investigationId) {
        return jdbc.update("""
                DELETE FROM hunt_investigations
                 WHERE tenant_id = :tenantId AND hunt_id = :id AND investigation_id = :investigationId
                """, ids(tenantId, huntId).addValue("investigationId", investigationId)) == 1;
    }

    List<HuntRule> rules(UUID tenantId, UUID huntId) {
        return jdbc.query("""
                SELECT r.id, r.reference, r.name, r.status, u.display_name AS created_by_name, l.created_at
                  FROM hunt_rules l JOIN detection_rules r ON r.id = l.rule_id LEFT JOIN users u ON u.id = l.created_by
                 WHERE l.tenant_id = :tenantId AND l.hunt_id = :id ORDER BY l.created_at DESC
                """, ids(tenantId, huntId),
                (rs, n) -> new HuntRule(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("name"),
                        rs.getString("status"), rs.getString("created_by_name"), instant(rs, "created_at")));
    }

    void linkRule(UUID tenantId, UUID huntId, UUID ruleId, UUID userId, Instant now) {
        jdbc.update("""
                INSERT INTO hunt_rules (tenant_id, hunt_id, rule_id, created_by, created_at)
                VALUES (:tenantId, :id, :ruleId, :userId, :now)
                """, ids(tenantId, huntId).addValue("ruleId", ruleId).addValue("userId", userId).addValue("now", ts(now)));
    }

    // ---- timeline --------------------------------------------------------------------

    List<TimelineEntry> timeline(UUID tenantId, UUID huntId) {
        return jdbc.query("""
                SELECT e.id, e.event_type, e.actor_user_id, u.display_name AS actor_name, e.summary,
                       e.details::text AS details, e.created_at
                  FROM hunt_events e LEFT JOIN users u ON u.id = e.actor_user_id
                 WHERE e.tenant_id = :tenantId AND e.hunt_id = :id
                 ORDER BY e.created_at DESC, e.id DESC
                """, ids(tenantId, huntId),
                (rs, n) -> new TimelineEntry(rs.getObject("id", UUID.class), rs.getString("event_type"),
                        rs.getObject("actor_user_id", UUID.class), rs.getString("actor_name"), rs.getString("summary"),
                        rs.getString("details") == null ? Map.of()
                                : read(rs.getString("details"), new TypeReference<Map<String, Object>>() {}),
                        instant(rs, "created_at")));
    }

    // ---- dashboard -------------------------------------------------------------------

    HuntCounts counts(UUID tenantId) {
        return jdbc.queryForObject("""
                SELECT count(*) FILTER (WHERE status = 'ACTIVE') AS active,
                       count(*) FILTER (WHERE status = 'CONCLUDED') AS concluded,
                       count(*) FILTER (WHERE outcome = 'THREAT_FOUND') AS threat_found
                  FROM hunts WHERE tenant_id = :tenantId
                """, new MapSqlParameterSource("tenantId", tenantId),
                (rs, n) -> new HuntCounts(rs.getLong("active"), rs.getLong("concluded"), rs.getLong("threat_found")));
    }

    List<DayCount> runsByDay(UUID tenantId, Instant since) {
        return jdbc.query("""
                SELECT (created_at AT TIME ZONE 'UTC')::date AS day, count(*) AS n FROM hunt_runs
                 WHERE tenant_id = :tenantId AND created_at >= :since GROUP BY day ORDER BY day
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("since", ts(since)),
                (rs, n) -> new DayCount(rs.getDate("day").toLocalDate(), rs.getLong("n")));
    }

    long linkCount(UUID tenantId, String table) {
        String sql = switch (table) {
            case "alerts" -> "SELECT count(*) FROM hunt_alerts WHERE tenant_id = :tenantId AND origin = 'RAISED'";
            case "investigations" -> "SELECT count(*) FROM hunt_investigations WHERE tenant_id = :tenantId";
            default -> throw new IllegalArgumentException(table);
        };
        Long n = jdbc.queryForObject(sql, new MapSqlParameterSource("tenantId", tenantId), Long.class);
        return n == null ? 0 : n;
    }

    List<RecentRun> recentRuns(UUID tenantId, int limit) {
        return jdbc.query("""
                SELECT h.id, h.reference, h.title, r.match_count, u.display_name AS run_by_name, r.created_at
                  FROM hunt_runs r JOIN hunts h ON h.id = r.hunt_id LEFT JOIN users u ON u.id = r.run_by
                 WHERE r.tenant_id = :tenantId ORDER BY r.created_at DESC LIMIT :limit
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("limit", limit),
                (rs, n) -> new RecentRun(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("title"),
                        rs.getLong("match_count"), rs.getString("run_by_name"), instant(rs, "created_at")));
    }

    /** Hunted techniques with the number of ACTIVE detection rules mapped to the technique or its sub-techniques. */
    List<TechniqueFocus> techniqueFocus(UUID tenantId, int limit) {
        return jdbc.query("""
                SELECT t.id, t.name, count(DISTINCT x.hunt_id) AS hunts,
                       (SELECT count(DISTINCT r.id) FROM detection_rule_techniques d
                          JOIN detection_rules r ON r.id = d.rule_id
                         WHERE r.tenant_id = :tenantId AND r.status = 'ACTIVE'
                           AND (d.technique_id = t.id OR d.technique_id LIKE t.id || '.%'
                                OR t.id LIKE d.technique_id || '.%')) AS active_rules
                  FROM hunt_techniques x JOIN attack_techniques t ON t.id = x.technique_id
                 WHERE x.tenant_id = :tenantId
                 GROUP BY t.id, t.name ORDER BY hunts DESC, t.id LIMIT :limit
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("limit", limit),
                (rs, n) -> new TechniqueFocus(rs.getString("id"), rs.getString("name"), rs.getLong("hunts"),
                        rs.getLong("active_rules")));
    }

    // ---- helpers -----------------------------------------------------------------------

    private HuntSummary summary(ResultSet rs) throws SQLException {
        String outcome = rs.getString("outcome");
        return new HuntSummary(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("title"),
                HuntStatus.valueOf(rs.getString("status")), outcome == null ? null : Outcome.valueOf(outcome),
                rs.getString("owner_name"), read(rs.getString("techniques"), new TypeReference<List<String>>() {}),
                rs.getLong("run_count"), instant(rs, "last_run_at"),
                rs.getObject("last_match_count") == null ? null : rs.getLong("last_match_count"),
                rs.getLong("alert_count"), rs.getLong("investigation_count"), rs.getLong("rule_count"),
                instant(rs, "updated_at"));
    }

    <T> T read(String text, TypeReference<T> type) {
        try {
            return json.readValue(text, type);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Unreadable JSON column", e);
        }
    }

    private static MapSqlParameterSource ids(UUID tenantId, UUID id) {
        return new MapSqlParameterSource("tenantId", tenantId).addValue("id", id);
    }

    private static Object ts(Instant instant) {
        return instant == null ? null : instant.atOffset(ZoneOffset.UTC);
    }

    private static String escape(String text) {
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }
}

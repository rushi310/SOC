package com.cybersoc.detection;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.api.SortSpec;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.detection.DetectionDtos.CaseResult;
import com.cybersoc.detection.DetectionDtos.Definition;
import com.cybersoc.detection.DetectionDtos.RuleAlert;
import com.cybersoc.detection.DetectionDtos.RuleQuery;
import com.cybersoc.detection.DetectionDtos.RuleSummary;
import com.cybersoc.detection.DetectionDtos.TechniqueRef;
import com.cybersoc.detection.DetectionDtos.TestCaseResponse;
import com.cybersoc.detection.DetectionDtos.TestRunResponse;
import com.cybersoc.detection.DetectionDtos.TimelineEntry;
import com.cybersoc.detection.DetectionDtos.VersionResponse;
import com.cybersoc.detection.DetectionEnums.RuleStatus;
import com.cybersoc.telemetry.TelemetryDtos.AlertGroup;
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
 * Read model of detection engineering, plus the small JDBC writes that are not entities (technique mapping, engine
 * bookkeeping). Every query filters by tenant; sort expressions come from a whitelist. The join to {@code alerts} is
 * read-only display data; alerts are only created through AlertService.
 */
@Repository
class DetectionQueryRepository {

    /** Raw detail row; the service adds actions, capabilities and the deploy gate. */
    record RuleRow(RuleSummary summary, String description, String createdByName, String deployedByName,
                   Instant deployedAt, Instant lastEvaluatedAt, Instant createdAt, long version) {}

    /** A deployed rule the engine evaluates. */
    record ActiveRule(UUID id, UUID tenantId) {}

    /** A rule mapped to a technique, for the coverage matrix. */
    record MappedRule(String techniqueId, UUID id, String reference, String name, RuleStatus status) {}

    static final Map<String, String> SORTS;

    static {
        Map<String, String> sorts = new LinkedHashMap<>();
        sorts.put("updatedAt", "r.updated_at");
        sorts.put("name", "lower(r.name)");
        sorts.put("reference", "r.number");
        sorts.put("severity", Severity.rankSql("v.severity"));
        sorts.put("status", RuleStatus.rankSql("r.status"));
        SORTS = Map.copyOf(sorts);
    }

    private static final String SELECT = """
            SELECT r.id, r.reference, r.name, r.status, v.severity, r.latest_version, r.deployed_version, r.updated_at,
                   o.display_name AS owner_name,
                   (SELECT t.passed FROM detection_rule_tests t
                     WHERE t.rule_id = r.id AND t.version_no = r.latest_version
                     ORDER BY t.created_at DESC LIMIT 1) AS latest_passed,
                   (SELECT count(*) FROM detection_alerts a WHERE a.rule_id = r.id AND a.created_at >= :since) AS alerts_7d,
                   (SELECT max(a.created_at) FROM detection_alerts a WHERE a.rule_id = r.id) AS last_alert_at,
                   COALESCE((SELECT json_agg(x.technique_id ORDER BY x.technique_id)::text
                               FROM detection_rule_techniques x WHERE x.rule_id = r.id), '[]') AS techniques
              FROM detection_rules r
              JOIN detection_rule_versions v ON v.rule_id = r.id AND v.version_no = r.latest_version
              LEFT JOIN users o ON o.id = r.owner_id
            """;

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;

    DetectionQueryRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    // ---- rules ---------------------------------------------------------------------------

    PageResponse<RuleSummary> search(UUID tenantId, RuleQuery q, Instant since) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId).addValue("since", ts(since));
        List<String> clauses = new ArrayList<>(List.of("r.tenant_id = :tenantId"));
        if (q.q() != null && !q.q().isBlank()) {
            clauses.add("(lower(r.name) LIKE :q ESCAPE '\\' OR lower(r.reference) LIKE :q ESCAPE '\\'"
                    + " OR lower(coalesce(r.description, '')) LIKE :q ESCAPE '\\')");
            params.addValue("q", "%" + escape(q.q().trim().toLowerCase()) + "%");
        }
        if (q.status() != null && !q.status().isEmpty()) {
            clauses.add("r.status IN (:status)");
            params.addValue("status", q.status().stream().map(Enum::name).toList());
        }
        if (q.severity() != null && !q.severity().isEmpty()) {
            clauses.add("v.severity IN (:severity)");
            params.addValue("severity", q.severity().stream().map(Enum::name).toList());
        }
        if (q.technique() != null && !q.technique().isBlank()) {
            clauses.add("EXISTS (SELECT 1 FROM detection_rule_techniques x WHERE x.rule_id = r.id"
                    + " AND (x.technique_id = :technique OR x.technique_id LIKE :techniquePrefix))");
            String technique = q.technique().trim().toUpperCase();
            params.addValue("technique", technique).addValue("techniquePrefix", technique + ".%");
        }
        String where = " WHERE " + String.join(" AND ", clauses);
        SortSpec sort = SortSpec.parse(q.sort(), SORTS, "updatedAt", false);
        Long total = jdbc.queryForObject("SELECT count(*) FROM detection_rules r JOIN detection_rule_versions v"
                + " ON v.rule_id = r.id AND v.version_no = r.latest_version" + where, params, Long.class);
        params.addValue("limit", q.size()).addValue("offset", (long) q.page() * q.size());
        List<RuleSummary> content = jdbc.query(SELECT + where + " ORDER BY " + sort.orderBy("r.number DESC")
                + " LIMIT :limit OFFSET :offset", params, (rs, n) -> summary(rs));
        long count = total == null ? 0 : total;
        return new PageResponse<>(content, q.page(), q.size(), count, (int) ((count + q.size() - 1) / q.size()));
    }

    Optional<RuleRow> detail(UUID tenantId, UUID ruleId, Instant since) {
        String sql = """
                SELECT s.*, d.description, d.deployed_at, d.last_evaluated_at, d.created_at, d.version,
                       c.display_name AS created_by_name, p.display_name AS deployed_by_name
                  FROM (""" + SELECT + """
                         WHERE r.tenant_id = :tenantId AND r.id = :id) s
                  JOIN detection_rules d ON d.id = s.id
                  LEFT JOIN users c ON c.id = d.created_by
                  LEFT JOIN users p ON p.id = d.deployed_by
                """;
        return jdbc.query(sql, ids(tenantId, ruleId).addValue("since", ts(since)),
                (rs, n) -> new RuleRow(summary(rs), rs.getString("description"), rs.getString("created_by_name"),
                        rs.getString("deployed_by_name"), instant(rs, "deployed_at"),
                        instant(rs, "last_evaluated_at"), instant(rs, "created_at"), rs.getLong("version")))
                .stream().findFirst();
    }

    Optional<Definition> definition(UUID ruleId, int versionNo) {
        return jdbc.query(VERSION_SELECT + " WHERE v.rule_id = :id AND v.version_no = :no",
                new MapSqlParameterSource("id", ruleId).addValue("no", versionNo),
                (rs, n) -> definition(rs)).stream().findFirst();
    }

    List<VersionResponse> versions(UUID ruleId, Integer deployedVersion) {
        return jdbc.query(VERSION_SELECT.replace("SELECT v.version_no", """
                        SELECT (SELECT t.passed FROM detection_rule_tests t
                                 WHERE t.rule_id = v.rule_id AND t.version_no = v.version_no
                                 ORDER BY t.created_at DESC LIMIT 1) AS test_passed,
                               (SELECT max(t.created_at) FROM detection_rule_tests t
                                 WHERE t.rule_id = v.rule_id AND t.version_no = v.version_no) AS tested_at,
                               v.version_no""") + " WHERE v.rule_id = :id ORDER BY v.version_no DESC",
                new MapSqlParameterSource("id", ruleId),
                (rs, n) -> {
                    Definition definition = definition(rs);
                    return new VersionResponse(definition,
                            deployedVersion != null && deployedVersion == definition.versionNo(),
                            (Boolean) rs.getObject("test_passed"), instant(rs, "tested_at"));
                });
    }

    private static final String VERSION_SELECT = """
            SELECT v.version_no, v.query, v.group_by::text AS group_by, v.threshold, v.window_minutes, v.severity,
                   v.change_note, u.display_name AS created_by_name, v.created_at
              FROM detection_rule_versions v
              LEFT JOIN users u ON u.id = v.created_by
            """;

    private Definition definition(ResultSet rs) throws SQLException {
        return new Definition(rs.getInt("version_no"), rs.getString("query"),
                read(rs.getString("group_by"), new TypeReference<List<String>>() {}), rs.getInt("threshold"),
                rs.getInt("window_minutes"), Severity.valueOf(rs.getString("severity")), rs.getString("change_note"),
                rs.getString("created_by_name"), instant(rs, "created_at"));
    }

    // ---- technique mapping ------------------------------------------------------------

    List<TechniqueRef> techniques(UUID ruleId) {
        return jdbc.query("""
                SELECT t.id, t.name FROM detection_rule_techniques x JOIN attack_techniques t ON t.id = x.technique_id
                 WHERE x.rule_id = :id ORDER BY t.id
                """, new MapSqlParameterSource("id", ruleId),
                (rs, n) -> new TechniqueRef(rs.getString("id"), rs.getString("name")));
    }

    void replaceTechniques(UUID tenantId, UUID ruleId, List<String> techniqueIds) {
        MapSqlParameterSource params = ids(tenantId, ruleId);
        jdbc.update("DELETE FROM detection_rule_techniques WHERE rule_id = :id AND tenant_id = :tenantId", params);
        for (String techniqueId : techniqueIds) {
            jdbc.update("""
                    INSERT INTO detection_rule_techniques (tenant_id, rule_id, technique_id)
                    VALUES (:tenantId, :id, :technique)
                    """, ids(tenantId, ruleId).addValue("technique", techniqueId));
        }
    }

    // ---- tests -----------------------------------------------------------------------

    List<TestCaseResponse> testCases(UUID ruleId) {
        return jdbc.query("""
                SELECT c.id, c.name, c.event::text AS event, c.expect_match, u.display_name AS created_by_name,
                       c.created_at
                  FROM detection_rule_test_cases c LEFT JOIN users u ON u.id = c.created_by
                 WHERE c.rule_id = :id ORDER BY c.created_at, c.id
                """, new MapSqlParameterSource("id", ruleId),
                (rs, n) -> new TestCaseResponse(rs.getObject("id", UUID.class), rs.getString("name"),
                        read(rs.getString("event"), new TypeReference<Map<String, Object>>() {}),
                        rs.getBoolean("expect_match"), rs.getString("created_by_name"), instant(rs, "created_at")));
    }

    List<TestRunResponse> testRuns(UUID ruleId, UUID runId, int limit) {
        MapSqlParameterSource params = new MapSqlParameterSource("id", ruleId).addValue("limit", limit);
        String filter = "";
        if (runId != null) {
            filter = " AND t.id = :runId";
            params.addValue("runId", runId);
        }
        return jdbc.query("""
                SELECT t.id, t.version_no, t.passed, t.cases_total, t.cases_passed, t.case_results::text AS cases,
                       t.backtest_from, t.backtest_to, t.backtest_matches, t.backtest_alerts,
                       t.backtest_samples::text AS samples, u.display_name AS run_by_name, t.created_at
                  FROM detection_rule_tests t LEFT JOIN users u ON u.id = t.run_by
                 WHERE t.rule_id = :id""" + filter + " ORDER BY t.created_at DESC LIMIT :limit", params,
                (rs, n) -> new TestRunResponse(rs.getObject("id", UUID.class), rs.getInt("version_no"),
                        rs.getBoolean("passed"), rs.getInt("cases_total"), rs.getInt("cases_passed"),
                        read(rs.getString("cases"), new TypeReference<List<CaseResult>>() {}),
                        instant(rs, "backtest_from"), instant(rs, "backtest_to"), rs.getLong("backtest_matches"),
                        rs.getInt("backtest_alerts"),
                        read(rs.getString("samples"), new TypeReference<List<AlertGroup>>() {}),
                        rs.getString("run_by_name"), instant(rs, "created_at")));
    }

    // ---- alerts and engine bookkeeping ------------------------------------------------

    List<RuleAlert> alerts(UUID tenantId, UUID ruleId, int limit) {
        return jdbc.query("""
                SELECT a.id, a.reference, a.title, a.severity, a.status, d.version_no, d.group_key, d.event_count,
                       d.first_event_at, d.last_event_at, d.created_at
                  FROM detection_alerts d JOIN alerts a ON a.id = d.alert_id
                 WHERE d.tenant_id = :tenantId AND d.rule_id = :id
                 ORDER BY d.created_at DESC LIMIT :limit
                """, ids(tenantId, ruleId).addValue("limit", limit),
                (rs, n) -> new RuleAlert(rs.getObject("id", UUID.class), rs.getString("reference"),
                        rs.getString("title"), Severity.valueOf(rs.getString("severity")), rs.getString("status"),
                        rs.getInt("version_no"), rs.getString("group_key"), rs.getLong("event_count"),
                        instant(rs, "first_event_at"), instant(rs, "last_event_at"), instant(rs, "created_at")));
    }

    List<ActiveRule> activeRules() {
        return jdbc.query("SELECT id, tenant_id FROM detection_rules WHERE status = 'ACTIVE' ORDER BY number",
                (rs, n) -> new ActiveRule(rs.getObject("id", UUID.class), rs.getObject("tenant_id", UUID.class)));
    }

    /** Whether the rule already alerted for this group since {@code since} (suppression within the window). */
    boolean alertedSince(UUID ruleId, String groupKey, Instant since) {
        Boolean exists = jdbc.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM detection_alerts
                                WHERE rule_id = :id AND group_key = :key AND created_at >= :since)
                """, new MapSqlParameterSource("id", ruleId).addValue("key", groupKey).addValue("since", ts(since)),
                Boolean.class);
        return Boolean.TRUE.equals(exists);
    }

    @SuppressWarnings("java:S107")
    void recordAlert(UUID tenantId, UUID alertId, UUID ruleId, int versionNo, String groupKey, AlertGroup group,
                     Instant now) {
        jdbc.update("""
                INSERT INTO detection_alerts (tenant_id, alert_id, rule_id, version_no, group_key, event_count,
                                              window_start, first_event_at, last_event_at, created_at)
                VALUES (:tenantId, :alertId, :ruleId, :versionNo, :groupKey, :count, :windowStart, :first, :last, :now)
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("alertId", alertId)
                .addValue("ruleId", ruleId).addValue("versionNo", versionNo).addValue("groupKey", groupKey)
                .addValue("count", group.count()).addValue("windowStart", ts(group.windowStart()))
                .addValue("first", ts(group.firstSeen())).addValue("last", ts(group.lastSeen()))
                .addValue("now", ts(now)));
    }

    void markEvaluated(UUID ruleId, Instant at) {
        jdbc.update("UPDATE detection_rules SET last_evaluated_at = :at WHERE id = :id",
                new MapSqlParameterSource("id", ruleId).addValue("at", ts(at)));
    }

    // ---- timeline and coverage ---------------------------------------------------------

    List<TimelineEntry> timeline(UUID tenantId, UUID ruleId) {
        return jdbc.query("""
                SELECT e.id, e.event_type, e.actor_user_id, u.display_name AS actor_name, e.summary,
                       e.details::text AS details, e.created_at
                  FROM detection_rule_events e LEFT JOIN users u ON u.id = e.actor_user_id
                 WHERE e.tenant_id = :tenantId AND e.rule_id = :id
                 ORDER BY e.created_at DESC, e.id DESC
                """, ids(tenantId, ruleId),
                (rs, n) -> new TimelineEntry(rs.getObject("id", UUID.class), rs.getString("event_type"),
                        rs.getObject("actor_user_id", UUID.class), rs.getString("actor_name"), rs.getString("summary"),
                        rs.getString("details") == null ? Map.of()
                                : read(rs.getString("details"), new TypeReference<Map<String, Object>>() {}),
                        instant(rs, "created_at")));
    }

    /** Every non-deprecated rule of the tenant with the techniques it maps to. */
    List<MappedRule> mappedRules(UUID tenantId) {
        return jdbc.query("""
                SELECT x.technique_id, r.id, r.reference, r.name, r.status
                  FROM detection_rule_techniques x JOIN detection_rules r ON r.id = x.rule_id
                 WHERE r.tenant_id = :tenantId AND r.status <> 'DEPRECATED'
                 ORDER BY r.number
                """, new MapSqlParameterSource("tenantId", tenantId),
                (rs, n) -> new MappedRule(rs.getString("technique_id"), rs.getObject("id", UUID.class),
                        rs.getString("reference"), rs.getString("name"), RuleStatus.valueOf(rs.getString("status"))));
    }

    /** Rule counts by status for the tenant (deprecated rules excluded). */
    Map<RuleStatus, Integer> ruleCounts(UUID tenantId) {
        Map<RuleStatus, Integer> counts = new LinkedHashMap<>();
        jdbc.query("SELECT status, count(*) AS n FROM detection_rules WHERE tenant_id = :tenantId GROUP BY status",
                new MapSqlParameterSource("tenantId", tenantId),
                rs -> {
                    counts.put(RuleStatus.valueOf(rs.getString("status")), rs.getInt("n"));
                });
        return counts;
    }

    // ---- helpers -----------------------------------------------------------------------

    private RuleSummary summary(ResultSet rs) throws SQLException {
        int latest = rs.getInt("latest_version");
        Integer deployed = (Integer) rs.getObject("deployed_version");
        return new RuleSummary(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("name"),
                RuleStatus.valueOf(rs.getString("status")), Severity.valueOf(rs.getString("severity")), latest,
                deployed, deployed != null && deployed < latest,
                read(rs.getString("techniques"), new TypeReference<List<String>>() {}), rs.getString("owner_name"),
                (Boolean) rs.getObject("latest_passed"), rs.getLong("alerts_7d"), instant(rs, "last_alert_at"),
                instant(rs, "updated_at"));
    }

    private <T> T read(String text, TypeReference<T> type) {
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

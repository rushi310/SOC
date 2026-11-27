package com.cybersoc.intel;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.api.SortSpec;
import com.cybersoc.common.domain.ObservableNormalizer.HashAlgorithm;
import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.intel.IntelDtos.ActorSummary;
import com.cybersoc.intel.IntelDtos.AlertIndicator;
import com.cybersoc.intel.IntelDtos.CampaignSummary;
import com.cybersoc.intel.IntelDtos.EnrichmentResponse;
import com.cybersoc.intel.IntelDtos.IndicatorAlert;
import com.cybersoc.intel.IntelDtos.IndicatorInvestigation;
import com.cybersoc.intel.IntelDtos.IndicatorQuery;
import com.cybersoc.intel.IntelDtos.IndicatorReport;
import com.cybersoc.intel.IntelDtos.IndicatorSummary;
import com.cybersoc.intel.IntelDtos.ReportQuery;
import com.cybersoc.intel.IntelDtos.ReportSummary;
import com.cybersoc.intel.IntelEnums.AlertMatch;
import com.cybersoc.intel.IntelEnums.CampaignStatus;
import com.cybersoc.intel.IntelEnums.IndicatorStatus;
import com.cybersoc.intel.IntelEnums.IntelVerdict;
import com.cybersoc.intel.IntelEnums.Motivation;
import com.cybersoc.intel.IntelEnums.ReportStatus;
import com.cybersoc.intel.IntelEnums.ScoreSource;
import com.cybersoc.intel.IntelEnums.Sophistication;
import com.cybersoc.intel.IntelEnums.Tlp;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.Date;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * Read model of threat intelligence. Every query filters by {@code tenant_id}; sort expressions come from a
 * whitelist; the verdict is computed with the same rule as {@link IndicatorScoring}. Joins to alerts and
 * investigations are read-only (display data).
 */
@Repository
class IntelQueryRepository {

    /** Detail-only columns of an indicator; the service assembles the response. */
    record IndicatorRow(IndicatorSummary summary, String description, Instant firstSeen, Instant lastSeen,
                        Instant expiresAt, String createdByName, Instant createdAt, long version) {}

    record ActorRow(ActorSummary summary, String description, String createdByName, Instant createdAt, long version) {}

    record CampaignRow(CampaignSummary summary, String objective, String description, String createdByName,
                       Instant createdAt, long version) {}

    record ReportRow(ReportSummary summary, String body, String reportSummary, UUID actorId, UUID campaignId,
                     Instant createdAt, long version) {}

    static final String VERDICT = IndicatorScoring.verdictSql("n.reputation", "n.score_source");

    static final Map<String, String> INDICATOR_SORTS;

    static {
        Map<String, String> sorts = new LinkedHashMap<>();
        sorts.put("updatedAt", "n.updated_at");
        sorts.put("reputation", "n.reputation");
        sorts.put("confidence", "n.confidence");
        sorts.put("value", "lower(n.value)");
        sorts.put("type", "n.type");
        sorts.put("lastEnrichedAt", "coalesce(n.last_enriched_at, 'epoch'::timestamptz)");
        INDICATOR_SORTS = Map.copyOf(sorts);
    }

    private static final String INDICATOR_SELECT = """
            SELECT n.*, n.tags::text AS tags_json, a.name AS actor_name, c.name AS campaign_name,
                   u.display_name AS created_by_name,
                   (SELECT count(*) FROM indicator_alerts l WHERE l.indicator_id = n.id) AS alert_count,
                   (SELECT count(*) FROM investigation_indicators l WHERE l.indicator_id = n.id) AS investigation_count
              FROM indicators n
              LEFT JOIN threat_actors a ON a.id = n.actor_id
              LEFT JOIN campaigns c     ON c.id = n.campaign_id
              LEFT JOIN users u         ON u.id = n.created_by
            """;

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;
    private final Clock clock;

    IntelQueryRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json, Clock clock) {
        this.jdbc = jdbc;
        this.json = json;
        this.clock = clock;
    }

    // ---- indicators ----------------------------------------------------------------

    PageResponse<IndicatorSummary> searchIndicators(UUID tenantId, IndicatorQuery q) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        List<String> clauses = new ArrayList<>(List.of("n.tenant_id = :tenantId"));
        if (q.text() != null && !q.text().isBlank()) {
            params.addValue("contains", "%" + escapeLike(q.text().trim()) + "%");
            clauses.add("(n.value ILIKE :contains ESCAPE '\\' OR n.description ILIKE :contains ESCAPE '\\'"
                    + " OR n.tags::text ILIKE :contains ESCAPE '\\')");
        }
        in(clauses, params, "n.type", "types", q.types());
        in(clauses, params, "n.status", "statuses", q.statuses());
        in(clauses, params, "n.tlp", "tlps", q.tlps());
        in(clauses, params, VERDICT, "verdicts", q.verdicts());
        if (q.actorId() != null) {
            params.addValue("actorId", q.actorId());
            clauses.add("n.actor_id = :actorId");
        }
        if (q.campaignId() != null) {
            params.addValue("campaignId", q.campaignId());
            clauses.add("n.campaign_id = :campaignId");
        }
        String where = " WHERE " + String.join(" AND ", clauses) + " ";
        SortSpec sort = SortSpec.parse(q.sort(), INDICATOR_SORTS, "updatedAt", false);
        long total = jdbc.queryForObject("SELECT count(*) FROM indicators n " + where, params, Long.class);
        params.addValue("limit", q.size()).addValue("offset", (long) q.page() * q.size());
        List<IndicatorSummary> content = jdbc.query(INDICATOR_SELECT + where + " ORDER BY " + sort.orderBy("n.id")
                + " LIMIT :limit OFFSET :offset", params, (rs, i) -> indicator(rs));
        return new PageResponse<>(content, q.page(), q.size(), total, (int) ((total + q.size() - 1) / q.size()));
    }

    Optional<IndicatorRow> indicator(UUID tenantId, UUID indicatorId) {
        return jdbc.query(INDICATOR_SELECT + " WHERE n.tenant_id = :tenantId AND n.id = :id", ids(tenantId, indicatorId),
                (rs, i) -> new IndicatorRow(indicator(rs), rs.getString("description"), instant(rs, "first_seen"),
                        instant(rs, "last_seen"), instant(rs, "expires_at"), rs.getString("created_by_name"),
                        instant(rs, "created_at"), rs.getLong("version"))).stream().findFirst();
    }

    List<IndicatorSummary> indicatorsOfReport(UUID tenantId, UUID reportId) {
        return jdbc.query(INDICATOR_SELECT + """
                 WHERE n.tenant_id = :tenantId
                   AND n.id IN (SELECT r.indicator_id FROM intel_report_indicators r WHERE r.report_id = :id)
                 ORDER BY n.reputation DESC, n.value
                """, ids(tenantId, reportId), (rs, i) -> indicator(rs));
    }

    Map<UUID, String> indicatorValues(UUID tenantId, Collection<UUID> indicatorIds) {
        Map<UUID, String> values = new HashMap<>();
        if (indicatorIds.isEmpty()) {
            return values;
        }
        jdbc.query("SELECT id, value FROM indicators WHERE tenant_id = :tenantId AND id IN (:ids)",
                new MapSqlParameterSource("tenantId", tenantId).addValue("ids", indicatorIds),
                rs -> {
                    values.put(rs.getObject("id", UUID.class), rs.getString("value"));
                });
        return values;
    }

    List<EnrichmentResponse> enrichments(UUID tenantId, UUID indicatorId) {
        return jdbc.query("""
                SELECT e.*, e.details::text AS details_json, u.display_name AS requested_by_name
                  FROM indicator_enrichments e
                  LEFT JOIN users u ON u.id = e.requested_by
                 WHERE e.tenant_id = :tenantId AND e.indicator_id = :id
                 ORDER BY e.created_at DESC, e.provider
                 LIMIT 200
                """, ids(tenantId, indicatorId),
                (rs, i) -> new EnrichmentResponse(rs.getObject("id", UUID.class), rs.getString("provider"),
                        IntelVerdict.valueOf(rs.getString("verdict")), (Integer) rs.getObject("score"),
                        rs.getString("summary"), map(rs.getString("details_json")), rs.getBoolean("simulated"),
                        rs.getString("requested_by_name"), instant(rs, "created_at")));
    }

    /** The most recent score of each provider that gave one (input for re-scoring without a new lookup). */
    Map<String, Integer> latestScores(UUID tenantId, UUID indicatorId) {
        Map<String, Integer> scores = new HashMap<>();
        jdbc.query("""
                SELECT DISTINCT ON (provider) provider, score
                  FROM indicator_enrichments
                 WHERE tenant_id = :tenantId AND indicator_id = :id
                 ORDER BY provider, created_at DESC
                """, ids(tenantId, indicatorId), rs -> {
                    Object score = rs.getObject("score");
                    if (score != null) {
                        scores.put(rs.getString("provider"), ((Number) score).intValue());
                    }
                });
        return scores;
    }

    /** Linked alerts first, then (for IP indicators) alerts whose source or destination IP is the indicator. */
    List<IndicatorAlert> alerts(UUID tenantId, UUID indicatorId, ObservableType type, String value) {
        boolean ip = type == ObservableType.IP_ADDRESS;
        MapSqlParameterSource params = ids(tenantId, indicatorId).addValue("ip", value);
        String sql = """
                SELECT a.id, a.reference, a.title, a.severity, a.status, host(a.source_ip) AS source_ip,
                       host(a.destination_ip) AS destination_ip, a.detected_at, l.linked_at,
                       u.display_name AS linked_by_name, (l.alert_id IS NOT NULL) AS linked,
                       (host(a.source_ip) = :ip) AS source_match
                  FROM alerts a
                  LEFT JOIN indicator_alerts l ON l.alert_id = a.id AND l.indicator_id = :id
                  LEFT JOIN users u ON u.id = l.linked_by
                 WHERE a.tenant_id = :tenantId AND (l.alert_id IS NOT NULL
                """ + (ip ? " OR a.source_ip = CAST(:ip AS inet) OR a.destination_ip = CAST(:ip AS inet)" : "") + """
                 )
                 ORDER BY (l.alert_id IS NULL), a.detected_at DESC
                 LIMIT 100
                """;
        return jdbc.query(sql, params, (rs, i) -> new IndicatorAlert(rs.getObject("id", UUID.class),
                rs.getString("reference"), rs.getString("title"), Severity.valueOf(rs.getString("severity")),
                rs.getString("status"), rs.getString("source_ip"), rs.getString("destination_ip"),
                instant(rs, "detected_at"),
                rs.getBoolean("linked") ? AlertMatch.LINKED
                        : rs.getBoolean("source_match") ? AlertMatch.SOURCE_IP : AlertMatch.DESTINATION_IP,
                rs.getString("linked_by_name"), instant(rs, "linked_at")));
    }

    List<IndicatorInvestigation> investigations(UUID tenantId, UUID indicatorId) {
        return jdbc.query("""
                SELECT v.id, v.reference, v.title, v.status, v.verdict, l.linked_at
                  FROM investigation_indicators l
                  JOIN investigations v ON v.id = l.investigation_id AND v.tenant_id = l.tenant_id
                 WHERE l.tenant_id = :tenantId AND l.indicator_id = :id
                 ORDER BY l.linked_at DESC
                """, ids(tenantId, indicatorId),
                (rs, i) -> new IndicatorInvestigation(rs.getObject("id", UUID.class), rs.getString("reference"),
                        rs.getString("title"), rs.getString("status"), rs.getString("verdict"), instant(rs, "linked_at")));
    }

    List<IndicatorReport> reportsOfIndicator(UUID tenantId, UUID indicatorId, boolean includeDrafts) {
        return jdbc.query("""
                SELECT r.id, r.reference, r.title, r.status, r.published_at
                  FROM intel_report_indicators x
                  JOIN intel_reports r ON r.id = x.report_id AND r.tenant_id = x.tenant_id
                 WHERE x.tenant_id = :tenantId AND x.indicator_id = :id
                """ + (includeDrafts ? "" : " AND r.status = 'PUBLISHED'") + " ORDER BY r.number DESC",
                ids(tenantId, indicatorId),
                (rs, i) -> new IndicatorReport(rs.getObject("id", UUID.class), rs.getString("reference"),
                        rs.getString("title"), ReportStatus.valueOf(rs.getString("status")), instant(rs, "published_at")));
    }

    /** Indicators linked to an alert, plus IP indicators equal to its source or destination IP. */
    List<AlertIndicator> forAlert(UUID tenantId, UUID alertId) {
        return jdbc.query("""
                SELECT n.id, n.type, n.value, n.reputation, n.score_source, n.status, n.tlp,
                       EXISTS (SELECT 1 FROM indicator_alerts l WHERE l.indicator_id = n.id AND l.alert_id = a.id) AS linked,
                       (n.value = host(a.source_ip)) AS source_match
                  FROM alerts a
                  JOIN indicators n ON n.tenant_id = a.tenant_id
                 WHERE a.tenant_id = :tenantId AND a.id = :id
                   AND (EXISTS (SELECT 1 FROM indicator_alerts l WHERE l.indicator_id = n.id AND l.alert_id = a.id)
                        OR (n.type = 'IP_ADDRESS' AND n.value IN (host(a.source_ip), host(a.destination_ip))))
                 ORDER BY n.reputation DESC, n.value
                """, ids(tenantId, alertId),
                (rs, i) -> new AlertIndicator(rs.getObject("id", UUID.class), ObservableType.valueOf(rs.getString("type")),
                        rs.getString("value"), rs.getInt("reputation"),
                        IndicatorScoring.verdict(rs.getInt("reputation"), ScoreSource.valueOf(rs.getString("score_source"))),
                        IndicatorStatus.valueOf(rs.getString("status")), Tlp.valueOf(rs.getString("tlp")),
                        rs.getBoolean("linked") ? AlertMatch.LINKED
                                : rs.getBoolean("source_match") ? AlertMatch.SOURCE_IP : AlertMatch.DESTINATION_IP));
    }

    // ---- actors and campaigns ------------------------------------------------------

    private static final String ACTOR_SELECT = """
            SELECT t.*, t.aliases::text AS aliases_json, u.display_name AS created_by_name,
                   (SELECT count(*) FROM campaigns c WHERE c.actor_id = t.id) AS campaign_count,
                   (SELECT count(*) FROM indicators n WHERE n.actor_id = t.id) AS indicator_count
              FROM threat_actors t
              LEFT JOIN users u ON u.id = t.created_by
            """;

    List<ActorSummary> actors(UUID tenantId, String text) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        String where = " WHERE t.tenant_id = :tenantId";
        if (text != null && !text.isBlank()) {
            params.addValue("contains", "%" + escapeLike(text.trim()) + "%");
            where += " AND (t.name ILIKE :contains ESCAPE '\\' OR t.aliases::text ILIKE :contains ESCAPE '\\')";
        }
        return jdbc.query(ACTOR_SELECT + where + " ORDER BY lower(t.name) LIMIT 500", params, (rs, i) -> actor(rs));
    }

    Optional<ActorRow> actor(UUID tenantId, UUID actorId) {
        return jdbc.query(ACTOR_SELECT + " WHERE t.tenant_id = :tenantId AND t.id = :id", ids(tenantId, actorId),
                (rs, i) -> new ActorRow(actor(rs), rs.getString("description"), rs.getString("created_by_name"),
                        instant(rs, "created_at"), rs.getLong("version"))).stream().findFirst();
    }

    private static final String CAMPAIGN_SELECT = """
            SELECT c.*, t.name AS actor_name, u.display_name AS created_by_name,
                   (SELECT count(*) FROM indicators n WHERE n.campaign_id = c.id) AS indicator_count
              FROM campaigns c
              LEFT JOIN threat_actors t ON t.id = c.actor_id
              LEFT JOIN users u ON u.id = c.created_by
            """;

    List<CampaignSummary> campaigns(UUID tenantId, String text, UUID actorId) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        String where = " WHERE c.tenant_id = :tenantId";
        if (text != null && !text.isBlank()) {
            params.addValue("contains", "%" + escapeLike(text.trim()) + "%");
            where += " AND (c.name ILIKE :contains ESCAPE '\\' OR c.objective ILIKE :contains ESCAPE '\\')";
        }
        if (actorId != null) {
            params.addValue("actorId", actorId);
            where += " AND c.actor_id = :actorId";
        }
        return jdbc.query(CAMPAIGN_SELECT + where + " ORDER BY lower(c.name) LIMIT 500", params, (rs, i) -> campaign(rs));
    }

    Optional<CampaignRow> campaign(UUID tenantId, UUID campaignId) {
        return jdbc.query(CAMPAIGN_SELECT + " WHERE c.tenant_id = :tenantId AND c.id = :id", ids(tenantId, campaignId),
                (rs, i) -> new CampaignRow(campaign(rs), rs.getString("objective"), rs.getString("description"),
                        rs.getString("created_by_name"), instant(rs, "created_at"), rs.getLong("version")))
                .stream().findFirst();
    }

    // ---- reports -------------------------------------------------------------------

    private static final String REPORT_SELECT = """
            SELECT r.*, t.name AS actor_name, c.name AS campaign_name, u.display_name AS author_name,
                   (SELECT count(*) FROM intel_report_indicators x WHERE x.report_id = r.id) AS indicator_count
              FROM intel_reports r
              LEFT JOIN threat_actors t ON t.id = r.actor_id
              LEFT JOIN campaigns c     ON c.id = r.campaign_id
              LEFT JOIN users u         ON u.id = r.author_id
            """;

    /** Drafts are only visible to people who can write reports ({@code includeDrafts}). */
    PageResponse<ReportSummary> searchReports(UUID tenantId, ReportQuery q, boolean includeDrafts) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        List<String> clauses = new ArrayList<>(List.of("r.tenant_id = :tenantId"));
        if (!includeDrafts) {
            clauses.add("r.status = 'PUBLISHED'");
        }
        if (q.text() != null && !q.text().isBlank()) {
            params.addValue("contains", "%" + escapeLike(q.text().trim()) + "%");
            clauses.add("(r.reference ILIKE :contains ESCAPE '\\' OR r.title ILIKE :contains ESCAPE '\\')");
        }
        in(clauses, params, "r.status", "statuses", q.statuses());
        String where = " WHERE " + String.join(" AND ", clauses) + " ";
        long total = jdbc.queryForObject("SELECT count(*) FROM intel_reports r " + where, params, Long.class);
        params.addValue("limit", q.size()).addValue("offset", (long) q.page() * q.size());
        List<ReportSummary> content = jdbc.query(REPORT_SELECT + where
                + " ORDER BY r.updated_at DESC, r.number DESC LIMIT :limit OFFSET :offset", params, (rs, i) -> report(rs));
        return new PageResponse<>(content, q.page(), q.size(), total, (int) ((total + q.size() - 1) / q.size()));
    }

    Optional<ReportRow> report(UUID tenantId, UUID reportId) {
        return jdbc.query(REPORT_SELECT + " WHERE r.tenant_id = :tenantId AND r.id = :id", ids(tenantId, reportId),
                (rs, i) -> new ReportRow(report(rs), rs.getString("body"), rs.getString("summary"),
                        rs.getObject("actor_id", UUID.class), rs.getObject("campaign_id", UUID.class),
                        instant(rs, "created_at"), rs.getLong("version"))).stream().findFirst();
    }

    // ---- row mappers ---------------------------------------------------------------

    private IndicatorSummary indicator(ResultSet rs) throws SQLException {
        int reputation = rs.getInt("reputation");
        ScoreSource source = ScoreSource.valueOf(rs.getString("score_source"));
        IndicatorStatus status = IndicatorStatus.valueOf(rs.getString("status"));
        Instant expiresAt = instant(rs, "expires_at");
        boolean expired = status == IndicatorStatus.EXPIRED
                || (status == IndicatorStatus.ACTIVE && expiresAt != null && expiresAt.isBefore(clock.instant()));
        String hash = rs.getString("hash_algorithm");
        return new IndicatorSummary(rs.getObject("id", UUID.class), ObservableType.valueOf(rs.getString("type")),
                rs.getString("value"), hash == null ? null : HashAlgorithm.valueOf(hash), reputation,
                rs.getInt("confidence"), source, IndicatorScoring.verdict(reputation, source), status, expired,
                Tlp.valueOf(rs.getString("tlp")), rs.getString("source"), list(rs.getString("tags_json")),
                rs.getObject("actor_id", UUID.class), rs.getString("actor_name"), rs.getObject("campaign_id", UUID.class),
                rs.getString("campaign_name"), rs.getInt("alert_count"), rs.getInt("investigation_count"),
                instant(rs, "last_enriched_at"), instant(rs, "updated_at"));
    }

    private ActorSummary actor(ResultSet rs) throws SQLException {
        return new ActorSummary(rs.getObject("id", UUID.class), rs.getString("name"), list(rs.getString("aliases_json")),
                Motivation.valueOf(rs.getString("motivation")), Sophistication.valueOf(rs.getString("sophistication")),
                date(rs, "first_seen"), date(rs, "last_seen"), rs.getInt("campaign_count"), rs.getInt("indicator_count"),
                instant(rs, "updated_at"));
    }

    private static CampaignSummary campaign(ResultSet rs) throws SQLException {
        return new CampaignSummary(rs.getObject("id", UUID.class), rs.getString("name"),
                rs.getObject("actor_id", UUID.class), rs.getString("actor_name"),
                CampaignStatus.valueOf(rs.getString("status")), date(rs, "first_seen"), date(rs, "last_seen"),
                rs.getInt("indicator_count"), instant(rs, "updated_at"));
    }

    private static ReportSummary report(ResultSet rs) throws SQLException {
        return new ReportSummary(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("title"),
                Tlp.valueOf(rs.getString("tlp")), ReportStatus.valueOf(rs.getString("status")), rs.getString("actor_name"),
                rs.getString("campaign_name"), rs.getString("author_name"), rs.getInt("indicator_count"),
                instant(rs, "published_at"), instant(rs, "updated_at"));
    }

    // ---- helpers -------------------------------------------------------------------

    private static void in(List<String> clauses, MapSqlParameterSource params, String expression, String name,
                           List<? extends Enum<?>> values) {
        if (values != null && !values.isEmpty()) {
            params.addValue(name, values.stream().map(Enum::name).toList());
            clauses.add(expression + " IN (:" + name + ")");
        }
    }

    private List<String> list(String jsonArray) {
        if (jsonArray == null) {
            return List.of();
        }
        try {
            return json.readValue(jsonArray, new TypeReference<List<String>>() {});
        } catch (Exception e) {
            return List.of();
        }
    }

    private Map<String, Object> map(String jsonObject) {
        if (jsonObject == null) {
            return Map.of();
        }
        try {
            return json.readValue(jsonObject, new TypeReference<Map<String, Object>>() {});
        } catch (Exception e) {
            return Map.of();
        }
    }

    private static MapSqlParameterSource ids(UUID tenantId, UUID id) {
        return new MapSqlParameterSource("tenantId", tenantId).addValue("id", id);
    }

    static String escapeLike(String text) {
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }

    private static LocalDate date(ResultSet rs, String column) throws SQLException {
        Date d = rs.getDate(column);
        return d == null ? null : d.toLocalDate();
    }
}

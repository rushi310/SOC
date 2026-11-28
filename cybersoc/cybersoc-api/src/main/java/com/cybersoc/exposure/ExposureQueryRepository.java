package com.cybersoc.exposure;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.api.SortSpec;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.exposure.ExposureDtos.Bucket;
import com.cybersoc.exposure.ExposureDtos.ExposureEventView;
import com.cybersoc.exposure.ExposureDtos.ExposureQuery;
import com.cybersoc.exposure.ExposureDtos.ExposureSummary;
import com.cybersoc.exposure.ExposureDtos.ScanSummary;
import com.cybersoc.exposure.ExposureDtos.VulnerabilityView;
import com.cybersoc.exposure.ExposureDtos.WeekPoint;
import com.cybersoc.exposure.ExposureEnums.ExposureEventType;
import com.cybersoc.exposure.ExposureEnums.ExposureKind;
import com.cybersoc.exposure.ExposureEnums.ExposureStatus;
import com.cybersoc.exposure.RiskScoring.Factor;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.ZoneOffset;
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
import org.springframework.jdbc.core.namedparam.SqlParameterSource;
import org.springframework.stereotype.Repository;

/**
 * Read model of exposures, vulnerabilities, scans and the dashboard, plus the rows written with SQL (history, risk
 * scores, scan findings). Every query filters by tenant; ORDER BY comes from a whitelist.
 */
@Repository
class ExposureQueryRepository {

    record DetailRow(ExposureSummary summary, String details, String source, List<Factor> factors, String resolutionNote,
                     Instant resolvedAt, String acceptedByName, String acceptanceReason, String createdByName,
                     Instant createdAt, Instant updatedAt, long version) {}

    /** A live exposure as input to rescoring. */
    record RiskInput(UUID id, UUID assetId, ExposureStatus status, Severity severity, BigDecimal cvss,
                     boolean knownExploited, int currentScore, Instant acceptedUntil) {}

    record CatalogEntry(UUID id, String externalId, String title, Severity severity, List<String> affectedTypes) {}

    record ScanTarget(UUID id, String hostname, String assetType) {}

    record LatestFinding(UUID id, ExposureStatus status) {}

    static final Map<String, String> SORTS;

    static {
        Map<String, String> sorts = new LinkedHashMap<>();
        sorts.put("riskScore", "e.risk_score");
        sorts.put("dueAt", "e.due_at");
        sorts.put("severity", Severity.rankSql("e.severity"));
        sorts.put("firstSeenAt", "e.first_seen_at");
        sorts.put("reference", "e.number");
        SORTS = Map.copyOf(sorts);
    }

    private static final String SUMMARY = """
            SELECT e.id, e.reference, e.asset_id, a.reference AS asset_reference, a.hostname, a.criticality AS asset_criticality,
                   e.kind, e.vulnerability_id, v.external_id, e.title, e.severity, e.port, e.status, e.risk_score,
                   e.assignee_id, u.display_name AS assignee_name, e.due_at,
                   (e.status IN ('OPEN', 'IN_REMEDIATION') AND e.due_at < :now) AS overdue,
                   e.first_seen_at, e.last_seen_at, e.accepted_until
            """;
    private static final String FROM = """
              FROM exposures e
              JOIN assets a ON a.id = e.asset_id
              LEFT JOIN vulnerabilities v ON v.id = e.vulnerability_id
              LEFT JOIN users u ON u.id = e.assignee_id
            """;

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;

    ExposureQueryRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    // ---- exposures -----------------------------------------------------------------------

    PageResponse<ExposureSummary> search(UUID tenantId, UUID callerId, ExposureQuery q, Instant now) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId).addValue("now", ts(now));
        List<String> clauses = new ArrayList<>(List.of("e.tenant_id = :tenantId"));
        if (q.text() != null && !q.text().isBlank()) {
            String text = q.text().trim().toLowerCase();
            params.addValue("contains", "%" + escapeLike(text) + "%").addValue("exact", text);
            clauses.add("""
                    (lower(e.title) LIKE :contains ESCAPE '\\' OR lower(e.reference) = :exact OR a.hostname LIKE :contains ESCAPE '\\'
                     OR lower(coalesce(v.external_id, '')) = :exact)""");
        }
        if (q.statuses() != null && !q.statuses().isEmpty()) {
            clauses.add("e.status IN (:statuses)");
            params.addValue("statuses", q.statuses().stream().map(Enum::name).toList());
        }
        if (q.severities() != null && !q.severities().isEmpty()) {
            clauses.add("e.severity IN (:severities)");
            params.addValue("severities", q.severities().stream().map(Enum::name).toList());
        }
        if (q.kind() != null) {
            clauses.add("e.kind = :kind");
            params.addValue("kind", q.kind().name());
        }
        if (q.assetId() != null) {
            clauses.add("e.asset_id = :assetId");
            params.addValue("assetId", q.assetId());
        }
        if (q.vulnerabilityId() != null) {
            clauses.add("e.vulnerability_id = :vulnerabilityId");
            params.addValue("vulnerabilityId", q.vulnerabilityId());
        }
        if ("me".equalsIgnoreCase(q.assignee())) {
            clauses.add("e.assignee_id = :caller");
            params.addValue("caller", callerId);
        } else if ("unassigned".equalsIgnoreCase(q.assignee())) {
            clauses.add("e.assignee_id IS NULL");
        } else if (q.assignee() != null && !q.assignee().isBlank()) {
            clauses.add("e.assignee_id = :assignee");
            params.addValue("assignee", UUID.fromString(q.assignee()));
        }
        if (Boolean.TRUE.equals(q.overdue())) {
            clauses.add("e.status IN ('OPEN', 'IN_REMEDIATION') AND e.due_at < :now");
        }
        String where = " WHERE " + String.join(" AND ", clauses);
        SortSpec sort = SortSpec.parse(q.sort(), SORTS, "riskScore", false);
        long total = jdbc.queryForObject("SELECT count(*)" + FROM + where, params, Long.class);
        params.addValue("limit", q.size()).addValue("offset", (long) q.page() * q.size());
        List<ExposureSummary> content = jdbc.query(SUMMARY + FROM + where + " ORDER BY " + sort.orderBy("e.number DESC")
                + " LIMIT :limit OFFSET :offset", params, (rs, n) -> summary(rs));
        return new PageResponse<>(content, q.page(), q.size(), total, (int) ((total + q.size() - 1) / q.size()));
    }

    Optional<DetailRow> detail(UUID tenantId, UUID id, Instant now) {
        return jdbc.query(SUMMARY + """
                       , e.details, e.source, e.risk_factors, e.resolution_note, e.resolved_at, ab.display_name AS accepted_by_name,
                       e.acceptance_reason, cb.display_name AS created_by_name, e.created_at, e.updated_at, e.version
                """ + FROM + """
                  LEFT JOIN users ab ON ab.id = e.accepted_by
                  LEFT JOIN users cb ON cb.id = e.created_by
                 WHERE e.tenant_id = :tenantId AND e.id = :id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", id).addValue("now", ts(now)),
                (rs, n) -> new DetailRow(summary(rs), rs.getString("details"), rs.getString("source"),
                        factors(rs.getString("risk_factors")), rs.getString("resolution_note"), instant(rs, "resolved_at"),
                        rs.getString("accepted_by_name"), rs.getString("acceptance_reason"), rs.getString("created_by_name"),
                        instant(rs, "created_at"), instant(rs, "updated_at"), rs.getLong("version"))).stream().findFirst();
    }

    List<ExposureSummary> liveForAsset(UUID tenantId, UUID assetId, Instant now) {
        return jdbc.query(SUMMARY + FROM + " WHERE e.tenant_id = :tenantId AND e.asset_id = :assetId"
                        + " AND e.status IN ('OPEN', 'IN_REMEDIATION', 'RISK_ACCEPTED') ORDER BY e.risk_score DESC, e.number",
                new MapSqlParameterSource("tenantId", tenantId).addValue("assetId", assetId).addValue("now", ts(now)),
                (rs, n) -> summary(rs));
    }

    boolean assetIsActive(UUID tenantId, UUID assetId) {
        return Boolean.TRUE.equals(jdbc.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM assets WHERE tenant_id = :tenantId AND id = :id AND status = 'ACTIVE')",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", assetId), Boolean.class));
    }

    // ---- history -------------------------------------------------------------------------

    @SuppressWarnings("java:S107")
    void event(UUID tenantId, UUID exposureId, ExposureEventType type, UUID actorId, String from, String to, String note,
               Instant now) {
        jdbc.update("""
                INSERT INTO exposure_events (tenant_id, exposure_id, event_type, actor_user_id, from_value, to_value, note, created_at)
                VALUES (:tenantId, :exposureId, :type, :actor, :from, :to, :note, :now)
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("exposureId", exposureId)
                .addValue("type", type.name()).addValue("actor", actorId).addValue("from", from).addValue("to", to)
                .addValue("note", note).addValue("now", ts(now)));
    }

    List<ExposureEventView> events(UUID tenantId, UUID exposureId) {
        return jdbc.query("""
                SELECT e.id, e.event_type, u.display_name, e.from_value, e.to_value, e.note, e.created_at
                  FROM exposure_events e LEFT JOIN users u ON u.id = e.actor_user_id
                 WHERE e.tenant_id = :tenantId AND e.exposure_id = :exposureId
                 ORDER BY e.created_at DESC, e.id LIMIT 200
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("exposureId", exposureId), (rs, n) ->
                new ExposureEventView(rs.getObject("id", UUID.class), ExposureEventType.valueOf(rs.getString("event_type")),
                        rs.getString("display_name"), rs.getString("from_value"), rs.getString("to_value"),
                        rs.getString("note"), instant(rs, "created_at")));
    }

    // ---- risk ----------------------------------------------------------------------------

    List<RiskInput> riskInputs(UUID tenantId, Collection<UUID> assetIds) {
        if (assetIds.isEmpty()) {
            return List.of();
        }
        return jdbc.query("""
                SELECT e.id, e.asset_id, e.status, e.severity, v.cvss_score, coalesce(v.known_exploited, FALSE) AS exploited,
                       e.risk_score, e.accepted_until
                  FROM exposures e LEFT JOIN vulnerabilities v ON v.id = e.vulnerability_id
                 WHERE e.tenant_id = :tenantId AND e.asset_id IN (:ids)
                   AND e.status IN ('OPEN', 'IN_REMEDIATION', 'RISK_ACCEPTED')
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("ids", assetIds), (rs, n) -> new RiskInput(
                rs.getObject("id", UUID.class), rs.getObject("asset_id", UUID.class),
                ExposureStatus.valueOf(rs.getString("status")), Severity.valueOf(rs.getString("severity")),
                rs.getBigDecimal("cvss_score"), rs.getBoolean("exploited"), rs.getInt("risk_score"),
                instant(rs, "accepted_until")));
    }

    void updateRisk(Map<UUID, RiskScoring.Score> scores) {
        if (scores.isEmpty()) {
            return;
        }
        List<SqlParameterSource> batch = new ArrayList<>();
        scores.forEach((id, score) -> batch.add(new MapSqlParameterSource("id", id).addValue("score", score.value())
                .addValue("factors", write(score.factors()))));
        jdbc.batchUpdate("UPDATE exposures SET risk_score = :score, risk_factors = CAST(:factors AS jsonb) WHERE id = :id",
                batch.toArray(SqlParameterSource[]::new));
    }

    List<UUID> tenantsWithAssets() {
        return jdbc.getJdbcTemplate().queryForList("SELECT DISTINCT tenant_id FROM assets WHERE status = 'ACTIVE'", UUID.class);
    }

    List<UUID> assetIds(UUID tenantId) {
        return jdbc.queryForList("SELECT id FROM assets WHERE tenant_id = :tenantId", new MapSqlParameterSource("tenantId", tenantId),
                UUID.class);
    }

    // ---- scans (SIMULATED) ---------------------------------------------------------------

    List<CatalogEntry> catalog(UUID tenantId) {
        return jdbc.query("SELECT id, external_id, title, severity, affected_types FROM vulnerabilities WHERE tenant_id = :tenantId",
                new MapSqlParameterSource("tenantId", tenantId), (rs, n) -> new CatalogEntry(rs.getObject("id", UUID.class),
                        rs.getString("external_id"), rs.getString("title"), Severity.valueOf(rs.getString("severity")),
                        strings(rs.getArray("affected_types"))));
    }

    List<ScanTarget> scanTargets(UUID tenantId, UUID assetId, int limit) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId).addValue("limit", limit);
        String filter = "";
        if (assetId != null) {
            filter = " AND id = :assetId";
            params.addValue("assetId", assetId);
        }
        return jdbc.query("SELECT id, hostname, asset_type FROM assets WHERE tenant_id = :tenantId AND status = 'ACTIVE'" + filter
                        + " ORDER BY number LIMIT :limit", params,
                (rs, n) -> new ScanTarget(rs.getObject("id", UUID.class), rs.getString("hostname"), rs.getString("asset_type")));
    }

    /** The latest exposure of every asset/vulnerability pair of the tenant. */
    Map<String, LatestFinding> latestFindings(UUID tenantId) {
        Map<String, LatestFinding> latest = new HashMap<>();
        jdbc.query("""
                SELECT DISTINCT ON (asset_id, vulnerability_id) asset_id, vulnerability_id, id, status
                  FROM exposures WHERE tenant_id = :tenantId AND vulnerability_id IS NOT NULL
                 ORDER BY asset_id, vulnerability_id, created_at DESC
                """, new MapSqlParameterSource("tenantId", tenantId), rs -> {
            latest.put(rs.getObject("asset_id", UUID.class) + "|" + rs.getObject("vulnerability_id", UUID.class),
                    new LatestFinding(rs.getObject("id", UUID.class), ExposureStatus.valueOf(rs.getString("status"))));
        });
        return latest;
    }

    record NewFinding(UUID assetId, CatalogEntry vulnerability) {}

    /** Inserts scan findings with their CREATED history rows; returns their ids. */
    List<UUID> insertFindings(UUID tenantId, List<NewFinding> findings, UUID actorId, Instant now) {
        List<UUID> ids = new ArrayList<>();
        for (NewFinding f : findings) {
            UUID id = jdbc.queryForObject("""
                    INSERT INTO exposures (tenant_id, asset_id, vulnerability_id, kind, title, severity, status, due_at, source,
                                           first_seen_at, last_seen_at, created_by, created_at, updated_at)
                    VALUES (:tenantId, :assetId, :vulnerabilityId, 'VULNERABILITY', :title, :severity, 'OPEN', :due,
                            'SIMULATED_SCAN', :now, :now, :actor, :now, :now) RETURNING id
                    """, new MapSqlParameterSource("tenantId", tenantId).addValue("assetId", f.assetId())
                    .addValue("vulnerabilityId", f.vulnerability().id()).addValue("title", f.vulnerability().title())
                    .addValue("severity", f.vulnerability().severity().name())
                    .addValue("due", ts(RiskScoring.dueAt(f.vulnerability().severity(), now))).addValue("actor", actorId)
                    .addValue("now", ts(now)), UUID.class);
            ids.add(id);
            event(tenantId, id, ExposureEventType.CREATED, actorId, null, "OPEN", "Found by a SIMULATED scan", now);
        }
        return ids;
    }

    void markSeen(Collection<UUID> exposureIds, Instant now) {
        if (!exposureIds.isEmpty()) {
            jdbc.update("UPDATE exposures SET last_seen_at = :now WHERE id IN (:ids)",
                    new MapSqlParameterSource("ids", exposureIds).addValue("now", ts(now)));
        }
    }

    UUID insertScan(UUID tenantId, UUID assetId, UUID startedBy, Instant now, int scanned, int found, int seen) {
        return jdbc.queryForObject("""
                INSERT INTO exposure_scans (tenant_id, asset_id, simulated, started_by, started_at, assets_scanned,
                                            new_findings, seen_again)
                VALUES (:tenantId, :assetId, TRUE, :by, :now, :scanned, :found, :seen) RETURNING id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("assetId", assetId).addValue("by", startedBy)
                .addValue("now", ts(now)).addValue("scanned", scanned).addValue("found", found).addValue("seen", seen),
                UUID.class);
    }

    List<ScanSummary> scans(UUID tenantId, UUID scanId, int limit) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId).addValue("limit", limit);
        String filter = "";
        if (scanId != null) {
            filter = " AND s.id = :id";
            params.addValue("id", scanId);
        }
        return jdbc.query("""
                SELECT s.id, s.reference, s.asset_id, a.hostname, s.simulated, u.display_name, s.started_at, s.assets_scanned,
                       s.new_findings, s.seen_again
                  FROM exposure_scans s LEFT JOIN assets a ON a.id = s.asset_id LEFT JOIN users u ON u.id = s.started_by
                 WHERE s.tenant_id = :tenantId""" + filter + " ORDER BY s.started_at DESC LIMIT :limit", params,
                (rs, n) -> new ScanSummary(rs.getObject("id", UUID.class), rs.getString("reference"),
                        rs.getObject("asset_id", UUID.class), rs.getString("hostname"), rs.getBoolean("simulated"),
                        rs.getString("display_name"), instant(rs, "started_at"), rs.getInt("assets_scanned"),
                        rs.getInt("new_findings"), rs.getInt("seen_again")));
    }

    // ---- vulnerabilities -----------------------------------------------------------------

    private static final String VULN_SELECT = """
            SELECT v.id, v.external_id, v.title, v.description, v.cvss_score, v.severity, v.known_exploited, v.affected_product,
                   v.affected_types, v.remediation, v.published_on, v.version,
                   (SELECT count(*) FROM exposures e WHERE e.vulnerability_id = v.id AND e.status IN ('OPEN', 'IN_REMEDIATION')) AS open_exposures,
                   (SELECT count(DISTINCT e.asset_id) FROM exposures e WHERE e.vulnerability_id = v.id
                       AND e.status IN ('OPEN', 'IN_REMEDIATION', 'RISK_ACCEPTED')) AS affected_assets
              FROM vulnerabilities v
            """;

    List<VulnerabilityView> vulnerabilities(UUID tenantId, String text, List<Severity> severities) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        List<String> clauses = new ArrayList<>(List.of("v.tenant_id = :tenantId"));
        if (text != null && !text.isBlank()) {
            clauses.add("(lower(v.title) LIKE :contains ESCAPE '\\' OR lower(v.external_id) LIKE :contains ESCAPE '\\'"
                    + " OR lower(coalesce(v.affected_product, '')) LIKE :contains ESCAPE '\\')");
            params.addValue("contains", "%" + escapeLike(text.trim().toLowerCase()) + "%");
        }
        if (severities != null && !severities.isEmpty()) {
            clauses.add("v.severity IN (:severities)");
            params.addValue("severities", severities.stream().map(Enum::name).toList());
        }
        return jdbc.query(VULN_SELECT + " WHERE " + String.join(" AND ", clauses)
                        + " ORDER BY v.cvss_score DESC NULLS LAST, " + Severity.rankSql("v.severity") + " DESC, v.external_id LIMIT 500",
                params, (rs, n) -> vulnerability(rs));
    }

    Optional<VulnerabilityView> vulnerability(UUID tenantId, UUID id) {
        return jdbc.query(VULN_SELECT + " WHERE v.tenant_id = :tenantId AND v.id = :id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", id), (rs, n) -> vulnerability(rs))
                .stream().findFirst();
    }

    // ---- dashboard -----------------------------------------------------------------------

    Map<String, Object> totals(UUID tenantId, Instant now) {
        return jdbc.queryForMap("""
                SELECT count(*) FILTER (WHERE status = 'OPEN') AS open,
                       count(*) FILTER (WHERE status = 'IN_REMEDIATION') AS in_remediation,
                       count(*) FILTER (WHERE status IN ('OPEN', 'IN_REMEDIATION') AND due_at < :now) AS overdue,
                       count(*) FILTER (WHERE status = 'RISK_ACCEPTED') AS accepted,
                       count(*) FILTER (WHERE status = 'RISK_ACCEPTED' AND accepted_until < :soon) AS expiring,
                       count(*) FILTER (WHERE status = 'REMEDIATED' AND resolved_at >= :month) AS remediated,
                       avg(EXTRACT(EPOCH FROM (resolved_at - first_seen_at)) / 86400.0)
                           FILTER (WHERE status = 'REMEDIATED' AND resolved_at >= :quarter) AS mttr_days
                  FROM exposures WHERE tenant_id = :tenantId
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("now", ts(now))
                .addValue("soon", ts(now.plusSeconds(30L * 86400))).addValue("month", ts(now.minusSeconds(30L * 86400)))
                .addValue("quarter", ts(now.minusSeconds(90L * 86400))));
    }

    Map<String, Long> openBySeverity(UUID tenantId) {
        Map<String, Long> result = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            result.put(s.name(), 0L);
        }
        jdbc.query("SELECT severity, count(*) AS n FROM exposures WHERE tenant_id = :tenantId AND status IN ('OPEN', 'IN_REMEDIATION')"
                + " GROUP BY severity", new MapSqlParameterSource("tenantId", tenantId), rs -> {
            result.put(rs.getString("severity"), rs.getLong("n"));
        });
        return result;
    }

    List<WeekPoint> trend(UUID tenantId, Instant now) {
        return jdbc.query("""
                SELECT to_char(w.week, 'YYYY-MM-DD') AS week,
                       (SELECT count(*) FROM exposures e WHERE e.tenant_id = :tenantId
                           AND e.first_seen_at >= w.week AND e.first_seen_at < w.week + interval '7 days') AS opened,
                       (SELECT count(*) FROM exposures e WHERE e.tenant_id = :tenantId AND e.status = 'REMEDIATED'
                           AND e.resolved_at >= w.week AND e.resolved_at < w.week + interval '7 days') AS remediated
                  FROM generate_series(date_trunc('week', CAST(:now AS timestamptz)) - interval '7 weeks',
                                       date_trunc('week', CAST(:now AS timestamptz)), interval '1 week') AS w (week)
                 ORDER BY w.week
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("now", ts(now)),
                (rs, n) -> new WeekPoint(rs.getString("week"), rs.getLong("opened"), rs.getLong("remediated")));
    }

    List<UUID> riskiestAssets(UUID tenantId, int limit) {
        return jdbc.queryForList("SELECT id FROM assets WHERE tenant_id = :tenantId AND status = 'ACTIVE' AND risk_score > 0"
                        + " ORDER BY risk_score DESC, hostname LIMIT :limit",
                new MapSqlParameterSource("tenantId", tenantId).addValue("limit", limit), UUID.class);
    }

    List<Bucket> topVulnerabilities(UUID tenantId, int limit) {
        return jdbc.query("""
                SELECT v.external_id || ' ' || v.title AS label, count(DISTINCT e.asset_id) AS n
                  FROM exposures e JOIN vulnerabilities v ON v.id = e.vulnerability_id
                 WHERE e.tenant_id = :tenantId AND e.status IN ('OPEN', 'IN_REMEDIATION')
                 GROUP BY v.external_id, v.title ORDER BY n DESC, v.external_id LIMIT :limit
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("limit", limit),
                (rs, n) -> new Bucket(rs.getString("label"), rs.getLong("n")));
    }

    // ---- helpers -------------------------------------------------------------------------

    private static VulnerabilityView vulnerability(ResultSet rs) throws SQLException {
        java.sql.Date published = rs.getDate("published_on");
        return new VulnerabilityView(rs.getObject("id", UUID.class), rs.getString("external_id"), rs.getString("title"),
                rs.getString("description"), rs.getBigDecimal("cvss_score"), Severity.valueOf(rs.getString("severity")),
                rs.getBoolean("known_exploited"), rs.getString("affected_product"), strings(rs.getArray("affected_types")),
                rs.getString("remediation"), published == null ? null : published.toLocalDate(), rs.getLong("open_exposures"),
                rs.getLong("affected_assets"), rs.getLong("version"));
    }

    static ExposureSummary summary(ResultSet rs) throws SQLException {
        int port = rs.getInt("port");
        Integer boxedPort = rs.wasNull() ? null : port;
        return new ExposureSummary(rs.getObject("id", UUID.class), rs.getString("reference"),
                rs.getObject("asset_id", UUID.class), rs.getString("asset_reference"), rs.getString("hostname"),
                rs.getString("asset_criticality"), ExposureKind.valueOf(rs.getString("kind")),
                rs.getObject("vulnerability_id", UUID.class), rs.getString("external_id"), rs.getString("title"),
                Severity.valueOf(rs.getString("severity")), boxedPort, ExposureStatus.valueOf(rs.getString("status")),
                rs.getInt("risk_score"), rs.getObject("assignee_id", UUID.class), rs.getString("assignee_name"),
                instant(rs, "due_at"), rs.getBoolean("overdue"), instant(rs, "first_seen_at"), instant(rs, "last_seen_at"),
                instant(rs, "accepted_until"));
    }

    private static List<String> strings(Array array) throws SQLException {
        return array == null ? List.of() : List.of((String[]) array.getArray());
    }

    private List<Factor> factors(String text) {
        try {
            return text == null ? List.of() : json.readValue(text, new TypeReference<List<Factor>>() {});
        } catch (JsonProcessingException e) {
            return List.of();
        }
    }

    private String write(Object value) {
        try {
            return json.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    static String escapeLike(String text) {
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    static Object ts(Instant instant) {
        return instant == null ? null : instant.atOffset(ZoneOffset.UTC);
    }

    static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }
}

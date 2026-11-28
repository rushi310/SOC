package com.cybersoc.asset;

import com.cybersoc.asset.AssetDtos.AssetEventView;
import com.cybersoc.asset.AssetDtos.AssetLink;
import com.cybersoc.asset.AssetDtos.AssetQuery;
import com.cybersoc.asset.AssetDtos.AssetSummary;
import com.cybersoc.asset.AssetDtos.DiscoveryResultView;
import com.cybersoc.asset.AssetDtos.DiscoveryRunSummary;
import com.cybersoc.asset.AssetDtos.Facets;
import com.cybersoc.asset.AssetDtos.Suggestion;
import com.cybersoc.asset.AssetEnums.AssetEventType;
import com.cybersoc.asset.AssetEnums.AssetStatus;
import com.cybersoc.asset.AssetEnums.AssetType;
import com.cybersoc.asset.AssetEnums.Criticality;
import com.cybersoc.asset.AssetEnums.DataClassification;
import com.cybersoc.asset.AssetEnums.DiscoveryOutcome;
import com.cybersoc.asset.AssetEnums.DiscoverySource;
import com.cybersoc.asset.AssetEnums.Environment;
import com.cybersoc.asset.AssetEnums.LinkOrigin;
import com.cybersoc.asset.AssetEnums.LinkTargetType;
import com.cybersoc.asset.AssetEnums.ReviewStatus;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.api.SortSpec;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * Read model of the inventory (search, facets, relationships, history, discovery) and the append-only rows written
 * with SQL (links, events, discovery results, last-seen and risk updates). Every query filters by tenant, every value
 * is a bound parameter, and ORDER BY comes from a whitelist.
 */
@Repository
class AssetQueryRepository {

    record DetailRow(AssetSummary summary, String description, String businessUnit, String location, String source,
                     Instant firstSeenAt, Instant retiredAt, Instant createdAt, Instant updatedAt, String createdByName,
                     long version) {}

    /** One relation of an asset to a target, before the assets are loaded. */
    record RelationRow(UUID assetId, String relation, UUID linkId, int priority) {}

    record ExistingAsset(UUID id, String hostname, String ipAddress, AssetType assetType) {}

    record PendingResult(UUID id, UUID runId, String hostname, String ipAddress, AssetType assetType,
                         String operatingSystem, ReviewStatus reviewStatus) {}

    static final Map<String, String> SORTS;

    static {
        Map<String, String> sorts = new LinkedHashMap<>();
        sorts.put("riskScore", "a.risk_score");
        sorts.put("hostname", "a.hostname");
        sorts.put("criticality", Criticality.rankSql("a.criticality"));
        sorts.put("lastSeenAt", "coalesce(a.last_seen_at, a.created_at)");
        sorts.put("reference", "a.number");
        SORTS = Map.copyOf(sorts);
    }

    private static final String SUMMARY = """
            SELECT a.id, a.reference, a.hostname, a.asset_type, a.criticality, a.environment, a.data_classification,
                   host(a.ip_address) AS ip, a.operating_system, a.owner_id, u.display_name AS owner_name, a.owner_team,
                   a.internet_facing, a.tags, a.status, a.risk_score, a.last_seen_at
              FROM assets a
              LEFT JOIN users u ON u.id = a.owner_id
            """;

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;

    AssetQueryRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    // ---- inventory -----------------------------------------------------------------------

    PageResponse<AssetSummary> search(UUID tenantId, AssetQuery q) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        List<String> clauses = new ArrayList<>(List.of("a.tenant_id = :tenantId"));
        if (q.text() != null && !q.text().isBlank()) {
            String text = q.text().trim().toLowerCase();
            params.addValue("contains", "%" + escapeLike(text) + "%").addValue("prefix", escapeLike(text) + "%")
                    .addValue("exact", text);
            clauses.add("""
                    (a.hostname LIKE :contains ESCAPE '\\' OR lower(a.reference) = :exact
                     OR host(a.ip_address) LIKE :prefix ESCAPE '\\' OR :exact = ANY (a.tags)
                     OR lower(coalesce(a.owner_team, '')) LIKE :contains ESCAPE '\\')""");
        }
        in(clauses, params, "a.asset_type", "types", q.types());
        in(clauses, params, "a.criticality", "criticalities", q.criticalities());
        in(clauses, params, "a.environment", "environments", q.environments());
        in(clauses, params, "a.data_classification", "classifications", q.classifications());
        if (q.status() != null) {
            clauses.add("a.status = :status");
            params.addValue("status", q.status().name());
        }
        if (q.ownerId() != null) {
            clauses.add("a.owner_id = :ownerId");
            params.addValue("ownerId", q.ownerId());
        }
        if (q.internetFacing() != null) {
            clauses.add("a.internet_facing = :internetFacing");
            params.addValue("internetFacing", q.internetFacing());
        }
        if (q.tag() != null && !q.tag().isBlank()) {
            clauses.add(":tag = ANY (a.tags)");
            params.addValue("tag", q.tag().trim().toLowerCase());
        }
        String where = " WHERE " + String.join(" AND ", clauses);
        SortSpec sort = SortSpec.parse(q.sort(), SORTS, "riskScore", false);
        long total = jdbc.queryForObject("SELECT count(*) FROM assets a" + where, params, Long.class);
        params.addValue("limit", q.size()).addValue("offset", (long) q.page() * q.size());
        List<AssetSummary> content = jdbc.query(SUMMARY + where + " ORDER BY " + sort.orderBy("a.number")
                + " LIMIT :limit OFFSET :offset", params, (rs, i) -> summary(rs));
        return new PageResponse<>(content, q.page(), q.size(), total, (int) ((total + q.size() - 1) / q.size()));
    }

    Facets facets(UUID tenantId) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        Map<String, Long> types = group(tenantId, "asset_type");
        Map<String, Long> criticality = group(tenantId, "criticality");
        Map<String, Long> environments = group(tenantId, "environment");
        Map<String, Object> totals = jdbc.queryForMap("""
                SELECT count(*) FILTER (WHERE status = 'ACTIVE') AS active,
                       count(*) FILTER (WHERE status = 'RETIRED') AS retired,
                       count(*) FILTER (WHERE status = 'ACTIVE' AND internet_facing) AS internet_facing,
                       count(*) FILTER (WHERE status = 'ACTIVE' AND owner_id IS NULL AND owner_team IS NULL) AS unowned
                  FROM assets WHERE tenant_id = :tenantId
                """, params);
        return new Facets(types, criticality, environments, ((Number) totals.get("active")).longValue(),
                ((Number) totals.get("retired")).longValue(), ((Number) totals.get("internet_facing")).longValue(),
                ((Number) totals.get("unowned")).longValue());
    }

    private Map<String, Long> group(UUID tenantId, String column) {
        Map<String, Long> result = new LinkedHashMap<>();
        // column is one of three fixed names chosen above, never user input.
        jdbc.query("SELECT " + column + " AS k, count(*) AS n FROM assets WHERE tenant_id = :tenantId AND status = 'ACTIVE'"
                        + " GROUP BY 1 ORDER BY 2 DESC", new MapSqlParameterSource("tenantId", tenantId),
                rs -> {
                    result.put(rs.getString("k"), rs.getLong("n"));
                });
        return result;
    }

    Optional<DetailRow> detail(UUID tenantId, UUID id) {
        return jdbc.query("""
                SELECT a.id, a.reference, a.hostname, a.asset_type, a.criticality, a.environment, a.data_classification,
                       host(a.ip_address) AS ip, a.operating_system, a.owner_id, u.display_name AS owner_name, a.owner_team,
                       a.internet_facing, a.tags, a.status, a.risk_score, a.last_seen_at,
                       a.description, a.business_unit, a.location, a.source, a.first_seen_at, a.retired_at, a.created_at,
                       a.updated_at, c.display_name AS created_by_name, a.version
                  FROM assets a
                  LEFT JOIN users u ON u.id = a.owner_id
                  LEFT JOIN users c ON c.id = a.created_by
                 WHERE a.tenant_id = :tenantId AND a.id = :id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", id), (rs, n) -> new DetailRow(
                summary(rs), rs.getString("description"), rs.getString("business_unit"), rs.getString("location"),
                rs.getString("source"), instant(rs, "first_seen_at"), instant(rs, "retired_at"), instant(rs, "created_at"),
                instant(rs, "updated_at"), rs.getString("created_by_name"), rs.getLong("version"))).stream().findFirst();
    }

    List<AssetSummary> summaries(UUID tenantId, Collection<UUID> ids) {
        if (ids.isEmpty()) {
            return List.of();
        }
        return jdbc.query(SUMMARY + " WHERE a.tenant_id = :tenantId AND a.id IN (:ids) ORDER BY a.risk_score DESC, a.hostname",
                new MapSqlParameterSource("tenantId", tenantId).addValue("ids", ids), (rs, n) -> summary(rs));
    }

    boolean isActiveMember(UUID tenantId, UUID userId) {
        return Boolean.TRUE.equals(jdbc.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM users WHERE id = :id AND tenant_id = :tenantId AND status = 'ACTIVE')",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", userId), Boolean.class));
    }

    /** The asset's alert links that are still open and recent, per asset (input to risk scoring). */
    Map<UUID, Integer> openAlertCounts(UUID tenantId, Collection<UUID> assetIds, Instant since) {
        Map<UUID, Integer> counts = new LinkedHashMap<>();
        if (assetIds.isEmpty()) {
            return counts;
        }
        jdbc.query("""
                SELECT l.asset_id, count(*) AS n
                  FROM asset_links l JOIN alerts a ON a.id = l.alert_id
                 WHERE l.tenant_id = :tenantId AND l.asset_id IN (:ids) AND a.status <> 'CLOSED' AND a.detected_at >= :since
                 GROUP BY l.asset_id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("ids", assetIds).addValue("since", ts(since)),
                rs -> {
                    counts.put(rs.getObject("asset_id", UUID.class), rs.getInt("n"));
                });
        return counts;
    }

    int updateRiskScores(UUID tenantId, Map<UUID, Integer> scores) {
        int updated = 0;
        for (Map.Entry<UUID, Integer> e : scores.entrySet()) {
            updated += jdbc.update("UPDATE assets SET risk_score = :score WHERE tenant_id = :tenantId AND id = :id"
                            + " AND risk_score <> :score",
                    new MapSqlParameterSource("tenantId", tenantId).addValue("id", e.getKey()).addValue("score", e.getValue()));
        }
        return updated;
    }

    void markSeen(UUID tenantId, Collection<UUID> ids, Instant now) {
        if (!ids.isEmpty()) {
            jdbc.update("UPDATE assets SET last_seen_at = :now WHERE tenant_id = :tenantId AND id IN (:ids)",
                    new MapSqlParameterSource("tenantId", tenantId).addValue("ids", ids).addValue("now", ts(now)));
        }
    }

    // ---- relationships -------------------------------------------------------------------

    List<AssetLink> links(UUID tenantId, UUID assetId, Set<LinkTargetType> visible) {
        List<String> parts = new ArrayList<>();
        if (visible.contains(LinkTargetType.ALERT)) {
            parts.add("""
                    SELECT l.id, 'ALERT' AS type, l.alert_id AS target_id, t.reference, t.title, t.status AS state,
                           t.severity, l.origin, l.note, u.display_name AS linked_by_name, l.linked_at
                      FROM asset_links l JOIN alerts t ON t.id = l.alert_id LEFT JOIN users u ON u.id = l.linked_by
                     WHERE l.tenant_id = :tenantId AND l.asset_id = :assetId""");
        }
        if (visible.contains(LinkTargetType.INCIDENT)) {
            parts.add("""
                    SELECT l.id, 'INCIDENT', l.incident_id, t.reference, t.title, t.status, t.severity, l.origin, l.note,
                           u.display_name, l.linked_at
                      FROM asset_links l JOIN incidents t ON t.id = l.incident_id LEFT JOIN users u ON u.id = l.linked_by
                     WHERE l.tenant_id = :tenantId AND l.asset_id = :assetId""");
        }
        if (visible.contains(LinkTargetType.INVESTIGATION)) {
            parts.add("""
                    SELECT l.id, 'INVESTIGATION', l.investigation_id, t.reference, t.title, t.status, t.priority, l.origin,
                           l.note, u.display_name, l.linked_at
                      FROM asset_links l JOIN investigations t ON t.id = l.investigation_id
                      LEFT JOIN users u ON u.id = l.linked_by
                     WHERE l.tenant_id = :tenantId AND l.asset_id = :assetId""");
        }
        if (parts.isEmpty()) {
            return List.of();
        }
        return jdbc.query(String.join(" UNION ALL ", parts) + " ORDER BY linked_at DESC LIMIT 200",
                new MapSqlParameterSource("tenantId", tenantId).addValue("assetId", assetId), (rs, n) -> new AssetLink(
                        rs.getObject("id", UUID.class), LinkTargetType.valueOf(rs.getString("type")),
                        rs.getObject("target_id", UUID.class), rs.getString("reference"), rs.getString("title"),
                        rs.getString("state"), rs.getString("severity"), LinkOrigin.valueOf(rs.getString("origin")),
                        rs.getString("note"), rs.getString("linked_by_name"), instant(rs, "linked_at")));
    }

    /** Recent alerts naming the asset's IP and investigations observing its host name or IP, not linked yet. */
    List<Suggestion> suggestions(UUID tenantId, UUID assetId, String hostname, String ip, Instant since,
                                 Set<LinkTargetType> visible) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId).addValue("assetId", assetId)
                .addValue("hostname", hostname).addValue("ip", ip).addValue("since", ts(since));
        List<Suggestion> result = new ArrayList<>();
        if (visible.contains(LinkTargetType.ALERT) && ip != null) {
            result.addAll(jdbc.query("""
                    SELECT t.id, t.reference, t.title, t.status, t.severity, t.detected_at,
                           CASE WHEN t.source_ip = CAST(:ip AS inet) THEN 'Source IP matches' ELSE 'Destination IP matches' END AS reason
                      FROM alerts t
                     WHERE t.tenant_id = :tenantId AND t.detected_at >= :since
                       AND (t.source_ip = CAST(:ip AS inet) OR t.destination_ip = CAST(:ip AS inet))
                       AND NOT EXISTS (SELECT 1 FROM asset_links l WHERE l.asset_id = :assetId AND l.alert_id = t.id)
                     ORDER BY t.detected_at DESC LIMIT 10
                    """, params, (rs, n) -> new Suggestion(LinkTargetType.ALERT, rs.getObject("id", UUID.class),
                    rs.getString("reference"), rs.getString("title"), rs.getString("status"), rs.getString("severity"),
                    rs.getString("reason"), instant(rs, "detected_at"))));
        }
        if (visible.contains(LinkTargetType.INVESTIGATION)) {
            result.addAll(jdbc.query("""
                    SELECT DISTINCT ON (t.id) t.id, t.reference, t.title, t.status, t.priority, t.created_at,
                           CASE o.type WHEN 'HOSTNAME' THEN 'Host name observed' ELSE 'IP address observed' END AS reason
                      FROM investigation_observables o JOIN investigations t ON t.id = o.investigation_id
                     WHERE o.tenant_id = :tenantId
                       AND ((o.type = 'HOSTNAME' AND o.value = :hostname) OR (o.type = 'IP_ADDRESS' AND o.value = :ip))
                       AND NOT EXISTS (SELECT 1 FROM asset_links l WHERE l.asset_id = :assetId AND l.investigation_id = t.id)
                     ORDER BY t.id, o.type DESC LIMIT 10
                    """, params, (rs, n) -> new Suggestion(LinkTargetType.INVESTIGATION, rs.getObject("id", UUID.class),
                    rs.getString("reference"), rs.getString("title"), rs.getString("status"), rs.getString("priority"),
                    rs.getString("reason"), instant(rs, "created_at"))));
        }
        return result;
    }

    /** How assets relate to one alert, incident or investigation: links first, then matches. */
    List<RelationRow> relations(UUID tenantId, LinkTargetType type, UUID targetId) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId).addValue("targetId", targetId);
        String linked = switch (type) {
            case ALERT -> "l.alert_id";
            case INCIDENT -> "l.incident_id";
            case INVESTIGATION -> "l.investigation_id";
        };
        List<String> parts = new ArrayList<>(List.of("""
                SELECT l.asset_id, CASE l.origin WHEN 'AUTOMATIC' THEN 'LINKED_AUTOMATICALLY' ELSE 'LINKED' END AS relation,
                       l.id AS link_id, 1 AS priority
                  FROM asset_links l WHERE l.tenant_id = :tenantId AND\s""" + linked + " = :targetId"));
        switch (type) {
            case ALERT -> parts.add("""
                    SELECT a.id, CASE WHEN a.ip_address = t.source_ip THEN 'MATCHES_SOURCE_IP' ELSE 'MATCHES_DESTINATION_IP' END,
                           NULL, 2
                      FROM alerts t JOIN assets a ON a.tenant_id = t.tenant_id AND a.status = 'ACTIVE'
                       AND (a.ip_address = t.source_ip OR a.ip_address = t.destination_ip)
                     WHERE t.tenant_id = :tenantId AND t.id = :targetId""");
            case INCIDENT -> parts.add("""
                    SELECT l.asset_id, 'VIA_ALERT', NULL, 3
                      FROM alerts t JOIN asset_links l ON l.alert_id = t.id
                     WHERE t.tenant_id = :tenantId AND t.incident_id = :targetId""");
            case INVESTIGATION -> {
                parts.add("""
                        SELECT l.asset_id, 'VIA_ALERT', NULL, 3
                          FROM investigation_alerts ia JOIN asset_links l ON l.alert_id = ia.alert_id
                         WHERE ia.tenant_id = :tenantId AND ia.investigation_id = :targetId""");
                parts.add("""
                        SELECT a.id, 'MATCHES_OBSERVABLE', NULL, 2
                          FROM investigation_observables o JOIN assets a ON a.tenant_id = o.tenant_id AND a.status = 'ACTIVE'
                           AND ((o.type = 'HOSTNAME' AND a.hostname = o.value)
                             OR (o.type = 'IP_ADDRESS' AND host(a.ip_address) = o.value))
                         WHERE o.tenant_id = :tenantId AND o.investigation_id = :targetId""");
            }
            default -> throw new IllegalStateException();
        }
        return jdbc.query(String.join(" UNION ALL ", parts) + " ORDER BY 4 LIMIT 200", params,
                (rs, n) -> new RelationRow(rs.getObject(1, UUID.class), rs.getString(2), rs.getObject(3, UUID.class),
                        rs.getInt(4)));
    }

    /** A target of the tenant by its reference (ALT-000123 …); null when it does not exist there. */
    UUID targetByReference(UUID tenantId, LinkTargetType type, String reference) {
        return jdbc.queryForList("SELECT id FROM " + table(type) + " WHERE tenant_id = :tenantId AND reference = :reference",
                new MapSqlParameterSource("tenantId", tenantId).addValue("reference", reference.trim().toUpperCase()),
                UUID.class).stream().findFirst().orElse(null);
    }

    boolean targetExists(UUID tenantId, LinkTargetType type, UUID id) {
        return Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM " + table(type)
                        + " WHERE tenant_id = :tenantId AND id = :id)",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", id), Boolean.class));
    }

    private static String table(LinkTargetType type) {
        return switch (type) {
            case ALERT -> "alerts";
            case INCIDENT -> "incidents";
            case INVESTIGATION -> "investigations";
        };
    }

    private static String column(LinkTargetType type) {
        return switch (type) {
            case ALERT -> "alert_id";
            case INCIDENT -> "incident_id";
            case INVESTIGATION -> "investigation_id";
        };
    }

    /** Inserts a link; returns its id, or null when the asset is already linked to the target. */
    UUID insertLink(UUID tenantId, UUID assetId, LinkTargetType type, UUID targetId, LinkOrigin origin, String note,
                    UUID linkedBy, Instant now) {
        String column = column(type);
        return jdbc.queryForList("INSERT INTO asset_links (tenant_id, asset_id, " + column
                        + ", origin, note, linked_by, linked_at) VALUES (:tenantId, :assetId, :targetId, :origin, :note, :by, :now)"
                        + " ON CONFLICT (asset_id, " + column + ") WHERE " + column + " IS NOT NULL DO NOTHING RETURNING id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("assetId", assetId).addValue("targetId", targetId)
                        .addValue("origin", origin.name()).addValue("note", note).addValue("by", linkedBy)
                        .addValue("now", ts(now)), UUID.class).stream().findFirst().orElse(null);
    }

    record LinkTarget(LinkTargetType type, UUID targetId, String reference) {}

    Optional<LinkTarget> deleteLink(UUID tenantId, UUID assetId, UUID linkId) {
        List<LinkTarget> targets = jdbc.query("""
                SELECT CASE WHEN l.alert_id IS NOT NULL THEN 'ALERT' WHEN l.incident_id IS NOT NULL THEN 'INCIDENT'
                            ELSE 'INVESTIGATION' END AS type,
                       coalesce(l.alert_id, l.incident_id, l.investigation_id) AS target_id,
                       coalesce(a.reference, i.reference, v.reference) AS reference
                  FROM asset_links l
                  LEFT JOIN alerts a ON a.id = l.alert_id
                  LEFT JOIN incidents i ON i.id = l.incident_id
                  LEFT JOIN investigations v ON v.id = l.investigation_id
                 WHERE l.tenant_id = :tenantId AND l.asset_id = :assetId AND l.id = :linkId
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("assetId", assetId).addValue("linkId", linkId),
                (rs, n) -> new LinkTarget(LinkTargetType.valueOf(rs.getString("type")), rs.getObject("target_id", UUID.class),
                        rs.getString("reference")));
        if (targets.isEmpty()) {
            return Optional.empty();
        }
        jdbc.update("DELETE FROM asset_links WHERE tenant_id = :tenantId AND id = :linkId",
                new MapSqlParameterSource("tenantId", tenantId).addValue("linkId", linkId));
        return Optional.of(targets.get(0));
    }

    /** Active assets of the tenant whose address is one of the given IPs (automatic alert links). */
    List<UUID> activeAssetsWithIp(UUID tenantId, Collection<String> ips) {
        if (ips.isEmpty()) {
            return List.of();
        }
        return jdbc.queryForList("""
                SELECT id FROM assets WHERE tenant_id = :tenantId AND status = 'ACTIVE'
                   AND host(ip_address) IN (:ips) ORDER BY hostname LIMIT 10
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("ips", ips), UUID.class);
    }

    // ---- history -------------------------------------------------------------------------

    void event(UUID tenantId, UUID assetId, AssetEventType type, UUID actorId, Map<String, Object> details, Instant now) {
        jdbc.update("""
                INSERT INTO asset_events (tenant_id, asset_id, event_type, actor_user_id, details, created_at)
                VALUES (:tenantId, :assetId, :type, :actor, CAST(:details AS jsonb), :now)
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("assetId", assetId).addValue("type", type.name())
                .addValue("actor", actorId).addValue("details", write(details)).addValue("now", ts(now)));
    }

    List<AssetEventView> events(UUID tenantId, UUID assetId) {
        return jdbc.query("""
                SELECT e.id, e.event_type, u.display_name, e.details, e.created_at
                  FROM asset_events e LEFT JOIN users u ON u.id = e.actor_user_id
                 WHERE e.tenant_id = :tenantId AND e.asset_id = :assetId
                 ORDER BY e.created_at DESC, e.id LIMIT 200
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("assetId", assetId), (rs, n) ->
                new AssetEventView(rs.getObject("id", UUID.class), AssetEventType.valueOf(rs.getString("event_type")),
                        rs.getString("display_name"), read(rs.getString("details")), instant(rs, "created_at")));
    }

    // ---- discovery -----------------------------------------------------------------------

    List<ExistingAsset> activeAssetsInRange(UUID tenantId, String cidr) {
        return jdbc.query("""
                SELECT id, hostname, host(ip_address) AS ip, asset_type FROM assets
                 WHERE tenant_id = :tenantId AND status = 'ACTIVE' AND ip_address <<= CAST(:cidr AS inet)
                 ORDER BY hostname LIMIT 20
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("cidr", cidr),
                (rs, n) -> new ExistingAsset(rs.getObject("id", UUID.class), rs.getString("hostname"), rs.getString("ip"),
                        AssetType.valueOf(rs.getString("asset_type"))));
    }

    List<ExistingAsset> existing(UUID tenantId, Collection<String> hostnames, Collection<String> ips) {
        return jdbc.query("""
                SELECT id, hostname, host(ip_address) AS ip, asset_type FROM assets
                 WHERE tenant_id = :tenantId AND (hostname IN (:hostnames) OR host(ip_address) IN (:ips))
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("hostnames", hostnames).addValue("ips", ips),
                (rs, n) -> new ExistingAsset(rs.getObject("id", UUID.class), rs.getString("hostname"), rs.getString("ip"),
                        AssetType.valueOf(rs.getString("asset_type"))));
    }

    UUID insertRun(UUID tenantId, DiscoverySource source, String scope, UUID startedBy, Instant now, int newCount,
                   int matched) {
        return jdbc.queryForObject("""
                INSERT INTO asset_discovery_runs (tenant_id, source, scope, simulated, started_by, started_at, finished_at,
                                                  found_count, new_count, matched_count)
                VALUES (:tenantId, :source, :scope, TRUE, :by, :now, :now, :found, :new, :matched) RETURNING id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("source", source.name()).addValue("scope", scope)
                .addValue("by", startedBy).addValue("now", ts(now)).addValue("found", newCount + matched)
                .addValue("new", newCount).addValue("matched", matched), UUID.class);
    }

    @SuppressWarnings("java:S107")
    void insertResult(UUID tenantId, UUID runId, String hostname, String ip, AssetType type, String os,
                      DiscoveryOutcome outcome, UUID assetId) {
        jdbc.update("""
                INSERT INTO asset_discovery_results (tenant_id, run_id, hostname, ip_address, asset_type, operating_system,
                                                     outcome, review_status, asset_id)
                VALUES (:tenantId, :runId, :hostname, CAST(:ip AS inet), :type, :os, :outcome, :review, :assetId)
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("runId", runId).addValue("hostname", hostname)
                .addValue("ip", ip).addValue("type", type.name()).addValue("os", os).addValue("outcome", outcome.name())
                .addValue("review", outcome == DiscoveryOutcome.MATCHED ? "UPDATED" : "PENDING").addValue("assetId", assetId));
    }

    private static final String RUN_SELECT = """
            SELECT r.id, r.reference, r.source, r.scope, r.simulated, u.display_name, r.started_at, r.found_count,
                   r.new_count, r.matched_count,
                   (SELECT count(*) FROM asset_discovery_results x WHERE x.run_id = r.id AND x.review_status = 'PENDING') AS pending
              FROM asset_discovery_runs r LEFT JOIN users u ON u.id = r.started_by
            """;

    List<DiscoveryRunSummary> runs(UUID tenantId) {
        return jdbc.query(RUN_SELECT + " WHERE r.tenant_id = :tenantId ORDER BY r.started_at DESC LIMIT 100",
                new MapSqlParameterSource("tenantId", tenantId), (rs, n) -> run(rs));
    }

    Optional<DiscoveryRunSummary> run(UUID tenantId, UUID runId) {
        return jdbc.query(RUN_SELECT + " WHERE r.tenant_id = :tenantId AND r.id = :id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", runId), (rs, n) -> run(rs)).stream().findFirst();
    }

    List<DiscoveryResultView> results(UUID tenantId, UUID runId) {
        return jdbc.query("""
                SELECT x.id, x.hostname, host(x.ip_address) AS ip, x.asset_type, x.operating_system, x.outcome,
                       x.review_status, x.asset_id, a.reference
                  FROM asset_discovery_results x LEFT JOIN assets a ON a.id = x.asset_id
                 WHERE x.tenant_id = :tenantId AND x.run_id = :runId
                 ORDER BY x.outcome DESC, x.hostname
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("runId", runId), (rs, n) ->
                new DiscoveryResultView(rs.getObject("id", UUID.class), rs.getString("hostname"), rs.getString("ip"),
                        AssetType.valueOf(rs.getString("asset_type")), rs.getString("operating_system"),
                        DiscoveryOutcome.valueOf(rs.getString("outcome")), ReviewStatus.valueOf(rs.getString("review_status")),
                        rs.getObject("asset_id", UUID.class), rs.getString("reference")));
    }

    /** Locks the chosen results of the run so two reviewers cannot accept the same candidate twice. */
    List<PendingResult> lockResults(UUID tenantId, UUID runId, Collection<UUID> ids) {
        return jdbc.query("""
                SELECT id, run_id, hostname, host(ip_address) AS ip, asset_type, operating_system, review_status
                  FROM asset_discovery_results
                 WHERE tenant_id = :tenantId AND run_id = :runId AND id IN (:ids)
                 ORDER BY hostname FOR UPDATE
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("runId", runId).addValue("ids", ids),
                (rs, n) -> new PendingResult(rs.getObject("id", UUID.class), rs.getObject("run_id", UUID.class),
                        rs.getString("hostname"), rs.getString("ip"), AssetType.valueOf(rs.getString("asset_type")),
                        rs.getString("operating_system"), ReviewStatus.valueOf(rs.getString("review_status"))));
    }

    void review(UUID resultId, ReviewStatus status, UUID assetId, UUID reviewer, Instant now) {
        jdbc.update("""
                UPDATE asset_discovery_results SET review_status = :status, asset_id = :assetId, reviewed_by = :by,
                       reviewed_at = :now WHERE id = :id
                """, new MapSqlParameterSource("id", resultId).addValue("status", status.name()).addValue("assetId", assetId)
                .addValue("by", reviewer).addValue("now", ts(now)));
    }

    // ---- helpers -------------------------------------------------------------------------

    private static DiscoveryRunSummary run(ResultSet rs) throws SQLException {
        return new DiscoveryRunSummary(rs.getObject("id", UUID.class), rs.getString("reference"),
                DiscoverySource.valueOf(rs.getString("source")), rs.getString("scope"), rs.getBoolean("simulated"),
                rs.getString("display_name"), instant(rs, "started_at"), rs.getInt("found_count"), rs.getInt("new_count"),
                rs.getInt("matched_count"), rs.getInt("pending"));
    }

    static AssetSummary summary(ResultSet rs) throws SQLException {
        return new AssetSummary(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("hostname"),
                AssetType.valueOf(rs.getString("asset_type")), Criticality.valueOf(rs.getString("criticality")),
                Environment.valueOf(rs.getString("environment")),
                DataClassification.valueOf(rs.getString("data_classification")), rs.getString("ip"),
                rs.getString("operating_system"), rs.getObject("owner_id", UUID.class), rs.getString("owner_name"),
                rs.getString("owner_team"), rs.getBoolean("internet_facing"), tags(rs.getArray("tags")),
                AssetStatus.valueOf(rs.getString("status")), rs.getInt("risk_score"), instant(rs, "last_seen_at"));
    }

    private static List<String> tags(Array array) throws SQLException {
        if (array == null) {
            return List.of();
        }
        return List.of((String[]) array.getArray());
    }

    private static <E extends Enum<E>> void in(List<String> clauses, MapSqlParameterSource params, String column,
                                               String name, List<E> values) {
        if (values != null && !values.isEmpty()) {
            clauses.add(column + " IN (:" + name + ")");
            params.addValue(name, values.stream().map(Enum::name).toList());
        }
    }

    static String escapeLike(String text) {
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    private String write(Map<String, Object> details) {
        try {
            return json.writeValueAsString(details == null ? Map.of() : details);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private Map<String, Object> read(String text) {
        try {
            return text == null ? Map.of() : json.readValue(text, new TypeReference<Map<String, Object>>() {});
        } catch (JsonProcessingException e) {
            return Map.of();
        }
    }

    static Object ts(Instant instant) {
        return instant == null ? null : instant.atOffset(ZoneOffset.UTC);
    }

    static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }
}

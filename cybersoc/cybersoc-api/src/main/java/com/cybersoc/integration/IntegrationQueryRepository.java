package com.cybersoc.integration;

import com.cybersoc.integration.IntegrationDtos.HealthCheckResponse;
import com.cybersoc.integration.IntegrationDtos.IngestBatchResponse;
import com.cybersoc.integration.IntegrationDtos.IngestError;
import com.cybersoc.integration.IntegrationDtos.IntegrationSummary;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/** Read model of integrations, health history and ingestion batches, plus the counters ingestion updates. */
@Repository
class IntegrationQueryRepository {

    record DetailRow(IntegrationSummary summary, String tokenHint, boolean hasToken, String createdByName,
                     Instant createdAt, Instant updatedAt) {}

    private static final String SELECT = """
            SELECT i.id, i.name, i.category, i.connector_type, i.vendor, i.status, i.enabled, i.simulated,
                   i.last_event_at, i.health_checked_at, i.health_message, i.consecutive_failures, i.events_ingested,
                   i.alerts_ingested, i.ingest_token_hint, i.ingest_token_hash IS NOT NULL AS has_token, i.created_at,
                   i.updated_at, u.display_name AS created_by_name,
                   (SELECT count(*) FROM alerts a WHERE a.integration_id = i.id AND a.detected_at >= :since) AS alerts_24h
              FROM integrations i LEFT JOIN users u ON u.id = i.created_by
            """;

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;

    IntegrationQueryRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    List<IntegrationSummary> list(UUID tenantId, Instant since) {
        return jdbc.query(SELECT + " WHERE i.tenant_id = :tenantId ORDER BY i.name",
                new MapSqlParameterSource("tenantId", tenantId).addValue("since", ts(since)), (rs, n) -> summary(rs));
    }

    Optional<DetailRow> detail(UUID tenantId, UUID id, Instant since) {
        return jdbc.query(SELECT + " WHERE i.tenant_id = :tenantId AND i.id = :id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", id).addValue("since", ts(since)),
                (rs, n) -> new DetailRow(summary(rs), rs.getString("ingest_token_hint"), rs.getBoolean("has_token"),
                        rs.getString("created_by_name"), instant(rs, "created_at"), instant(rs, "updated_at")))
                .stream().findFirst();
    }

    // ---- health ----------------------------------------------------------------------

    void recordHealth(UUID tenantId, UUID integrationId, String status, int latencyMs, String message, UUID userId,
                      Instant at) {
        jdbc.update("""
                INSERT INTO integration_health_checks (tenant_id, integration_id, status, latency_ms, message, simulated,
                                                       checked_by, checked_at)
                VALUES (:tenantId, :id, :status, :latency, :message, TRUE, :userId, :at)
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", integrationId).addValue("status", status)
                .addValue("latency", latencyMs).addValue("message", message.length() > 500 ? message.substring(0, 500) : message)
                .addValue("userId", userId).addValue("at", ts(at)));
        jdbc.update("""
                UPDATE integrations
                   SET status = CASE WHEN enabled THEN :status ELSE status END,
                       health_message = :message, health_checked_at = :at,
                       consecutive_failures = CASE WHEN :status = 'DOWN' THEN consecutive_failures + 1 ELSE 0 END
                 WHERE id = :id
                """, new MapSqlParameterSource("id", integrationId).addValue("status", status)
                .addValue("message", message.length() > 500 ? message.substring(0, 497) + "..." : message)
                .addValue("at", ts(at)));
    }

    List<HealthCheckResponse> health(UUID tenantId, UUID integrationId, int limit) {
        return jdbc.query("""
                SELECT h.id, h.status, h.latency_ms, h.message, h.simulated, u.display_name AS checked_by_name, h.checked_at
                  FROM integration_health_checks h LEFT JOIN users u ON u.id = h.checked_by
                 WHERE h.tenant_id = :tenantId AND h.integration_id = :id ORDER BY h.checked_at DESC LIMIT :limit
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", integrationId).addValue("limit", limit),
                (rs, n) -> new HealthCheckResponse(rs.getObject("id", UUID.class), rs.getString("status"),
                        rs.getInt("latency_ms"), rs.getString("message"), rs.getBoolean("simulated"),
                        rs.getString("checked_by_name"), instant(rs, "checked_at")));
    }

    // ---- ingestion -------------------------------------------------------------------

    @SuppressWarnings("java:S107")
    UUID recordBatch(UUID tenantId, UUID integrationId, String channel, int received, int events, int alerts, int rejected,
                     List<IngestError> errors, Instant at) {
        String errorJson;
        try {
            errorJson = json.writeValueAsString(errors.size() > 20 ? errors.subList(0, 20) : errors);
        } catch (JsonProcessingException e) {
            errorJson = "[]";
        }
        UUID id = jdbc.queryForObject("""
                INSERT INTO integration_ingest_batches (tenant_id, integration_id, channel, received, events_stored,
                                                        alerts_raised, rejected, errors, received_at)
                VALUES (:tenantId, :id, :channel, :received, :events, :alerts, :rejected, CAST(:errors AS jsonb), :at)
                RETURNING id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", integrationId).addValue("channel", channel)
                .addValue("received", received).addValue("events", events).addValue("alerts", alerts)
                .addValue("rejected", rejected).addValue("errors", errorJson).addValue("at", ts(at)), UUID.class);
        if (events + alerts > 0) {
            jdbc.update("""
                    UPDATE integrations SET events_ingested = events_ingested + :events,
                                            alerts_ingested = alerts_ingested + :alerts, last_event_at = :at
                     WHERE id = :id
                    """, new MapSqlParameterSource("id", integrationId).addValue("events", events)
                    .addValue("alerts", alerts).addValue("at", ts(at)));
        }
        return id;
    }

    List<IngestBatchResponse> batches(UUID tenantId, UUID integrationId, int limit) {
        return jdbc.query("""
                SELECT id, channel, received, events_stored, alerts_raised, rejected, errors::text AS errors, received_at
                  FROM integration_ingest_batches WHERE tenant_id = :tenantId AND integration_id = :id
                 ORDER BY received_at DESC LIMIT :limit
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", integrationId).addValue("limit", limit),
                (rs, n) -> new IngestBatchResponse(rs.getObject("id", UUID.class), rs.getString("channel"),
                        rs.getInt("received"), rs.getInt("events_stored"), rs.getInt("alerts_raised"), rs.getInt("rejected"),
                        read(rs.getString("errors")), instant(rs, "received_at")));
    }

    /** Retention of ingestion history. */
    int purgeBatches(Instant cutoff) {
        return jdbc.update("DELETE FROM integration_ingest_batches WHERE received_at < :cutoff",
                new MapSqlParameterSource("cutoff", ts(cutoff)));
    }

    // ---- helpers -----------------------------------------------------------------------

    private List<IngestError> read(String text) {
        try {
            return json.readValue(text, new TypeReference<List<IngestError>>() {});
        } catch (JsonProcessingException e) {
            return List.of();
        }
    }

    private static IntegrationSummary summary(ResultSet rs) throws SQLException {
        return new IntegrationSummary(rs.getObject("id", UUID.class), rs.getString("name"), rs.getString("category"),
                rs.getString("connector_type"), rs.getString("vendor"), rs.getString("status"), rs.getBoolean("enabled"),
                rs.getBoolean("simulated"), instant(rs, "last_event_at"), instant(rs, "health_checked_at"),
                rs.getString("health_message"), rs.getInt("consecutive_failures"), rs.getLong("events_ingested"),
                rs.getLong("alerts_ingested"), rs.getLong("alerts_24h"));
    }

    private static Object ts(Instant instant) {
        return instant == null ? null : instant.atOffset(ZoneOffset.UTC);
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }
}

package com.cybersoc.common.outbox;

import com.cybersoc.common.web.CorrelationIdFilter;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

/** The producer side: writes an event in the business transaction. */
@Component
public class Outbox {

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;
    private final OutboxProperties properties;
    private final ObjectProvider<OutboxConsumer> consumers;
    private final Clock clock;

    /** Consumers are looked up lazily: they depend on domain services, which depend on this class. */
    public Outbox(NamedParameterJdbcTemplate jdbc, ObjectMapper json, OutboxProperties properties,
                  ObjectProvider<OutboxConsumer> consumers, Clock clock) {
        this.jdbc = jdbc;
        this.json = json;
        this.properties = properties;
        this.consumers = consumers;
        this.clock = clock;
    }

    /** Whether producers should append here instead of publishing in memory. */
    public boolean publishes() {
        return properties.publishEnabled();
    }

    /**
     * Stores an event and one pending delivery per consumer in the CALLER'S transaction (it fails without one).
     *
     * @param dedupeKey identifies the business event; appending it again is a no-op
     * @param payload   written as JSON; must not contain secrets
     * @return false if this event was stored before
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public boolean append(UUID tenantId, String type, int version, UUID aggregateId, String dedupeKey, Object payload,
                          Instant occurredAt) {
        Instant now = clock.instant();
        UUID id = UUID.randomUUID();
        int inserted = jdbc.update("""
                INSERT INTO outbox_events (id, tenant_id, event_type, event_version, aggregate_id, dedupe_key,
                                           correlation_id, payload, occurred_at, created_at)
                VALUES (:id, :tenantId, :type, :version, :aggregateId, :dedupeKey, :correlationId, CAST(:payload AS jsonb),
                        :occurredAt, :now)
                ON CONFLICT ON CONSTRAINT uq_outbox_events_dedupe DO NOTHING""",
                new MapSqlParameterSource("id", id).addValue("tenantId", tenantId).addValue("type", type)
                        .addValue("version", version).addValue("aggregateId", aggregateId)
                        .addValue("dedupeKey", dedupeKey).addValue("correlationId", correlationId())
                        .addValue("payload", json.writeValueAsString(payload))
                        .addValue("occurredAt", java.sql.Timestamp.from(occurredAt))
                        .addValue("now", java.sql.Timestamp.from(now)));
        if (inserted == 0) {
            return false;
        }
        List<OutboxConsumer> interested = consumers.stream()
                .filter(c -> c.eventType().equals(type) && c.eventVersion() == version).toList();
        if (interested.isEmpty()) {
            throw new IllegalStateException("No outbox consumer for " + type + " v" + version);
        }
        interested.forEach(c -> jdbc.update("""
                INSERT INTO outbox_deliveries (event_id, consumer, next_attempt_at) VALUES (:id, :consumer, :now)""",
                new MapSqlParameterSource("id", id).addValue("consumer", c.name())
                        .addValue("now", java.sql.Timestamp.from(now))));
        return true;
    }

    private static String correlationId() {
        String id = MDC.get(CorrelationIdFilter.MDC_KEY);
        return id == null || id.length() <= 100 ? id : id.substring(0, 100);
    }
}

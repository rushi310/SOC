package com.cybersoc.common.outbox;

import com.cybersoc.common.scheduling.JobLocks;
import com.cybersoc.common.web.CorrelationIdFilter;
import io.micrometer.core.instrument.MeterRegistry;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Delivers outbox events, oldest first. Three short transactions per delivery:
 * <ol>
 *   <li><b>claim</b>: takes a due row (SKIP LOCKED), counts the attempt and hides it for the claim timeout, so a worker
 *       that dies mid-way cannot lose the event or loop on it without the attempt being counted;</li>
 *   <li><b>handle</b>: locks the row, checks that the claim is still ours, runs the consumer, marks it DONE: all or
 *       nothing for database work that joins the transaction;</li>
 *   <li><b>fail</b> (only on error): schedules the retry with exponential backoff, or marks it DEAD.</li>
 * </ol>
 * One failing delivery never blocks the others.
 */
@Component
public class OutboxDispatcher {

    private static final Logger log = LoggerFactory.getLogger(OutboxDispatcher.class);

    /** Counts of one run. */
    public record Result(int delivered, int failed) {}

    private record Claim(OutboxMessage message, String consumer, int attempts, UUID token) {}

    private final NamedParameterJdbcTemplate jdbc;
    private final OutboxProperties properties;
    private final ObjectProvider<OutboxConsumer> consumers;
    private final TransactionTemplate transactions;
    private final MeterRegistry metrics;
    private final Clock clock;

    public OutboxDispatcher(NamedParameterJdbcTemplate jdbc, OutboxProperties properties,
                            ObjectProvider<OutboxConsumer> consumers, PlatformTransactionManager transactionManager,
                            MeterRegistry metrics, Clock clock) {
        this.jdbc = jdbc;
        this.properties = properties;
        this.consumers = consumers;
        this.transactions = new TransactionTemplate(transactionManager);
        this.transactions.setPropagationBehavior(TransactionTemplate.PROPAGATION_REQUIRES_NEW);
        this.metrics = metrics;
        this.clock = clock;
    }

    /** Delivers up to one batch of due deliveries of the consumers this instance knows. */
    public Result dispatchDue() {
        Map<String, OutboxConsumer> byName = consumers.stream()
                .collect(Collectors.toMap(OutboxConsumer::name, Function.identity()));
        int delivered = 0;
        int failed = 0;
        for (int i = 0; i < properties.batchSize(); i++) {
            Claim claim = transactions.execute(status -> claim(byName).orElse(null));
            if (claim == null) {
                break;
            }
            if (deliver(claim, byName.get(claim.consumer()))) {
                delivered++;
            } else {
                failed++;
            }
        }
        return new Result(delivered, failed);
    }

    /** Deletes events that every consumer completed before the retention time. DEAD and pending ones are kept. */
    public int purge() {
        return jdbc.update("""
                DELETE FROM outbox_events e
                 WHERE e.created_at < :before
                   AND NOT EXISTS (SELECT 1 FROM outbox_deliveries d WHERE d.event_id = e.id
                                    AND (d.status <> 'DONE' OR d.completed_at >= :before))""",
                new MapSqlParameterSource("before", Timestamp.from(clock.instant().minus(properties.retention()))));
    }

    private Optional<Claim> claim(Map<String, OutboxConsumer> byName) {
        if (byName.isEmpty()) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        UUID token = UUID.randomUUID();
        return jdbc.query("""
                WITH due AS (
                    SELECT d.event_id, d.consumer
                      FROM outbox_deliveries d JOIN outbox_events e ON e.id = d.event_id
                     WHERE d.status = 'PENDING' AND d.next_attempt_at <= :now AND d.consumer IN (:consumers)
                     ORDER BY e.seq LIMIT 1
                       FOR UPDATE OF d SKIP LOCKED)
                UPDATE outbox_deliveries d
                   SET attempts = d.attempts + 1, claim_token = :token, next_attempt_at = :hiddenUntil
                  FROM due, outbox_events e
                 WHERE d.event_id = due.event_id AND d.consumer = due.consumer AND e.id = d.event_id
                RETURNING e.id, e.tenant_id, e.event_type, e.event_version, e.aggregate_id, e.correlation_id,
                          e.occurred_at, e.payload::text, d.consumer, d.attempts""",
                new MapSqlParameterSource("now", Timestamp.from(now)).addValue("consumers", byName.keySet())
                        .addValue("token", token)
                        .addValue("hiddenUntil", Timestamp.from(now.plus(properties.claimTimeout()))),
                (rs, i) -> new Claim(new OutboxMessage(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class),
                        rs.getString(3), rs.getInt(4), rs.getObject(5, UUID.class), rs.getString(6),
                        rs.getTimestamp(7).toInstant(), rs.getString(8)), rs.getString(9), rs.getInt(10), token))
                .stream().findFirst();
    }

    private boolean deliver(Claim claim, OutboxConsumer consumer) {
        String previous = MDC.get(CorrelationIdFilter.MDC_KEY);
        if (claim.message().correlationId() != null) {
            MDC.put(CorrelationIdFilter.MDC_KEY, claim.message().correlationId());
        }
        try {
            if (claim.attempts() > properties.maxAttempts()) {
                // Its worker died (or timed out) on the last allowed attempt, so nobody recorded a failure.
                throw new IllegalStateException("worker stopped before completing the last attempt");
            }
            Boolean done = transactions.execute(status -> {
                if (!lock(claim)) {
                    return false;
                }
                consumer.handle(claim.message());
                complete(claim);
                return true;
            });
            if (Boolean.TRUE.equals(done)) {
                count(claim, "delivered");
            }
            return Boolean.TRUE.equals(done);
        } catch (DeliveryDeferredException e) {
            transactions.executeWithoutResult(status -> defer(claim, e));
            return false;
        } catch (RuntimeException e) {
            transactions.executeWithoutResult(status -> fail(claim, e));
            return false;
        } finally {
            if (previous == null) {
                MDC.remove(CorrelationIdFilter.MDC_KEY);
            } else {
                MDC.put(CorrelationIdFilter.MDC_KEY, previous);
            }
        }
    }

    /** False if another worker took over after our claim expired: it must not be handled twice. */
    private boolean lock(Claim claim) {
        return !jdbc.queryForList("""
                SELECT 1 FROM outbox_deliveries
                 WHERE event_id = :event AND consumer = :consumer AND claim_token = :token AND status = 'PENDING'
                   FOR UPDATE""", key(claim), Integer.class).isEmpty();
    }

    private void complete(Claim claim) {
        jdbc.update("""
                UPDATE outbox_deliveries SET status = 'DONE', completed_at = :now, last_error = NULL
                 WHERE event_id = :event AND consumer = :consumer""",
                key(claim).addValue("now", Timestamp.from(clock.instant())));
    }

    /** Gives the attempt back and waits: a deferred event never becomes DEAD for waiting. */
    private void defer(Claim claim, DeliveryDeferredException e) {
        jdbc.update("""
                UPDATE outbox_deliveries
                   SET attempts = greatest(attempts - 1, 0), next_attempt_at = :next, last_error = :error, claim_token = NULL
                 WHERE event_id = :event AND consumer = :consumer AND claim_token = :token AND status = 'PENDING'""",
                key(claim).addValue("next", Timestamp.from(clock.instant().plus(e.delay())))
                        .addValue("error", "Deferred: " + e.getMessage()));
    }

    private void fail(Claim claim, RuntimeException e) {
        boolean dead = claim.attempts() >= properties.maxAttempts();
        Duration delay = properties.backoff(claim.attempts());
        String error = e.getClass().getSimpleName() + ": " + e.getMessage();
        int rows = jdbc.update("""
                UPDATE outbox_deliveries
                   SET status = :status, next_attempt_at = :next, last_error = :error, claim_token = NULL
                 WHERE event_id = :event AND consumer = :consumer AND claim_token = :token AND status = 'PENDING'""",
                key(claim).addValue("status", dead ? "DEAD" : "PENDING")
                        .addValue("next", Timestamp.from(clock.instant().plus(delay)))
                        .addValue("error", error.length() <= 500 ? error : error.substring(0, 500)));
        if (rows == 0) {
            return;
        }
        count(claim, dead ? "dead" : "failed");
        if (dead) {
            log.error("Outbox event {} ({}) is DEAD for {} after {} attempts", claim.message().eventId(),
                    claim.message().type(), claim.consumer(), claim.attempts(), e);
        } else {
            log.warn("Outbox event {} ({}) failed for {} (attempt {}), retry in {}: {}", claim.message().eventId(),
                    claim.message().type(), claim.consumer(), claim.attempts(), delay, error);
        }
    }

    private static MapSqlParameterSource key(Claim claim) {
        return new MapSqlParameterSource("event", claim.message().eventId()).addValue("consumer", claim.consumer())
                .addValue("token", claim.token());
    }

    private void count(Claim claim, String outcome) {
        metrics.counter("cybersoc.outbox.deliveries", "consumer", claim.consumer(), "outcome", outcome).increment();
    }

    /** Runs on one instance at a time; correctness does not depend on it (rows are claimed), it only keeps order. */
    @Component
    @ConditionalOnProperty(prefix = "cybersoc.outbox", name = "dispatch-enabled", havingValue = "true")
    static class Schedule {

        private final OutboxDispatcher dispatcher;
        private final JobLocks locks;

        Schedule(OutboxDispatcher dispatcher, JobLocks locks) {
            this.dispatcher = dispatcher;
            this.locks = locks;
        }

        @Scheduled(initialDelayString = "PT5S", fixedDelayString = "${cybersoc.outbox.interval-ms:1000}")
        void dispatch() {
            // Short: a killed instance must not hold up delivery. Overlap is harmless, rows are claimed one by one.
            locks.runExclusive("outbox-dispatcher", Duration.ofSeconds(30), Duration.ZERO, dispatcher::dispatchDue);
        }

        @Scheduled(initialDelayString = "PT3M", fixedDelayString = "PT1H")
        void purge() {
            locks.runExclusive("outbox-purge", Duration.ofMinutes(55), Duration.ofMinutes(50), dispatcher::purge);
        }
    }
}

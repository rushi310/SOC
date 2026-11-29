package com.cybersoc.common.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.alert.AlertService;
import com.cybersoc.alert.AlertService.NewAlert;
import com.cybersoc.alert.AlertService.RaisedAlert;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.support.AbstractIntegrationTest;
import com.jayway.jsonpath.JsonPath;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.support.TransactionTemplate;

/** The outbox with publishing switched on (it is off by default; see OutboxDisabledIT). */
@TestPropertySource(properties = {"cybersoc.outbox.publish-enabled=true", "cybersoc.outbox.max-attempts=3"})
@Import(OutboxIT.Consumers.class)
class OutboxIT extends AbstractIntegrationTest {

    static final String TYPE = "test.happened";

    /** A consumer whose behaviour each test defines. */
    static class Recorder implements OutboxConsumer {

        final Map<UUID, AtomicInteger> handled = new ConcurrentHashMap<>();
        volatile Consumer<OutboxMessage> behaviour = m -> {};

        @Override
        public String name() {
            return "test.recorder";
        }

        @Override
        public String eventType() {
            return TYPE;
        }

        @Override
        public int eventVersion() {
            return 1;
        }

        @Override
        public void handle(OutboxMessage message) {
            handled.computeIfAbsent(message.aggregateId(), k -> new AtomicInteger()).incrementAndGet();
            behaviour.accept(message);
        }

        int count(UUID aggregate) {
            return handled.containsKey(aggregate) ? handled.get(aggregate).get() : 0;
        }
    }

    @TestConfiguration
    static class Consumers {
        @Bean
        Recorder recorder() {
            return new Recorder();
        }
    }

    @Autowired private Outbox outbox;
    @Autowired private OutboxDispatcher dispatcher;
    @Autowired private OutboxProperties properties;
    @Autowired private Recorder recorder;
    @Autowired private AlertService alerts;
    @Autowired private TransactionTemplate tx;

    private UUID tenant;

    @BeforeEach
    void setUp() {
        tenant = newTenant();
        jdbc.update("DELETE FROM outbox_events");
        recorder.behaviour = m -> {};
    }

    // ---- helpers ------------------------------------------------------------------------

    private UUID append() {
        UUID aggregate = UUID.randomUUID();
        tx.executeWithoutResult(s -> outbox.append(tenant, TYPE, 1, aggregate, aggregate.toString(),
                Map.of("text", "hello"), Instant.now()));
        return aggregate;
    }

    private Map<String, Object> delivery(UUID aggregate) {
        return jdbc.queryForMap("""
                SELECT d.* FROM outbox_deliveries d JOIN outbox_events e ON e.id = d.event_id
                 WHERE e.aggregate_id = ? AND d.consumer = 'test.recorder'""", aggregate);
    }

    private void makeDue() {
        jdbc.update("UPDATE outbox_deliveries SET next_attempt_at = now() - interval '1 second' WHERE status = 'PENDING'");
    }

    private int count(String sql, Object... args) {
        return jdbc.queryForObject(sql, Integer.class, args);
    }

    private ResultActions send(String path, String token, Object body) throws Exception {
        return mvc.perform(post(path).header(HttpHeaders.AUTHORIZATION, bearer(token))
                .contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body)));
    }

    /** An ACTIVE playbook that notifies on every alert of the tenant. */
    private UUID playbook(String token) throws Exception {
        Map<String, Object> request = new HashMap<>(Map.of("name", "PB " + UUID.randomUUID(), "triggerType", "ALERT",
                "conditions", Map.of("minSeverity", "LOW"), "maxRunsPerHour", 50,
                "steps", List.of(Map.of("key", "n", "name", "Notify", "type", "NOTIFY", "message", "{{alert.reference}}"))));
        String created = send("/api/v1/playbooks", token, request).andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        String id = JsonPath.read(created, "$.summary.id");
        send("/api/v1/playbooks/" + id + "/activate", token, Map.of("version", JsonPath.read(created, "$.version")))
                .andExpect(status().isOk());
        return UUID.fromString(id);
    }

    private RaisedAlert raise(UUID tenantId) {
        return tx.execute(s -> alerts.raise(new NewAlert(tenantId, "Outbox test", "d", Severity.HIGH, "Test", "10.77.0.5",
                null, Instant.now(), null, null, "detection_rule", "RULE-1")));
    }

    private int runsFor(UUID alertId) {
        return count("SELECT count(*) FROM playbook_runs WHERE alert_id = ?", alertId);
    }

    // ---- producer -----------------------------------------------------------------------

    @Test
    void anEventExistsExactlyWhenItsTransactionCommitted() {
        assertThatThrownBy(() -> outbox.append(tenant, TYPE, 1, tenant, "k", Map.of(), Instant.now()))
                .isInstanceOf(IllegalTransactionStateException.class);
        tx.executeWithoutResult(s -> {
            outbox.append(tenant, TYPE, 1, tenant, "k", Map.of(), Instant.now());
            s.setRollbackOnly();
        });
        assertThat(count("SELECT count(*) FROM outbox_events WHERE tenant_id = ?", tenant)).isZero();
        append();
        assertThat(count("SELECT count(*) FROM outbox_events WHERE tenant_id = ?", tenant)).isOne();
    }

    @Test
    void theSameBusinessEventIsStoredOncePerTenant() {
        UUID id = UUID.randomUUID();
        List<Boolean> stored = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            stored.add(tx.execute(s -> outbox.append(tenant, TYPE, 1, id, "same", Map.of(), Instant.now())));
        }
        UUID other = newTenant();
        stored.add(tx.execute(s -> outbox.append(other, TYPE, 1, id, "same", Map.of(), Instant.now())));
        assertThat(stored).containsExactly(true, false, true);
        assertThat(count("SELECT count(*) FROM outbox_deliveries d JOIN outbox_events e ON e.id = d.event_id"
                + " WHERE e.tenant_id = ?", tenant)).isOne();
    }

    // ---- delivery -----------------------------------------------------------------------

    @Test
    void deliversOnceAndKeepsTheRecord() {
        UUID a = append();
        assertThat(dispatcher.dispatchDue().delivered()).isOne();
        assertThat(dispatcher.dispatchDue().delivered()).isZero();
        assertThat(recorder.count(a)).isOne();
        assertThat(delivery(a)).containsEntry("status", "DONE").containsEntry("attempts", 1);
        assertThat(delivery(a).get("completed_at")).isNotNull();
    }

    @Test
    void failuresAreRetriedWithBackoffAndDoNotBlockOthers() {
        UUID bad = append();
        UUID good = append();
        recorder.behaviour = m -> {
            if (m.aggregateId().equals(bad) && recorder.count(bad) < 3) {
                throw new IllegalStateException("not yet");
            }
        };
        OutboxDispatcher.Result first = dispatcher.dispatchDue();
        assertThat(first).isEqualTo(new OutboxDispatcher.Result(1, 1));
        assertThat(recorder.count(good)).isOne();
        assertThat(delivery(bad)).containsEntry("status", "PENDING").containsEntry("attempts", 1);
        assertThat((String) delivery(bad).get("last_error")).contains("not yet");
        assertThat(dispatcher.dispatchDue()).as("hidden until the backoff ends").isEqualTo(new OutboxDispatcher.Result(0, 0));
        makeDue();
        dispatcher.dispatchDue();
        makeDue();
        assertThat(dispatcher.dispatchDue().delivered()).isOne();
        assertThat(delivery(bad)).containsEntry("status", "DONE").containsEntry("attempts", 3).containsEntry("last_error", null);
    }

    @Test
    void givesUpAfterTheLastAttemptAndKeepsTheEvent() {
        UUID a = append();
        recorder.behaviour = m -> {
            throw new IllegalStateException("broken");
        };
        for (int i = 0; i < 5; i++) {
            makeDue();
            dispatcher.dispatchDue();
        }
        assertThat(recorder.count(a)).isEqualTo(3);
        assertThat(delivery(a)).containsEntry("status", "DEAD").containsEntry("attempts", 3);
    }

    @Test
    void aDeferredDeliveryWaitsWithoutUsingUpItsAttempts() {
        UUID a = append();
        recorder.behaviour = m -> {
            throw new DeliveryDeferredException("not now", java.time.Duration.ofMinutes(1));
        };
        for (int i = 0; i < 6; i++) {
            makeDue();
            dispatcher.dispatchDue();
        }
        assertThat(delivery(a)).containsEntry("status", "PENDING").containsEntry("attempts", 0)
                .containsEntry("last_error", "Deferred: not now");
        recorder.behaviour = m -> {};
        makeDue();
        dispatcher.dispatchDue();
        assertThat(delivery(a)).containsEntry("status", "DONE");
    }

    @Test
    void theConsumersDatabaseWorkRollsBackWithAFailure() {
        UUID a = append();
        String slug = "outbox-" + a.toString().substring(0, 8);
        JdbcTemplate database = jdbc;
        recorder.behaviour = m -> {
            database.update("INSERT INTO tenants (slug, name) VALUES (?, 'x')", slug);
            if (recorder.count(a) == 1) {
                throw new IllegalStateException("after writing");
            }
        };
        dispatcher.dispatchDue();
        assertThat(count("SELECT count(*) FROM tenants WHERE slug = ?", slug)).isZero();
        makeDue();
        dispatcher.dispatchDue();
        assertThat(count("SELECT count(*) FROM tenants WHERE slug = ?", slug)).isOne();
    }

    @Test
    void aDeliveryWhoseWorkerDiedIsTakenOver() {
        UUID a = append();
        // What a claim leaves behind when the process stops before handling.
        jdbc.update("UPDATE outbox_deliveries SET attempts = 1, claim_token = ?, next_attempt_at = now() + interval '5 minutes'",
                UUID.randomUUID());
        assertThat(dispatcher.dispatchDue().delivered()).as("still claimed").isZero();
        makeDue();
        assertThat(dispatcher.dispatchDue().delivered()).isOne();
        assertThat(delivery(a)).containsEntry("attempts", 2).containsEntry("status", "DONE");
    }

    @Test
    void aDeliveryThatKeepsKillingItsWorkerEndsDeadWithoutBeingHandledAgain() {
        UUID a = append();
        jdbc.update("UPDATE outbox_deliveries SET attempts = 3, claim_token = ?", UUID.randomUUID());
        dispatcher.dispatchDue();
        assertThat(recorder.count(a)).isZero();
        assertThat(delivery(a)).containsEntry("status", "DEAD");
    }

    @Test
    void nobodyCanTakeOverADeliveryWhileItIsBeingHandled() {
        UUID a = append();
        List<Integer> available = new ArrayList<>();
        recorder.behaviour = m -> countClaimable(available);
        dispatcher.dispatchDue();
        assertThat(available).as("rows another worker could claim meanwhile").containsExactly(0);
        assertThat(delivery(a)).containsEntry("status", "DONE");
    }

    /** What a second worker would see: the same SKIP LOCKED selection on its own connection. */
    private void countClaimable(List<Integer> available) {
        try (ExecutorService other = Executors.newSingleThreadExecutor()) {
            available.add(other.submit(() -> jdbc.queryForList("""
                    SELECT 1 FROM outbox_deliveries WHERE consumer = 'test.recorder' AND status = 'PENDING'
                       FOR UPDATE SKIP LOCKED""", Integer.class).size()).get());
        } catch (InterruptedException | ExecutionException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void parallelDispatchersHandleEachEventOnce() throws Exception {
        List<UUID> ids = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            ids.add(append());
        }
        try (ExecutorService pool = Executors.newFixedThreadPool(4)) {
            List<Future<OutboxDispatcher.Result>> results = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                results.add(pool.submit(dispatcher::dispatchDue));
            }
            int delivered = 0;
            for (Future<OutboxDispatcher.Result> r : results) {
                delivered += r.get().delivered();
            }
            assertThat(delivered).isEqualTo(40);
        }
        assertThat(ids).allSatisfy(id -> assertThat(recorder.count(id)).isOne());
    }

    @Test
    void purgeKeepsPendingDeadAndRecentEvents() {
        UUID done = append();
        dispatcher.dispatchDue();
        UUID pending = append();
        UUID dead = append();
        jdbc.update("""
                UPDATE outbox_deliveries SET status = 'DEAD'
                 WHERE event_id = (SELECT id FROM outbox_events WHERE aggregate_id = ?)""", dead);
        assertThat(dispatcher.purge()).as("recent").isZero();
        jdbc.update("UPDATE outbox_events SET created_at = created_at - interval '30 days'");
        jdbc.update("UPDATE outbox_deliveries SET completed_at = completed_at - interval '30 days' WHERE status = 'DONE'");
        assertThat(dispatcher.purge()).isOne();
        assertThat(jdbc.queryForList("SELECT aggregate_id FROM outbox_events", UUID.class)).doesNotContain(done)
                .contains(pending, dead);
    }

    @Test
    void backoffGrowsAndIsCapped() {
        assertThat(List.of(properties.backoff(1), properties.backoff(2), properties.backoff(3)))
                .containsExactly(properties.firstBackoff(), properties.firstBackoff().multipliedBy(2),
                        properties.firstBackoff().multipliedBy(4));
        assertThat(properties.backoff(60)).isEqualTo(properties.maxBackoff());
    }

    // ---- alert.raised, end to end ---------------------------------------------------------

    @Test
    void anAlertReachesPlaybooksAndAssetsExactlyOnceEvenIfRedelivered() throws Exception {
        String manager = accessToken(newUser(tenant, "SOC_MANAGER"));
        playbook(manager);
        send("/api/v1/assets", manager, Map.of("hostname", "outbox-" + UUID.randomUUID().toString().substring(0, 8),
                "assetType", "SERVER", "criticality", "HIGH", "ipAddress", "10.77.0.5")).andExpect(status().isCreated());
        UUID other = newTenant();
        playbook(accessToken(newUser(other, "SOC_MANAGER")));

        RaisedAlert alert = raise(tenant);
        assertThat(runsFor(alert.id())).as("nothing happens before the dispatcher runs").isZero();
        dispatcher.dispatchDue();
        assertThat(runsFor(alert.id())).as("only the alert's own tenant").isOne();
        assertThat(count("SELECT count(*) FROM asset_links WHERE alert_id = ?", alert.id())).isOne();

        jdbc.update("UPDATE outbox_deliveries SET status = 'PENDING', completed_at = NULL, next_attempt_at = now() - interval '1 second'");
        assertThat(dispatcher.dispatchDue().delivered()).isEqualTo(2);
        assertThat(runsFor(alert.id())).isOne();
        assertThat(count("SELECT count(*) FROM asset_links WHERE alert_id = ?", alert.id())).isOne();
        assertThat(count("SELECT count(*) FROM asset_events WHERE tenant_id = ? AND event_type = 'LINKED'", tenant)).isOne();
    }

    @Test
    void aRolledBackAlertTriggersNothing() throws Exception {
        playbook(accessToken(newUser(tenant, "SOC_MANAGER")));
        tx.executeWithoutResult(s -> {
            raise(tenant);
            s.setRollbackOnly();
        });
        dispatcher.dispatchDue();
        assertThat(count("SELECT count(*) FROM playbook_runs WHERE tenant_id = ?", tenant)).isZero();
    }

    /** Version 1 of the event: fields may be added, never removed or renamed (a change needs version 2). */
    @Test
    void alertRaisedVersionOneKeepsItsFields() {
        raise(tenant);
        String payload = jdbc.queryForObject("SELECT payload::text FROM outbox_events WHERE tenant_id = ?", String.class, tenant);
        Map<String, Object> fields = JsonPath.parse(payload).json();
        assertThat(fields).containsKeys("tenantId", "alertId", "reference", "title", "severity", "source", "sourceIp",
                "destinationIp", "origin").containsEntry("severity", "HIGH").containsEntry("tenantId", tenant.toString());
    }
}

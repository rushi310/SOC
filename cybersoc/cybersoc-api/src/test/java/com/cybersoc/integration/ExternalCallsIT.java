package com.cybersoc.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.integration.connector.Connector;
import com.cybersoc.intel.IntelEnums.IntelVerdict;
import com.cybersoc.intel.enrichment.EnrichmentProvider;
import com.cybersoc.support.AbstractIntegrationTest;
import com.jayway.jsonpath.JsonPath;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

/** Health checks and enrichment (Phase 19.6): outside transactions, bounded, and one failure affects nothing else. */
@TestPropertySource(properties = {"cybersoc.external.call-timeout=1s", "spring.datasource.hikari.maximum-pool-size=4"})
@Import(ExternalCallsIT.Fakes.class)
class ExternalCallsIT extends AbstractIntegrationTest {

    static final String UNUSUAL = "secret-detail-of-the-exception";

    /** Health per integration name; every call records whether a transaction was active. */
    static class HealthConnector implements Connector {
        final Map<String, Supplier<HealthResult>> behaviours = new ConcurrentHashMap<>();
        final List<String> calls = new CopyOnWriteArrayList<>();
        final List<Boolean> inTransaction = new CopyOnWriteArrayList<>();

        @Override public String type() { return "SIM_HEALTH_TEST"; }
        @Override public String category() { return "EDR"; }
        @Override public String displayName() { return "Health test"; }
        @Override public String description() { return "Health test"; }
        @Override public List<ConfigField> configFields() { return List.of(); }
        @Override public List<ActionDefinition> actions() { return List.of(); }
        @Override public ActionResult execute(ConnectorContext c, String a, Map<String, String> p, int n) { return ActionResult.failed("none"); }
        @Override public MappedRecord map(Map<String, Object> raw, Instant now) { throw new IllegalArgumentException("none"); }
        @Override public List<Map<String, Object>> sample(ConnectorContext c, Instant now) { return List.of(); }

        @Override
        public HealthResult checkHealth(ConnectorContext context) {
            calls.add(context.name());
            inTransaction.add(TransactionSynchronizationManager.isActualTransactionActive());
            return behaviours.getOrDefault(context.name(), () -> new HealthResult("HEALTHY", 5, "fine")).get();
        }
    }

    static class TestProvider implements EnrichmentProvider {
        volatile Supplier<Result> behaviour = () -> new Result(IntelVerdict.MALICIOUS, 90, "test verdict", Map.of());
        final List<Boolean> inTransaction = new CopyOnWriteArrayList<>();

        @Override public String name() { return "TEST-Provider"; }
        @Override public boolean simulated() { return true; }
        @Override public int weight() { return 1; }
        @Override public boolean supports(ObservableType type) { return true; }

        @Override
        public Result lookup(ObservableType type, String value) {
            inTransaction.add(TransactionSynchronizationManager.isActualTransactionActive());
            return behaviour.get();
        }
    }

    @TestConfiguration
    static class Fakes {
        @Bean HealthConnector healthConnector() { return new HealthConnector(); }
        @Bean TestProvider testProvider() { return new TestProvider(); }
    }

    @Autowired private HealthConnector connector;
    @Autowired private TestProvider provider;
    @Autowired private IntegrationService integrations;
    @Autowired private ConnectorGateway gateway;
    @Autowired private TransactionTemplate tx;

    private UUID tenant;
    private String manager;
    private String managerEmail;
    private String analyst;

    @BeforeEach
    void setUp() throws Exception {
        connector.behaviours.clear();
        connector.calls.clear();
        connector.inTransaction.clear();
        provider.inTransaction.clear();
        provider.behaviour = () -> new EnrichmentProvider.Result(IntelVerdict.MALICIOUS, 90, "test verdict", Map.of());
        tenant = newTenant();
        managerEmail = newUser(tenant, "SOC_MANAGER");
        manager = accessToken(managerEmail);
        analyst = accessToken(newUser(tenant, "THREAT_INTEL_ANALYST"));
    }

    // ---- helpers --------------------------------------------------------------------------

    private MockHttpServletResponse send(String method, String path, String token, Object body) throws Exception {
        var request = "GET".equals(method) ? get(path) : post(path);
        request.header(HttpHeaders.AUTHORIZATION, bearer(token));
        if (body != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body));
        }
        return mvc.perform(request).andReturn().getResponse();
    }

    private String ok(MockHttpServletResponse response) throws Exception {
        assertThat(response.getStatus()).as(response.getContentAsString()).isBetween(200, 299);
        return response.getContentAsString();
    }

    private String integration(String name) throws Exception {
        return JsonPath.read(ok(send("POST", "/api/v1/integrations", manager,
                Map.of("connectorType", "SIM_HEALTH_TEST", "name", name, "config", Map.of()))), "$.summary.id");
    }

    private String indicator(String value) throws Exception {
        return JsonPath.read(ok(send("POST", "/api/v1/intel/indicators", analyst, Map.of("type", "DOMAIN", "value", value))), "$.id");
    }

    private String status(String id) {
        return jdbc.queryForObject("SELECT status FROM integrations WHERE id = ?", String.class, UUID.fromString(id));
    }

    private int count(String sql, Object... args) {
        return jdbc.queryForObject(sql, Integer.class, args);
    }

    private int audits(String action) {
        return count("SELECT count(*) FROM audit_logs WHERE tenant_id = ? AND action = ?", tenant, action);
    }

    private static <T> T slow(long millis, T value) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return value;
    }

    private void suspend() {
        jdbc.update("UPDATE tenants SET status = 'SUSPENDED', suspended_at = now(), suspended_reason = 't' WHERE id = ?", tenant);
    }

    // ---- health checks ----------------------------------------------------------------------

    @Test
    void healthChecksNeverRunInsideATransaction() throws Exception {
        String id = integration("Plain");
        ok(send("POST", "/api/v1/integrations/" + id + "/health-checks", manager, null));
        integrations.checkAll();
        assertThat(connector.inTransaction).hasSizeGreaterThanOrEqualTo(3).containsOnly(false);
        assertThatThrownBy(() -> tx.execute(s -> integrations.checkAll())).isInstanceOf(IllegalStateException.class);
        assertThat(audits("INTEGRATION_CREATED")).isOne();
        assertThat(audits("INTEGRATION_HEALTH_CHECKED")).as("after creating and by hand; the scheduled one is not audited").isEqualTo(2);
        assertThat(count("SELECT count(*) FROM integration_health_checks WHERE integration_id = ?", UUID.fromString(id))).isEqualTo(3);
    }

    @Test
    void aHangingOrFailingTargetIsDownAndAffectsNoOther() throws Exception {
        String hanging = integration("Hanging");
        String failing = integration("Failing");
        String fine = integration("Fine");
        connector.behaviours.put("Hanging", () -> slow(5000, new Connector.HealthResult("HEALTHY", 1, "late")));
        connector.behaviours.put("Failing", () -> {
            throw new IllegalStateException(UNUSUAL);
        });
        long begin = System.nanoTime();
        integrations.checkAll();
        assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - begin)).as("bounded").isLessThan(4000);
        assertThat(List.of(status(hanging), status(failing), status(fine))).containsExactly("DOWN", "DOWN", "HEALTHY");
        assertThat(jdbc.queryForObject("SELECT health_message FROM integrations WHERE id = ?", String.class, UUID.fromString(failing)))
                .contains("no result").doesNotContain(UNUSUAL);
        connector.behaviours.clear();
        integrations.checkAll();
        assertThat(status(hanging)).as("the next round recovers").isEqualTo("HEALTHY");
    }

    @Test
    void anIntegrationIsCreatedEvenIfItsTargetHangs() throws Exception {
        connector.behaviours.put("Slow start", () -> slow(5000, null));
        String id = integration("Slow start");
        assertThat(status(id)).isEqualTo("DOWN");
        assertThat(audits("INTEGRATION_CREATED")).isOne();
    }

    @Test
    void suspendedTenantsAreNotChecked() throws Exception {
        String id = integration("Suspended");
        connector.calls.clear();
        suspend();
        integrations.checkAll();
        assertThat(connector.calls).doesNotContain("Suspended");
        assertThat(send("POST", "/api/v1/integrations/" + id + "/health-checks", manager, null).getStatus()).isIn(401, 403);
        assertThat(connector.calls).doesNotContain("Suspended");
    }

    @Test
    void whatHappensDuringACheckIsRespected() throws Exception {
        String id = integration("Busy");
        long version = jdbc.queryForObject("SELECT version FROM integrations WHERE id = ?", Long.class, UUID.fromString(id));
        connector.behaviours.put("Busy", () -> {
            jdbc.update("UPDATE integrations SET enabled = FALSE, status = 'DISABLED' WHERE id = ?", UUID.fromString(id));
            return new Connector.HealthResult("HEALTHY", 1, "fine");
        });
        integrations.checkAll();
        assertThat(status(id)).as("disabled meanwhile").isEqualTo("DISABLED");
        assertThat(jdbc.queryForObject("SELECT version FROM integrations WHERE id = ?", Long.class, UUID.fromString(id)))
                .as("a scheduled check never bumps the version").isEqualTo(version);
        assertThat(count("SELECT count(*) FROM integration_health_checks WHERE integration_id = ?", UUID.fromString(id)))
                .as("the finding is kept").isEqualTo(2);
    }

    // ---- enrichment -------------------------------------------------------------------------

    @Test
    void enrichmentRunsOutsideTransactions() throws Exception {
        String id = indicator("outside.example");
        ok(send("POST", "/api/v1/intel/indicators/" + id + "/enrich", analyst, null));
        assertThat(provider.inTransaction).containsExactly(false);
        assertThat(audits("INDICATOR_ENRICHED")).isOne();
    }

    @Test
    void aHangingOrFailingProviderIsRecordedAsUnavailable() throws Exception {
        for (Supplier<EnrichmentProvider.Result> bad : List.<Supplier<EnrichmentProvider.Result>>of(() -> slow(5000, null), () -> {
            throw new IllegalStateException(UNUSUAL);
        })) {
            String id = indicator("bad-" + UUID.randomUUID() + ".example");
            provider.behaviour = bad;
            long begin = System.nanoTime();
            String run = ok(send("POST", "/api/v1/intel/indicators/" + id + "/enrich", analyst, null));
            assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - begin)).isLessThan(3000);
            List<String> summaries = JsonPath.read(run, "$.results[?(@.provider=='TEST-Provider')].summary");
            assertThat(summaries).containsExactly("Provider unavailable: no result recorded");
            assertThat((List<?>) JsonPath.read(run, "$.results[?(@.provider!='TEST-Provider')]")).as("the others answered").isNotEmpty();
            assertThat(run).doesNotContain(UNUSUAL);
        }
        assertThat(count("SELECT count(*) FROM audit_logs WHERE tenant_id = ? AND action = 'INDICATOR_ENRICHED' AND details->>'unavailable' = '1'", tenant))
                .isEqualTo(2);
    }

    @Test
    void anEditDuringTheLookupIsNotOverwritten() throws Exception {
        String id = indicator("pinned.example");
        provider.behaviour = () -> {
            jdbc.update("UPDATE indicators SET reputation = 3, confidence = 80, score_source = 'ANALYST', version = version + 1 WHERE id = ?",
                    UUID.fromString(id));
            return new EnrichmentProvider.Result(IntelVerdict.MALICIOUS, 99, "x", Map.of());
        };
        String run = ok(send("POST", "/api/v1/intel/indicators/" + id + "/enrich", analyst, null));
        assertThat((Boolean) JsonPath.read(run, "$.scoreApplied")).isFalse();
        assertThat((Integer) JsonPath.read(run, "$.indicator.reputation")).as("the analyst's score stays").isEqualTo(3);
    }

    @Test
    void simultaneousEnrichmentsAreBothRecordedAndHoldNoConnections() throws Exception {
        String id = indicator("parallel.example");
        provider.behaviour = () -> slow(600, new EnrichmentProvider.Result(IntelVerdict.MALICIOUS, 90, "x", Map.of()));
        try (ExecutorService pool = Executors.newFixedThreadPool(8)) {
            List<Future<Integer>> runs = new ArrayList<>();
            for (int i = 0; i < 4; i++) { // the limit of parallel calls per provider
                runs.add(pool.submit(() -> send("POST", "/api/v1/intel/indicators/" + id + "/enrich", analyst, null).getStatus()));
            }
            slow(200, null);
            long begin = System.nanoTime();
            ok(send("GET", "/api/v1/alerts", manager, null));
            assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - begin)).isLessThan(500);
            for (Future<Integer> f : runs) {
                assertThat(f.get(20, TimeUnit.SECONDS)).isEqualTo(200);
            }
        }
        assertThat(count("SELECT count(*) FROM indicator_enrichments WHERE indicator_id = ? AND provider = 'TEST-Provider' AND score = 90",
                UUID.fromString(id))).isEqualTo(4);
        assertThat(audits("INDICATOR_ENRICHED")).isEqualTo(4);
    }

    @Test
    void aSuspendedTenantCannotEnrich() throws Exception {
        String id = indicator("suspended.example");
        suspend();
        assertThat(send("POST", "/api/v1/intel/indicators/" + id + "/enrich", analyst, null).getStatus()).isIn(401, 403);
        assertThat(provider.inTransaction).as("no call").isEmpty();
        assertThat(count("SELECT count(*) FROM indicator_enrichments WHERE tenant_id = ?", tenant)).isZero();
    }

    // ---- reading the audit trail --------------------------------------------------------------

    @Test
    void aRecordedRequestIsNeverReadAsASuccess() throws Exception {
        UUID target = UUID.randomUUID();
        UUID user = userId(managerEmail);
        tx.executeWithoutResult(s -> {
            gateway.auditIntent(tenant, target, user, managerEmail, Map.of("action", "block_ip"));
            gateway.auditOutcome(tenant, target, user, managerEmail, ConnectorGateway.Kind.UNKNOWN, Map.of("action", "block_ip"));
        });
        assertThat(jdbc.queryForObject("SELECT outcome FROM audit_logs WHERE tenant_id = ? AND action = 'INTEGRATION_ACTION_REQUESTED'",
                String.class, tenant)).as("stored value (schema unchanged)").isEqualTo("SUCCESS");

        String path = "/api/v1/audit-logs?targetId=" + target;
        assertThat((List<String>) JsonPath.<List<String>>read(ok(send("GET", path, manager, null)), "$.content[*].outcome"))
                .containsExactlyInAnyOrder("REQUESTED", "FAILURE");
        assertThat((Integer) JsonPath.read(ok(send("GET", path + "&outcome=SUCCESS", manager, null)), "$.totalElements")).isZero();
        assertThat((Integer) JsonPath.read(ok(send("GET", path + "&outcome=FAILURE", manager, null)), "$.totalElements")).isOne();
        assertThat((Integer) JsonPath.read(ok(send("GET", path + "&outcome=REQUESTED", manager, null)), "$.totalElements")).isOne();
        assertThat(send("GET", path + "&outcome=NOPE", manager, null).getStatus()).isEqualTo(400);
        String csv = ok(send("GET", "/api/v1/audit-logs/export?targetId=" + target, manager, null));
        assertThat(csv).contains("INTEGRATION_ACTION_REQUESTED,REQUESTED").doesNotContain("INTEGRATION_ACTION_REQUESTED,SUCCESS");

        String owner = accessToken(newUser(tenant, "PLATFORM_OWNER"));
        assertThat(ok(send("GET", "/api/v1/admin/users/" + user, owner, null)))
                .contains("\"action\":\"INTEGRATION_ACTION_REQUESTED\",\"outcome\":\"REQUESTED\"");
        tx.executeWithoutResult(s -> gateway.auditOutcome(tenant, target, user, managerEmail, ConnectorGateway.Kind.SUCCEEDED, Map.of("action", "block_ip")));
        assertThat((List<String>) JsonPath.<List<String>>read(ok(send("GET", path + "&outcome=SUCCESS", manager, null)), "$.content[*].action"))
                .as("only a confirmed success").containsExactly("INTEGRATION_ACTION_EXECUTED");
    }
}

package com.cybersoc.playbook;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.cybersoc.support.AbstractIntegrationTest;
import com.jayway.jsonpath.JsonPath;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;

/** Fixtures for tests that make connectors fail: a tenant, two managers, a responder and a fault connector. */
@Import(PlaybookFaultTestBase.Faults.class)
abstract class PlaybookFaultTestBase extends AbstractIntegrationTest {

    @TestConfiguration
    static class Faults {
        @Bean
        FaultConnector faultConnector() {
            return new FaultConnector();
        }
    }

    @Autowired protected FaultConnector connector;
    @Autowired protected PlaybookService playbooks;

    protected UUID tenant;
    protected String manager;
    protected String managerTwo;
    protected String managerThree;
    protected String responder;
    protected String integration;

    @BeforeEach
    void fixtures() throws Exception {
        connector.reset();
        // Runs that earlier tests left behind must not move in this one.
        jdbc.update("UPDATE playbook_run_work SET due_at = now() + interval '1 year'");
        jdbc.update("UPDATE playbook_run_steps SET next_attempt_at = now() + interval '1 year' WHERE status = 'RETRY_WAIT'");
        tenant = newTenant();
        manager = accessToken(newUser(tenant, "SOC_MANAGER"));
        managerTwo = accessToken(newUser(tenant, "SOC_MANAGER"));
        managerThree = accessToken(newUser(tenant, "SOC_MANAGER"));
        responder = accessToken(newUser(tenant, "TIER2_RESPONDER"));
        integration = JsonPath.read(ok(send("POST", "/api/v1/integrations", manager,
                Map.of("connectorType", FaultConnector.TYPE, "name", "Fault", "config", Map.of()))), "$.summary.id");
    }

    // ---- HTTP ---------------------------------------------------------------------------

    protected MockHttpServletResponse send(String method, String path, String token, Object body) throws Exception {
        var request = "GET".equals(method) ? get(path) : post(path);
        request.header(HttpHeaders.AUTHORIZATION, bearer(token));
        if (body != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body));
        }
        return mvc.perform(request).andReturn().getResponse();
    }

    protected String ok(MockHttpServletResponse response) throws Exception {
        assertThat(response.getStatus()).as(response.getContentAsString()).isBetween(200, 299);
        return response.getContentAsString();
    }

    // ---- playbooks ----------------------------------------------------------------------

    protected Map<String, Object> action(String key, String action, String target, int attempts, String onFailure) {
        Map<String, Object> step = new HashMap<>();
        step.put("key", key);
        step.put("name", "Step " + key);
        step.put("type", "ACTION");
        step.put("integrationId", integration);
        step.put("action", action);
        step.put("params", Map.of("target", target));
        step.put("maxAttempts", attempts);
        step.put("backoffSeconds", 0);
        step.put("onFailure", onFailure);
        return step;
    }

    protected static Map<String, Object> approval() {
        return Map.of("key", "approve", "name", "Approve", "type", "APPROVAL");
    }

    protected String playbook(String trigger, Object... steps) throws Exception {
        String created = ok(send("POST", "/api/v1/playbooks", manager, Map.of("name", "PB " + UUID.randomUUID(), "triggerType",
                trigger, "conditions", Map.of(), "steps", List.of(steps), "maxRunsPerHour", 50)));
        String id = JsonPath.read(created, "$.summary.id");
        ok(send("POST", "/api/v1/playbooks/" + id + "/activate", manager, Map.of("version", JsonPath.read(created, "$.version"))));
        return id;
    }

    protected MockHttpServletResponse startRaw(String playbookId, String token) throws Exception {
        return send("POST", "/api/v1/playbooks/" + playbookId + "/runs", token, Map.of());
    }

    protected String start(String playbookId) throws Exception {
        return JsonPath.read(ok(startRaw(playbookId, responder)), "$.summary.id");
    }

    protected String run(String runId) throws Exception {
        return ok(send("GET", "/api/v1/playbook-runs/" + runId, manager, null));
    }

    protected String runStatus(String runId) throws Exception {
        return JsonPath.read(run(runId), "$.summary.status");
    }

    protected List<String> stepStatuses(String runId) throws Exception {
        return JsonPath.read(run(runId), "$.steps[*].status");
    }

    protected String stepId(String runId, int index) throws Exception {
        return JsonPath.read(run(runId), "$.steps[" + index + "].id");
    }

    protected MockHttpServletResponse decide(String runId, int step, boolean approve, String token, Object body) throws Exception {
        return send("POST", "/api/v1/playbook-runs/" + runId + "/steps/" + stepId(runId, step) + (approve ? "/approve" : "/reject"),
                token, body == null ? Map.of() : body);
    }

    // ---- database -----------------------------------------------------------------------

    protected int count(String sql, Object... args) {
        return jdbc.queryForObject(sql, Integer.class, args);
    }

    protected int audits(String action) {
        return count("SELECT count(*) FROM audit_logs WHERE tenant_id = ? AND action = ?", tenant, action);
    }

    protected void suspend(UUID tenantId) {
        jdbc.update("UPDATE tenants SET status = 'SUSPENDED', suspended_at = now(), suspended_reason = 'test' WHERE id = ?", tenantId);
    }

    protected void reactivate(UUID tenantId) {
        jdbc.update("UPDATE tenants SET status = 'ACTIVE', suspended_at = NULL, suspended_reason = NULL WHERE id = ?", tenantId);
    }

    /** Runs both at the same moment. */
    protected static <T> List<T> together(Callable<T> one, Callable<T> two) throws Exception {
        CyclicBarrier barrier = new CyclicBarrier(2);
        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            List<Future<T>> futures = new ArrayList<>();
            for (Callable<T> c : List.of(one, two)) {
                futures.add(pool.submit(() -> {
                    barrier.await(10, TimeUnit.SECONDS);
                    return c.call();
                }));
            }
            List<T> results = new ArrayList<>();
            for (Future<T> f : futures) {
                results.add(f.get(60, TimeUnit.SECONDS));
            }
            return results;
        }
    }

    protected static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

package com.cybersoc.playbook;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.support.AbstractIntegrationTest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.JsonNode;

/** Playbooks over HTTP against PostgreSQL: definitions, approvals, retries, failure handling, triggers, RBAC. */
@TestPropertySource(properties = "cybersoc.playbooks.execution-mode=legacy")
class PlaybookIT extends AbstractIntegrationTest {

    @Autowired PlaybookService service;

    private UUID tenant;
    private String manager;
    private String managerTwo;
    private String responder;
    private String firewall;
    private String edr;

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        manager = accessToken(newUser(tenant, "SOC_MANAGER"));
        managerTwo = accessToken(newUser(tenant, "SOC_MANAGER"));
        responder = accessToken(newUser(tenant, "TIER2_RESPONDER"));
        firewall = integration("SIM_FIREWALL", "Perimeter Firewall", Map.of());
        edr = integration("SIM_EDR", "Endpoint", Map.of());
    }

    // ---- helpers ---------------------------------------------------------------------

    ResultActions send(MockHttpServletRequestBuilder request, String token, Object body) throws Exception {
        if (token != null) {
            request.header(HttpHeaders.AUTHORIZATION, bearer(token));
        }
        if (body != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body));
        }
        return mvc.perform(request);
    }

    JsonNode read(ResultActions result) throws Exception {
        return json.readTree(result.andReturn().getResponse().getContentAsString());
    }

    static Map<String, Object> body(Object... kv) {
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            map.put((String) kv[i], kv[i + 1]);
        }
        return map;
    }

    String integration(String type, String name, Map<String, String> config) throws Exception {
        return read(send(post("/api/v1/integrations"), manager, body("connectorType", type, "name", name, "config", config))
                .andExpect(status().isCreated())).get("summary").get("id").asText();
    }

    void failureMode(String integrationId, String mode) throws Exception {
        long version = read(send(get("/api/v1/integrations/" + integrationId), manager, null)).get("version").asLong();
        send(patch("/api/v1/integrations/" + integrationId), manager,
                body("config", Map.of("failureMode", mode), "version", version)).andExpect(status().isOk());
    }

    static Map<String, Object> action(String key, String integrationId, String action, Map<String, String> params,
                                      int attempts, String onFailure) {
        return body("key", key, "name", "Step " + key, "type", "ACTION", "integrationId", integrationId, "action", action,
                "params", params, "maxAttempts", attempts, "backoffSeconds", 0, "onFailure", onFailure);
    }

    static Map<String, Object> approval() {
        return body("key", "approve", "name", "Approve", "type", "APPROVAL");
    }

    static Map<String, Object> notify(String message) {
        return body("key", "notify", "name", "Notify", "type", "NOTIFY", "message", message);
    }

    /** Creates and activates a playbook; returns its id. */
    String playbook(String trigger, Map<String, Object> conditions, Object... steps) throws Exception {
        JsonNode created = read(send(post("/api/v1/playbooks"), manager, body("name", "PB " + UUID.randomUUID(),
                "triggerType", trigger, "conditions", conditions, "steps", List.of(steps), "maxRunsPerHour", 1))
                .andExpect(status().isCreated()));
        String id = created.get("summary").get("id").asText();
        send(post("/api/v1/playbooks/" + id + "/activate"), manager, body("version", created.get("version").asLong()))
                .andExpect(status().isOk());
        return id;
    }

    JsonNode start(String token, String playbookId, Map<String, String> inputs) throws Exception {
        return read(send(post("/api/v1/playbooks/" + playbookId + "/runs"), token, body("inputs", inputs))
                .andExpect(status().isCreated()));
    }

    JsonNode run(String runId) throws Exception {
        return read(send(get("/api/v1/playbook-runs/" + runId), manager, null).andExpect(status().isOk()));
    }

    static String runId(JsonNode run) {
        return run.get("summary").get("id").asText();
    }

    static String runStatus(JsonNode run) {
        return run.get("summary").get("status").asText();
    }

    static List<String> stepStatuses(JsonNode run) {
        List<String> statuses = new ArrayList<>();
        run.get("steps").forEach(s -> statuses.add(s.get("status").asText()));
        return statuses;
    }

    // ---- tests -----------------------------------------------------------------------

    @Test
    void definitionsAreValidatedAndActivePlaybooksAreReadOnly() throws Exception {
        send(post("/api/v1/playbooks"), manager, body("name", "x", "triggerType", "MANUAL",
                "steps", List.of(action("a", firewall, "isolate_host", Map.of("host", "h"), 1, "STOP"))))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_PLAYBOOK"));
        send(post("/api/v1/playbooks"), manager, body("name", "x", "triggerType", "MANUAL",
                "steps", List.of(action("a", firewall, "block_ip", Map.of("ip", "{{alert.secret}}"), 1, "STOP"))))
                .andExpect(status().isBadRequest());
        String foreign = jdbc.queryForObject("SELECT id::text FROM integrations WHERE tenant_id <> ? AND connector_type = 'SIM_FIREWALL' LIMIT 1",
                String.class, tenant);
        send(post("/api/v1/playbooks"), manager, body("name", "x", "triggerType", "MANUAL",
                "steps", List.of(action("a", foreign, "block_ip", Map.of("ip", "1.2.3.4"), 1, "STOP"))))
                .andExpect(status().isBadRequest()); // another tenant's integration is unknown here

        JsonNode empty = read(send(post("/api/v1/playbooks"), manager, body("name", "Empty", "triggerType", "MANUAL"))
                .andExpect(status().isCreated()));
        assertThat(empty.get("summary").get("reference").asText()).startsWith("PBK-");
        send(post("/api/v1/playbooks/" + empty.get("summary").get("id").asText() + "/activate"), manager,
                body("version", empty.get("version").asLong()))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("PLAYBOOK_EMPTY"));

        String active = playbook("MANUAL", Map.of(), notify("hello"));
        long version = read(send(get("/api/v1/playbooks/" + active), manager, null)).get("version").asLong();
        send(patch("/api/v1/playbooks/" + active), manager, body("name", "renamed", "version", version))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INVALID_TRANSITION"));
    }

    @Test
    void anApprovalGateNeedsSomeoneElseThenTheActionsRun() throws Exception {
        String id = playbook("MANUAL", Map.of(), approval(),
                action("block", firewall, "block_ip", Map.of("ip", "{{input.ip}}"), 1, "STOP"),
                notify("Blocked {{input.ip}}"));

        JsonNode run = start(responder, id, Map.of("ip", "203.0.113[.]45"));
        assertThat(runStatus(run)).isEqualTo("WAITING_APPROVAL");
        assertThat(run.get("summary").get("reference").asText()).startsWith("RUN-");
        assertThat(run.get("capabilities").get("approve").asBoolean()).isFalse(); // tier 2 cannot approve
        String step = run.get("steps").get(0).get("id").asText();
        send(post("/api/v1/playbook-runs/" + runId(run) + "/steps/" + step + "/approve"), responder, Map.of())
                .andExpect(status().isForbidden());

        JsonNode approved = read(send(post("/api/v1/playbook-runs/" + runId(run) + "/steps/" + step + "/approve"), manager,
                body("note", "confirmed")).andExpect(status().isOk()));
        assertThat(runStatus(approved)).isEqualTo("SUCCEEDED");
        assertThat(stepStatuses(approved)).containsExactly("SUCCEEDED", "SUCCEEDED", "SUCCEEDED");
        JsonNode block = approved.get("steps").get(1);
        assertThat(block.get("output").get("ip").asText()).isEqualTo("203.0.113.45");
        assertThat(block.get("history").get(0).get("message").asText()).startsWith("SIMULATED");
        assertThat(approved.get("steps").get(2).get("output").get("message").asText()).isEqualTo("Blocked 203.0.113[.]45");
        assertThat(approved.get("steps").get(0).get("decisionNote").asText()).isEqualTo("confirmed");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM audit_logs WHERE tenant_id = ? AND action IN
                  ('PLAYBOOK_RUN_STARTED', 'PLAYBOOK_APPROVAL_REQUESTED', 'PLAYBOOK_STEP_APPROVED',
                   'INTEGRATION_ACTION_EXECUTED', 'PLAYBOOK_RUN_SUCCEEDED')
                """, Long.class, tenant)).isEqualTo(5);

        // four-eyes: whoever started a run cannot approve it
        JsonNode own = start(manager, id, Map.of("ip", "198.51.100.7"));
        send(post("/api/v1/playbook-runs/" + runId(own) + "/steps/" + own.get("steps").get(0).get("id").asText() + "/approve"),
                manager, Map.of()).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("SELF_APPROVAL"));
        JsonNode rejected = read(send(post("/api/v1/playbook-runs/" + runId(own) + "/steps/"
                + own.get("steps").get(0).get("id").asText() + "/reject"), managerTwo, body("note", "wrong IP"))
                .andExpect(status().isOk()));
        assertThat(runStatus(rejected)).isEqualTo("REJECTED");
        assertThat(stepStatuses(rejected)).containsExactly("REJECTED", "CANCELLED", "CANCELLED");
    }

    @Test
    void transientFailuresAreRetriedWithHistoryAndExhaustedRetriesFailTheRun() throws Exception {
        failureMode(edr, "TRANSIENT");
        String id = playbook("MANUAL", Map.of(), action("isolate", edr, "isolate_host", Map.of("host", "{{input.host}}"), 2, "STOP"));

        JsonNode run = start(responder, id, Map.of("host", "fin-ws-042"));
        assertThat(runStatus(run)).isEqualTo("RETRY_WAIT");
        assertThat(run.get("steps").get(0).get("status").asText()).isEqualTo("RETRY_WAIT");
        assertThat(service.processDue()).isGreaterThanOrEqualTo(1);
        JsonNode done = run(runId(run));
        assertThat(runStatus(done)).isEqualTo("SUCCEEDED");
        JsonNode history = done.get("steps").get(0).get("history");
        assertThat(history).hasSize(2);
        assertThat(history.get(0).get("retryable").asBoolean()).isTrue();
        assertThat(history.get(1).get("success").asBoolean()).isTrue();

        failureMode(edr, "OUTAGE");
        JsonNode outage = start(responder, id, Map.of("host", "fin-ws-042"));
        service.processDue();
        JsonNode failed = run(runId(outage));
        assertThat(runStatus(failed)).isEqualTo("FAILED");
        assertThat(failed.get("summary").get("error").asText()).contains("no attempts left");
        assertThat(failed.get("steps").get(0).get("history")).hasSize(2);

        failureMode(edr, "NONE");
        JsonNode retried = read(send(post("/api/v1/playbook-runs/" + runId(outage) + "/retry"), responder, null)
                .andExpect(status().isOk()));
        assertThat(runStatus(retried)).isEqualTo("SUCCEEDED");
        assertThat(retried.get("steps").get(0).get("history")).hasSize(3); // the history keeps every attempt
        send(post("/api/v1/playbook-runs/" + runId(outage) + "/retry"), responder, null).andExpect(status().isConflict());
    }

    @Test
    void aStepCanContinueOnFailureAndRunsCanBeCancelled() throws Exception {
        String id = playbook("MANUAL", Map.of(),
                action("isolate", edr, "isolate_host", Map.of("host", "{{input.host}}"), 1, "CONTINUE"), notify("done"));
        JsonNode run = start(responder, id, Map.of());
        assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
        assertThat(stepStatuses(run)).containsExactly("FAILED", "SUCCEEDED");
        assertThat(run.get("steps").get(0).get("error").asText()).contains("{{input.host}} has no value");
        assertThat(run.get("summary").get("error").asText()).contains("1 step(s) failed");

        String gated = playbook("MANUAL", Map.of(), approval(), notify("x"));
        JsonNode waiting = start(responder, gated, Map.of());
        JsonNode cancelled = read(send(post("/api/v1/playbook-runs/" + runId(waiting) + "/cancel"), responder, null)
                .andExpect(status().isOk()));
        assertThat(runStatus(cancelled)).isEqualTo("CANCELLED");
        assertThat(stepStatuses(cancelled)).containsExactly("CANCELLED", "CANCELLED");
    }

    @Test
    void matchingAlertsStartPlaybooksAutomaticallyWithinTheHourlyLimit() throws Exception {
        String id = playbook("ALERT", Map.of("minSeverity", "HIGH", "sources", List.of("Perimeter Firewall")),
                action("block", firewall, "block_ip", Map.of("ip", "{{alert.destinationIp}}"), 1, "STOP"));
        long version = read(send(get("/api/v1/integrations/" + firewall), manager, null)).get("version").asLong();
        String token = read(send(post("/api/v1/integrations/" + firewall + "/ingest-token"), manager, body("version", version)))
                .get("token").asText();

        push(token, "LOW", "198.51.100.1");          // below the trigger severity
        push(token, "CRITICAL", "203.0.113.45");     // starts the playbook
        push(token, "HIGH", "203.0.113.46");         // over the hourly limit (1)

        JsonNode runs = read(send(get("/api/v1/playbook-runs?playbookId=" + id), manager, null).andExpect(status().isOk()));
        assertThat(runs).hasSize(1);
        JsonNode run = run(runs.get(0).get("id").asText());
        assertThat(run.get("summary").get("triggerType").asText()).isEqualTo("ALERT");
        assertThat(run.get("summary").get("startedByName").isNull()).isTrue();
        assertThat(run.get("summary").get("alertReference").asText()).startsWith("ALT-");
        assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
        assertThat(run.get("steps").get(0).get("output").get("ip").asText()).isEqualTo("203.0.113.45");
        String alertId = run.get("summary").get("alertId").asText();
        assertThat(read(send(get("/api/v1/playbook-runs?alertId=" + alertId), responder, null))).hasSize(1);
    }

    void push(String token, String severity, String destination) throws Exception {
        mvc.perform(post("/api/v1/ingest/events").header("X-Ingest-Token", token).contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("events", List.of(Map.of("kind", "alert", "title", "Outbound connection",
                                "severity", severity, "srcIp", "10.20.1.42", "dstIp", destination))))))
                .andExpect(status().isAccepted());
    }

    @Test
    void permissionsAndIsolation() throws Exception {
        String id = playbook("MANUAL", Map.of(), notify("x"));
        String tier1 = accessToken(newUser(tenant, "TIER1_ANALYST"));
        String detection = accessToken(newUser(tenant, "DETECTION_ENGINEER"));

        send(get("/api/v1/playbooks/" + id), tier1, null).andExpect(status().isOk())
                .andExpect(jsonPath("$.capabilities.run").value(false));
        send(post("/api/v1/playbooks/" + id + "/runs"), tier1, Map.of()).andExpect(status().isForbidden());
        send(post("/api/v1/playbooks"), responder, body("name", "x", "triggerType", "MANUAL")).andExpect(status().isForbidden());
        send(get("/api/v1/playbooks"), detection, null).andExpect(status().isForbidden());

        String outsider = accessToken(newUser(newTenant(), "SOC_MANAGER"));
        send(get("/api/v1/playbooks/" + id), outsider, null).andExpect(status().isNotFound());
        send(post("/api/v1/playbooks/" + id + "/runs"), outsider, Map.of()).andExpect(status().isNotFound());
        JsonNode run = start(responder, id, Map.of());
        send(get("/api/v1/playbook-runs/" + runId(run)), outsider, null).andExpect(status().isNotFound());
        assertThat(read(send(get("/api/v1/playbook-runs"), outsider, null))).isEmpty();
    }
}

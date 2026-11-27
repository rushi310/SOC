package com.cybersoc.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.integration.connector.Connector.ActionResult;
import com.cybersoc.support.AbstractIntegrationTest;
import com.fasterxml.jackson.databind.JsonNode;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** The integration framework over HTTP against PostgreSQL: configuration, secrets, health, ingestion, RBAC, isolation. */
class IntegrationIT extends AbstractIntegrationTest {

    static final String SECRET = "sk-test-" + UUID.randomUUID();

    @Autowired IntegrationService service;

    private UUID tenant;
    private String manager;
    private String responder;

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        manager = accessToken(newUser(tenant, "SOC_MANAGER"));
        responder = accessToken(newUser(tenant, "TIER2_RESPONDER"));
    }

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

    JsonNode create(String type, String name, Map<String, String> config, Map<String, String> secrets) throws Exception {
        return read(send(post("/api/v1/integrations"), manager,
                body("connectorType", type, "name", name, "config", config, "secrets", secrets)).andExpect(status().isCreated()));
    }

    static String id(JsonNode detail) {
        return detail.get("summary").get("id").asText();
    }

    long version(String id) throws Exception {
        return read(send(get("/api/v1/integrations/" + id), manager, null)).get("version").asLong();
    }

    ResultActions push(String token, List<Map<String, Object>> events) throws Exception {
        MockHttpServletRequestBuilder request = post("/api/v1/ingest/events").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("events", events)));
        if (token != null) {
            request.header("X-Ingest-Token", token);
        }
        return mvc.perform(request);
    }

    @Test
    void secretsAreWriteOnlyEncryptedAndNeverAudited() throws Exception {
        String raw = send(post("/api/v1/integrations"), manager, body("connectorType", "SIM_EDR", "name", "EDR",
                "config", Map.of("baseUrl", "https://edr.corp.example"), "secrets", Map.of("apiKey", SECRET)))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        JsonNode created = json.readTree(raw);

        assertThat(raw).doesNotContain(SECRET);
        assertThat(created.get("secretsSet").toString()).isEqualTo("[\"apiKey\"]");
        assertThat(created.get("summary").get("status").asText()).isEqualTo("HEALTHY");
        assertThat(created.get("summary").get("simulated").asBoolean()).isTrue();
        assertThat(created.get("config").get("tenantName").asText()).isEqualTo("corp");
        String ciphertext = jdbc.queryForObject("SELECT secret_ciphertext FROM integrations WHERE id = ?::uuid", String.class, id(created));
        assertThat(ciphertext).startsWith("v1:").doesNotContain(SECRET);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_logs WHERE details::text LIKE ?", Long.class, "%" + SECRET + "%"))
                .isZero();

        JsonNode cleared = read(send(patch("/api/v1/integrations/" + id(created)), manager,
                body("secrets", Map.of("apiKey", ""), "version", version(id(created)))).andExpect(status().isOk()));
        assertThat(cleared.get("secretsSet")).isEmpty();
        assertThat(jdbc.queryForObject("SELECT secret_ciphertext FROM integrations WHERE id = ?::uuid", String.class, id(created))).isNull();
        assertThat(jdbc.queryForObject("""
                SELECT details->>'secretsChanged' FROM audit_logs WHERE action = 'INTEGRATION_UPDATED' AND target_id = ?
                """, String.class, id(created))).isEqualTo("[\"apiKey\"]");
    }

    @Test
    void configurationIsValidatedAndRealEndpointsAreRefused() throws Exception {
        send(post("/api/v1/integrations"), manager, body("connectorType", "SIM_EDR", "name", "x",
                "config", Map.of("baseUrl", "https://api.real-edr-vendor.com")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("REAL_ENDPOINT_NOT_ALLOWED"));
        send(post("/api/v1/integrations"), manager, body("connectorType", "CROWDSTRIKE", "name", "x"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("UNKNOWN_CONNECTOR_TYPE"));
        send(post("/api/v1/integrations"), manager, body("connectorType", "SIM_EDR", "name", "x", "config", Map.of("color", "red")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_CONFIGURATION"));
        create("SIM_EDR", "Taken", Map.of(), Map.of());
        send(post("/api/v1/integrations"), manager, body("connectorType", "SIM_FIREWALL", "name", "TAKEN"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INTEGRATION_NAME_TAKEN"));

        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO integrations (tenant_id, name, category, connector_type, vendor, simulated)
                VALUES (?, 'real', 'EDR', 'SIM_EDR', 'Vendor', FALSE)
                """, tenant)).hasMessageContaining("ck_integrations_simulated");
    }

    @Test
    void healthFollowsTheSimulatedFailureModeAndIsKeptAsHistory() throws Exception {
        JsonNode created = create("SIM_FIREWALL", "FW", Map.of(), Map.of());
        String id = id(created);
        send(patch("/api/v1/integrations/" + id), manager, body("config", Map.of("failureMode", "OUTAGE"), "version", version(id)))
                .andExpect(status().isOk());

        JsonNode check = read(send(post("/api/v1/integrations/" + id + "/health-checks"), manager, null)
                .andExpect(status().isCreated()));
        assertThat(check.get("status").asText()).isEqualTo("DOWN");
        assertThat(check.get("message").asText()).startsWith("SIMULATED");
        JsonNode detail = read(send(get("/api/v1/integrations/" + id), responder, null));
        assertThat(detail.get("summary").get("status").asText()).isEqualTo("DOWN");
        assertThat(detail.get("summary").get("consecutiveFailures").asInt()).isEqualTo(1);
        assertThat(read(send(get("/api/v1/integrations/" + id + "/health-checks"), responder, null))).hasSize(2);

        long before = version(id);
        service.checkAll(); // scheduled checks must not bump the version an administrator is editing
        assertThat(version(id)).isEqualTo(before);
        JsonNode disabled = read(send(post("/api/v1/integrations/" + id + "/disable"), manager, body("version", version(id)))
                .andExpect(status().isOk()));
        assertThat(disabled.get("summary").get("status").asText()).isEqualTo("DISABLED");
        send(post("/api/v1/integrations/" + id + "/health-checks"), manager, null)
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INTEGRATION_DISABLED"));
    }

    @Test
    void pushedRecordsBecomeTelemetryAndAlertsAndInvalidOnesAreRejected() throws Exception {
        String id = id(create("SIM_FIREWALL", "Perimeter", Map.of(), Map.of()));
        JsonNode token = read(send(post("/api/v1/integrations/" + id + "/ingest-token"), manager, body("version", version(id)))
                .andExpect(status().isOk()));
        String value = token.get("token").asText();
        assertThat(value).startsWith("csi_");
        assertThat(jdbc.queryForObject("SELECT ingest_token_hash FROM integrations WHERE id = ?::uuid", String.class, id))
                .isEqualTo(SecretCipher.hash(value)).doesNotContain(value);
        assertThat(read(send(get("/api/v1/integrations/" + id), manager, null)).toString()).doesNotContain(value);

        JsonNode result = read(push(value, List.of(
                Map.of("timestamp", Instant.now().toString(), "src", "10.20.1.42", "dst", "203.0.113.45", "dport", 443, "verdict", "allow"),
                Map.of("src", "not-an-ip", "dst", "10.0.0.1"),
                Map.of("kind", "alert", "title", "Port scan detected", "severity", "HIGH", "srcIp", "203.0.113.9")))
                .andExpect(status().isAccepted()));

        assertThat(result.get("eventsStored").asInt()).isEqualTo(1);
        assertThat(result.get("alertsRaised").asInt()).isEqualTo(1);
        assertThat(result.get("rejected").asInt()).isEqualTo(1);
        assertThat(result.get("errors").get(0).get("index").asInt()).isEqualTo(1);
        assertThat(result.get("errors").get(0).get("message").asText()).contains("not a valid IP");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM telemetry_events WHERE tenant_id = ? AND sensor = 'SIM-Firewall'",
                Long.class, tenant)).isEqualTo(1);
        assertThat(jdbc.queryForMap("SELECT source, integration_id::text AS integration FROM alerts WHERE tenant_id = ?", tenant))
                .containsEntry("source", "Perimeter").containsEntry("integration", id);
        JsonNode detail = read(send(get("/api/v1/integrations/" + id), responder, null));
        assertThat(detail.get("summary").get("eventsIngested").asLong()).isEqualTo(1);
        assertThat(detail.get("summary").get("alertsIngested").asLong()).isEqualTo(1);
        assertThat(detail.get("summary").get("lastEventAt").isNull()).isFalse();
        JsonNode batches = read(send(get("/api/v1/integrations/" + id + "/ingestion"), responder, null));
        assertThat(batches.get(0).get("channel").asText()).isEqualTo("PUSH");
        assertThat(batches.get(0).get("rejected").asInt()).isEqualTo(1);

        push("csi_wrong", List.of(Map.of("src", "10.0.0.1", "dst", "10.0.0.2")))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("INVALID_INGEST_TOKEN"));
        push(null, List.of(Map.of("src", "10.0.0.1"))).andExpect(status().isUnauthorized());
        send(post("/api/v1/integrations/" + id + "/disable"), manager, body("version", version(id))).andExpect(status().isOk());
        push(value, List.of(Map.of("src", "10.0.0.1", "dst", "10.0.0.2")))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INTEGRATION_DISABLED"));

        String ti = id(create("SIM_THREAT_INTEL", "TI", Map.of(), Map.of()));
        send(post("/api/v1/integrations/" + ti + "/ingest-token"), manager, body("version", version(ti)))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INGESTION_NOT_SUPPORTED"));
    }

    @Test
    void actionsRetryOnTransientFailuresAndAreAudited() throws Exception {
        String id = id(create("SIM_EDR", "EDR flaky", Map.of("failureMode", "TRANSIENT"), Map.of()));

        ActionResult first = service.execute(tenant, UUID.fromString(id), "isolate_host", Map.of("host", "fin-ws-042"), 1, null, null, "test");
        ActionResult second = service.execute(tenant, UUID.fromString(id), "isolate_host", Map.of("host", "fin-ws-042"), 2, null, null, "test");
        assertThat(first.transientFailure()).isTrue();
        assertThat(second.success()).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_logs WHERE action = 'INTEGRATION_ACTION_EXECUTED' AND target_id = ?",
                Long.class, id)).isEqualTo(2);
        assertThat(service.execute(newTenant(), UUID.fromString(id), "isolate_host", Map.of("host", "h"), 1, null, null, "test").message())
                .contains("no longer exists"); // another tenant cannot use it

        JsonNode actions = read(send(get("/api/v1/integrations/actions"), manager, null).andExpect(status().isOk()));
        assertThat(actions.toString()).contains("isolate_host").contains("EDR flaky");
    }

    @Test
    void permissionsAndIsolation() throws Exception {
        String id = id(create("SIM_IDP", "IdP", Map.of(), Map.of()));
        String tier1 = accessToken(newUser(tenant, "TIER1_ANALYST"));

        send(get("/api/v1/integrations"), tier1, null).andExpect(status().isForbidden());
        JsonNode list = read(send(get("/api/v1/integrations"), responder, null).andExpect(status().isOk()));
        assertThat(list).hasSize(1);
        assertThat(read(send(get("/api/v1/integrations/" + id), responder, null)).get("capabilities").get("manage").asBoolean()).isFalse();
        send(post("/api/v1/integrations"), responder, body("connectorType", "SIM_EDR", "name", "x")).andExpect(status().isForbidden());
        send(post("/api/v1/integrations/" + id + "/ingest-token"), responder, body("version", 0)).andExpect(status().isForbidden());

        String outsider = accessToken(newUser(newTenant(), "SOC_MANAGER"));
        send(get("/api/v1/integrations/" + id), outsider, null).andExpect(status().isNotFound());
        send(post("/api/v1/integrations/" + id + "/health-checks"), outsider, null).andExpect(status().isNotFound());
        assertThat(read(send(get("/api/v1/integrations"), outsider, null))).isEmpty();
        assertThat(read(send(get("/api/v1/integrations/catalog"), responder, null))).hasSize(7);
    }
}

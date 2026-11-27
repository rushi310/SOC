package com.cybersoc.detection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.support.AbstractIntegrationTest;
import com.fasterxml.jackson.databind.JsonNode;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Detection engineering over HTTP against PostgreSQL: authoring, versions, tests, deploy gate, engine, coverage. */
class DetectionIT extends AbstractIntegrationTest {

    @Autowired DetectionEngine engine;

    private UUID tenant;
    private String engineer;
    private String hunter;
    private String auditor;

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        engineer = accessToken(newUser(tenant, "DETECTION_ENGINEER"));
        hunter = accessToken(newUser(tenant, "THREAT_HUNTER"));
        auditor = accessToken(newUser(tenant, "AUDITOR"));
    }

    // ---- helpers ---------------------------------------------------------------------

    ResultActions send(MockHttpServletRequestBuilder request, String token, Object body) throws Exception {
        request.header(HttpHeaders.AUTHORIZATION, bearer(token));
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

    static Map<String, Object> definition(String query, List<String> groupBy, int threshold, int window) {
        return body("query", query, "groupBy", groupBy, "threshold", threshold, "windowMinutes", window,
                "severity", "HIGH");
    }

    static final String SPRAY = "event.type = authentication and auth.outcome = failure";

    JsonNode create(String token, String name, Map<String, Object> definition, List<String> techniques) throws Exception {
        return read(send(post("/api/v1/detections/rules"), token,
                body("name", name, "definition", definition, "techniqueIds", techniques)).andExpect(status().isCreated()));
    }

    JsonNode rule(String id) throws Exception {
        return read(send(get("/api/v1/detections/rules/" + id), engineer, null).andExpect(status().isOk()));
    }

    long version(String id) throws Exception {
        return rule(id).get("version").asLong();
    }

    void testCase(String token, String id, Map<String, Object> event, boolean expectMatch) throws Exception {
        send(post("/api/v1/detections/rules/" + id + "/test-cases"), token,
                body("name", "case " + UUID.randomUUID(), "event", event, "expectMatch", expectMatch))
                .andExpect(status().isCreated());
    }

    JsonNode test(String token, String id) throws Exception {
        return read(send(post("/api/v1/detections/rules/" + id + "/tests"), token, Map.of()).andExpect(status().isCreated()));
    }

    ResultActions deploy(String token, String id) throws Exception {
        return send(post("/api/v1/detections/rules/" + id + "/deploy"), token, body("version", version(id)));
    }

    void failedLogins(UUID tenantId, String ip, int count) {
        for (int i = 0; i < count; i++) {
            jdbc.update("""
                    INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, user_name, source_ip,
                                                  auth_outcome, auth_method)
                    VALUES (?, ?, 'AUTHENTICATION', 'SIM-Test', ?, ?::inet, 'FAILURE', 'PASSWORD')
                    """, tenantId, Timestamp.from(Instant.now().minus(2 + i, ChronoUnit.MINUTES)), "user" + i, ip);
        }
    }

    static String id(JsonNode node) {
        return node.get("id").asText();
    }

    List<String> timelineTypes(String id) throws Exception {
        List<String> types = new ArrayList<>();
        read(send(get("/api/v1/detections/rules/" + id + "/timeline"), auditor, null)).forEach(e -> types.add(e.get("type").asText()));
        return types;
    }

    // ---- authoring and lifecycle -------------------------------------------------------

    @Nested
    class Lifecycle {

        @Test
        void aVersionIsDeployedOnlyAfterAPassingTest() throws Exception {
            JsonNode created = create(engineer, "Spray", definition(SPRAY, List.of("source.ip"), 3, 10), List.of("t1110.003"));
            String id = id(created);
            assertThat(created.get("reference").asText()).startsWith("DET-");
            assertThat(created.get("status").asText()).isEqualTo("DRAFT");
            assertThat(created.get("latest").get("groupBy").toString()).isEqualTo("[\"source.ip\"]");
            assertThat(created.get("techniques").get(0).get("id").asText()).isEqualTo("T1110.003");
            assertThat(created.get("deployBlockedReason").asText()).contains("not been tested");
            assertThat(created.get("allowedActions").toString()).doesNotContain("DEPLOY");

            deploy(engineer, id).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("TEST_REQUIRED"));

            JsonNode noCases = test(engineer, id);
            assertThat(noCases.get("passed").asBoolean()).isFalse(); // a run needs at least one case
            testCase(engineer, id, body("event.type", "authentication", "auth.outcome", "failure"), true);
            testCase(engineer, id, body("event.type", "authentication", "auth.outcome", "success"), false);
            JsonNode run = test(engineer, id);
            assertThat(run.get("passed").asBoolean()).isTrue();
            assertThat(run.get("casesPassed").asInt()).isEqualTo(2);
            assertThat(rule(id).get("allowedActions").toString()).contains("DEPLOY");

            deploy(hunter, id).andExpect(status().isForbidden()); // hunters author, engineers deploy
            JsonNode deployed = read(deploy(engineer, id).andExpect(status().isOk()));
            assertThat(deployed.get("status").asText()).isEqualTo("ACTIVE");
            assertThat(deployed.get("deployedVersion").asInt()).isEqualTo(1);

            // version 2: the deployed version keeps running until version 2 is tested and deployed
            JsonNode v2 = read(send(post("/api/v1/detections/rules/" + id + "/versions"), engineer,
                    body("definition", definition(SPRAY, List.of("source.ip"), 5, 10), "changeNote", "less noise",
                            "version", version(id))).andExpect(status().isCreated()));
            assertThat(v2.get("latestVersion").asInt()).isEqualTo(2);
            assertThat(v2.get("deployedVersion").asInt()).isEqualTo(1);
            assertThat(v2.get("pendingChanges").asBoolean()).isTrue();
            send(post("/api/v1/detections/rules/" + id + "/versions"), engineer,
                    body("definition", definition(SPRAY, List.of("source.ip"), 5, 10), "version", version(id)))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("NO_CHANGES"));
            deploy(engineer, id).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("TEST_REQUIRED"));
            test(engineer, id);
            assertThat(read(deploy(engineer, id).andExpect(status().isOk())).get("deployedVersion").asInt()).isEqualTo(2);
            deploy(engineer, id).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("ALREADY_DEPLOYED"));

            // restore version 1 as version 3
            JsonNode restored = read(send(post("/api/v1/detections/rules/" + id + "/restore"), engineer,
                    body("versionNo", 1, "version", version(id))).andExpect(status().isOk()));
            assertThat(restored.get("latest").get("threshold").asInt()).isEqualTo(3);
            assertThat(restored.get("latest").get("changeNote").asText()).isEqualTo("Restored from version 1");
            JsonNode versions = read(send(get("/api/v1/detections/rules/" + id + "/versions"), auditor, null));
            assertThat(versions).hasSize(3);
            assertThat(versions.get(1).get("deployed").asBoolean()).isTrue(); // version 2

            assertThat(timelineTypes(id)).contains("CREATED", "TEST_CASE_ADDED", "TESTED", "DEPLOYED", "VERSION_CREATED");
            assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_logs WHERE action = 'DETECTION_RULE_DEPLOYED' AND target_id = ?",
                    Long.class, id)).isEqualTo(2);
        }

        @Test
        void disableEnableAndDeprecate() throws Exception {
            String id = id(create(engineer, "Rule", definition(SPRAY, List.of(), 1, 5), List.of()));
            testCase(engineer, id, body("event.type", "authentication", "auth.outcome", "failure"), true);
            test(engineer, id);
            deploy(engineer, id).andExpect(status().isOk());

            send(post("/api/v1/detections/rules/" + id + "/disable"), hunter, body("version", version(id)))
                    .andExpect(status().isForbidden());
            JsonNode disabled = read(send(post("/api/v1/detections/rules/" + id + "/disable"), engineer,
                    body("version", version(id), "note", "noisy")).andExpect(status().isOk()));
            assertThat(disabled.get("status").asText()).isEqualTo("DISABLED");
            assertThat(disabled.get("allowedActions").toString()).contains("ENABLE").doesNotContain("DISABLE\"");
            send(post("/api/v1/detections/rules/" + id + "/enable"), engineer, body("version", version(id)))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("ACTIVE"));

            send(post("/api/v1/detections/rules/" + id + "/deprecate"), engineer, body("version", 0, "note", "x"))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("CONCURRENT_MODIFICATION"));
            JsonNode deprecated = read(send(post("/api/v1/detections/rules/" + id + "/deprecate"), engineer,
                    body("version", version(id), "note", "replaced")).andExpect(status().isOk()));
            assertThat(deprecated.get("allowedActions")).isEmpty();
            assertThat(deprecated.get("capabilities").get("manage").asBoolean()).isFalse();
            send(post("/api/v1/detections/rules/" + id + "/versions"), engineer,
                    body("definition", definition(SPRAY, List.of(), 2, 5), "version", version(id)))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INVALID_TRANSITION"));
            send(patch("/api/v1/detections/rules/" + id), engineer, body("name", "new", "version", version(id)))
                    .andExpect(status().isConflict());
        }

        @Test
        void definitionsAndTestEventsAreValidated() throws Exception {
            send(post("/api/v1/detections/rules"), engineer,
                    body("name", "x", "definition", definition("host.nam = x", List.of(), 1, 5)))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_QUERY"));
            send(post("/api/v1/detections/rules"), engineer,
                    body("name", "x", "definition", definition("* | count by host.name", List.of(), 1, 5)))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_QUERY"));
            send(post("/api/v1/detections/rules"), engineer,
                    body("name", "x", "definition", definition("*", List.of("host.nom"), 1, 5)))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_GROUPING"));
            send(post("/api/v1/detections/rules"), engineer,
                    body("name", "x", "definition", definition("*", List.of(), 1, 5), "techniqueIds", List.of("T9999")))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("UNKNOWN_TECHNIQUE"));
            send(post("/api/v1/detections/rules"), engineer,
                    body("name", "x", "definition", definition("*", List.of(), 0, 5)))
                    .andExpect(status().isBadRequest());

            String id = id(create(engineer, "Unique", definition("*", List.of(), 1, 5), List.of()));
            send(post("/api/v1/detections/rules"), engineer, body("name", "UNIQUE", "definition", definition("*", List.of(), 1, 5)))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("RULE_NAME_TAKEN"));
            send(post("/api/v1/detections/rules/" + id + "/test-cases"), engineer,
                    body("name", "bad", "event", Map.of("destination.port", "https"), "expectMatch", true))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_TEST_EVENT"));
        }

        @Test
        void versionsAreImmutableInTheDatabase() throws Exception {
            String id = id(create(engineer, "Immutable", definition("*", List.of(), 1, 5), List.of()));

            assertThatThrownBy(() -> jdbc.update("UPDATE detection_rule_versions SET query = 'x' WHERE rule_id = ?::uuid", id))
                    .hasMessageContaining("immutable");
            assertThatThrownBy(() -> jdbc.update("DELETE FROM detection_rule_versions WHERE rule_id = ?::uuid", id))
                    .hasMessageContaining("immutable");
        }
    }

    // ---- engine ------------------------------------------------------------------------

    @Nested
    class Engine {

        String deployedSprayRule(int threshold) throws Exception {
            String id = id(create(engineer, "Spray " + UUID.randomUUID(), definition(SPRAY, List.of("source.ip"), threshold, 10),
                    List.of("T1110.003")));
            testCase(engineer, id, body("event.type", "authentication", "auth.outcome", "failure"), true);
            test(engineer, id);
            deploy(engineer, id).andExpect(status().isOk());
            return id;
        }

        long alerts(UUID tenantId) {
            return jdbc.queryForObject("SELECT count(*) FROM alerts WHERE tenant_id = ? AND source = 'Detection rule'",
                    Long.class, tenantId);
        }

        @Test
        void raisesOneAlertPerGroupAndSuppressesRepeatsWithinTheWindow() throws Exception {
            String id = deployedSprayRule(3);
            failedLogins(tenant, "203.0.113.77", 4);
            failedLogins(tenant, "203.0.113.78", 2); // below the threshold

            engine.evaluateAll();

            assertThat(alerts(tenant)).isEqualTo(1);
            Map<String, Object> alert = jdbc.queryForMap(
                    "SELECT title, severity, status, host(source_ip) AS ip, description FROM alerts WHERE tenant_id = ?", tenant);
            assertThat(alert).containsEntry("severity", "HIGH").containsEntry("status", "NEW").containsEntry("ip", "203.0.113.77");
            assertThat((String) alert.get("description")).contains("4 matching event(s)").contains("SIMULATED");
            assertThat(jdbc.queryForObject("""
                    SELECT count(*) FROM audit_logs WHERE action = 'ALERT_RAISED' AND tenant_id = ? AND actor_user_id IS NULL
                    """, Long.class, tenant)).isEqualTo(1);

            engine.evaluateAll(); // same events, same window: suppressed
            assertThat(alerts(tenant)).isEqualTo(1);

            JsonNode raised = read(send(get("/api/v1/detections/rules/" + id + "/alerts"), auditor, null));
            assertThat(raised).hasSize(1);
            assertThat(raised.get(0).get("groupKey").asText()).isEqualTo("source.ip=203.0.113.77");
            assertThat(raised.get(0).get("eventCount").asLong()).isEqualTo(4);
            assertThat(rule(id).get("alertsLast7Days").asLong()).isEqualTo(1);
            assertThat(rule(id).get("lastEvaluatedAt").isNull()).isFalse();
        }

        @Test
        void disabledRulesAndOtherTenantsTelemetryDoNotAlert() throws Exception {
            String id = deployedSprayRule(3);
            send(post("/api/v1/detections/rules/" + id + "/disable"), engineer, body("version", version(id)))
                    .andExpect(status().isOk());
            failedLogins(tenant, "203.0.113.90", 5);
            engine.evaluateAll();
            assertThat(alerts(tenant)).isZero();

            UUID other = newTenant();
            failedLogins(other, "203.0.113.91", 5);
            deployedSprayRule(3);
            engine.evaluateAll();
            assertThat(alerts(other)).isZero(); // rules only see their own tenant
            assertThat(alerts(tenant)).isEqualTo(1); // the new rule sees this tenant's events
        }
    }

    // ---- access, isolation, coverage ---------------------------------------------------

    @Test
    void permissionsAndTenantIsolation() throws Exception {
        String id = id(create(hunter, "Hunter rule", definition("*", List.of(), 1, 5), List.of())); // hunters can author
        String tier1 = accessToken(newUser(tenant, "TIER1_ANALYST"));

        send(get("/api/v1/detections/rules"), tier1, null).andExpect(status().isForbidden());
        send(get("/api/v1/detections/rules/" + id), auditor, null).andExpect(status().isOk())
                .andExpect(jsonPath("$.capabilities.manage").value(false));
        send(post("/api/v1/detections/rules"), auditor, body("name", "x", "definition", definition("*", List.of(), 1, 5)))
                .andExpect(status().isForbidden());

        String outsider = accessToken(newUser(newTenant(), "DETECTION_ENGINEER"));
        send(get("/api/v1/detections/rules/" + id), outsider, null).andExpect(status().isNotFound());
        send(post("/api/v1/detections/rules/" + id + "/tests"), outsider, Map.of()).andExpect(status().isNotFound());
        assertThat(read(send(get("/api/v1/detections/rules"), outsider, null)).get("totalElements").asLong()).isZero();

        String caseId = jdbc.queryForObject("""
                INSERT INTO detection_rule_test_cases (tenant_id, rule_id, name, event, expect_match, created_by)
                SELECT tenant_id, id, 'c', '{"event.type":"dns"}', TRUE, created_by FROM detection_rules WHERE id = ?::uuid
                RETURNING id::text""", String.class, id);
        send(delete("/api/v1/detections/rules/" + id + "/test-cases/" + caseId), outsider, null)
                .andExpect(status().isNotFound());
    }

    @Test
    void coverageCountsActiveRulesAndPlannedOnes() throws Exception {
        String active = id(create(engineer, "Active", definition(SPRAY, List.of(), 1, 5), List.of("T1110.003")));
        testCase(engineer, active, body("event.type", "authentication", "auth.outcome", "failure"), true);
        test(engineer, active);
        deploy(engineer, active).andExpect(status().isOk());
        create(engineer, "Draft", definition("*", List.of(), 1, 5), List.of("T1486"));

        JsonNode coverage = read(send(get("/api/v1/detections/coverage"), auditor, null).andExpect(status().isOk()));

        assertThat(coverage.get("summary").get("covered").asInt()).isEqualTo(1);
        assertThat(coverage.get("summary").get("planned").asInt()).isEqualTo(1);
        assertThat(coverage.get("summary").get("activeRules").asInt()).isEqualTo(1);
        JsonNode credentialAccess = null;
        for (JsonNode tactic : coverage.get("tactics")) {
            if (tactic.get("id").asText().equals("TA0006")) {
                credentialAccess = tactic;
            }
        }
        assertThat(credentialAccess.get("covered").asInt()).isEqualTo(1); // T1110 via its sub-technique
        JsonNode bruteForce = null;
        for (JsonNode item : credentialAccess.get("items")) {
            if (item.get("id").asText().equals("T1110")) {
                bruteForce = item;
            }
        }
        assertThat(bruteForce.get("activeRules").asInt()).isEqualTo(1);
    }

    @Test
    void searchFiltersByStatusAndTechnique() throws Exception {
        create(engineer, "Alpha", definition("*", List.of(), 1, 5), List.of("T1059.001"));
        create(engineer, "Beta", definition("*", List.of(), 1, 5), List.of("T1486"));

        JsonNode byTechnique = read(send(get("/api/v1/detections/rules?technique=T1059"), auditor, null));
        assertThat(byTechnique.get("totalElements").asLong()).isEqualTo(1);
        assertThat(byTechnique.get("content").get(0).get("name").asText()).isEqualTo("Alpha");
        assertThat(read(send(get("/api/v1/detections/rules?status=ACTIVE"), auditor, null)).get("totalElements").asLong()).isZero();
        send(get("/api/v1/detections/rules?sort=bogus"), auditor, null).andExpect(status().isBadRequest());
    }
}

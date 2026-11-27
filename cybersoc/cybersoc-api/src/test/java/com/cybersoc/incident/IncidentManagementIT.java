package com.cybersoc.incident;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.support.AbstractIntegrationTest;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Incident lifecycle, workspace and containment approvals over HTTP against PostgreSQL. */
class IncidentManagementIT extends AbstractIntegrationTest {

    private UUID tenant;
    private String responderEmail;
    private String responder;
    private String manager;
    private String managerEmail;
    private String tier1;

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        responderEmail = newUser(tenant, "TIER2_RESPONDER");
        responder = accessToken(responderEmail);
        managerEmail = newUser(tenant, "SOC_MANAGER");
        manager = accessToken(managerEmail);
        tier1 = accessToken(newUser(tenant, "TIER1_ANALYST"));
    }

    // ---- helpers ---------------------------------------------------------------------

    UUID alert(UUID tenantId, String status) {
        return jdbc.queryForObject("""
                INSERT INTO alerts (tenant_id, title, severity, status, source) VALUES (?, 'alert', 'HIGH', ?, 'EDR')
                RETURNING id
                """, UUID.class, tenantId, status);
    }

    ResultActions send(MockHttpServletRequestBuilder request, String token, Map<String, ?> body) throws Exception {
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

    JsonNode create(String token, List<UUID> alertIds) throws Exception {
        return read(send(post("/api/v1/incidents"), token, body("title", "Ransomware on finance", "severity", "CRITICAL",
                "category", "MALWARE", "alertIds", alertIds)).andExpect(status().isCreated()));
    }

    JsonNode transition(String token, String id, String target, String resolution) throws Exception {
        JsonNode current = read(send(get("/api/v1/incidents/" + id), token, null));
        return read(send(post("/api/v1/incidents/" + id + "/transition"), token,
                body("status", target, "resolutionSummary", resolution, "version", current.get("version").asLong())));
    }

    List<String> timelineTypes(String id) throws Exception {
        List<String> types = new ArrayList<>();
        read(send(get("/api/v1/incidents/" + id + "/timeline"), responder, null)).forEach(e -> types.add(e.get("type").asText()));
        return types;
    }

    // ---- creation and alerts ---------------------------------------------------------

    @Nested
    class CreationAndAlerts {

        @Test
        void createFromAlertsEscalatesThemAndSetsTheSla() throws Exception {
            UUID a1 = alert(tenant, "NEW");
            UUID a2 = alert(tenant, "IN_PROGRESS");

            JsonNode incident = create(responder, List.of(a1, a2));

            assertThat(incident.get("reference").asText()).matches("^INC-\\d{6,}$");
            assertThat(incident.get("status").asText()).isEqualTo("OPEN");
            assertThat(incident.get("alertCount").asInt()).isEqualTo(2);
            assertThat(incident.get("createdByName").asText()).isEqualTo("Test " + responderEmail);
            assertThat(incident.get("allowedTransitions").toString()).isEqualTo("[\"INVESTIGATING\"]");
            assertThat(jdbc.queryForList("SELECT status FROM alerts WHERE incident_id = ?::uuid", String.class,
                    incident.get("id").asText())).containsOnly("ESCALATED");
            assertThat(jdbc.queryForObject("SELECT sla_due_at - created_at FROM incidents WHERE id = ?::uuid",
                    String.class, incident.get("id").asText())).isEqualTo("04:00:00");
            assertThat(timelineTypes(incident.get("id").asText())).containsExactly("ALERTS_LINKED", "CREATED");
        }

        @Test
        void alertsOfAnotherTenantCannotBeLinkedAndNothingIsCreatedHalfway() throws Exception {
            UUID mine = alert(tenant, "NEW");
            UUID foreign = alert(newTenant(), "NEW");
            long before = jdbc.queryForObject("SELECT count(*) FROM incidents WHERE tenant_id = ?", Long.class, tenant);

            send(post("/api/v1/incidents"), responder, body("title", "x", "severity", "LOW", "category", "OTHER",
                    "alertIds", List.of(mine, foreign))).andExpect(status().isNotFound());

            assertThat(jdbc.queryForObject("SELECT count(*) FROM incidents WHERE tenant_id = ?", Long.class, tenant))
                    .isEqualTo(before);
            assertThat(jdbc.queryForObject("SELECT status FROM alerts WHERE id = ?", String.class, mine)).isEqualTo("NEW");
        }

        @Test
        void anAlertBelongsToAtMostOneIncident() throws Exception {
            UUID a = alert(tenant, "NEW");
            create(responder, List.of(a));
            String second = create(responder, List.of()).get("id").asText();

            send(post("/api/v1/incidents/" + second + "/alerts"), responder, body("alertIds", List.of(a)))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("ALERT_ALREADY_LINKED"));
        }

        @Test
        void unlinkingReturnsTheAlertToTheQueue() throws Exception {
            UUID a = alert(tenant, "NEW");
            String id = create(responder, List.of(a)).get("id").asText();

            send(delete("/api/v1/incidents/" + id + "/alerts/" + a), responder, null).andExpect(status().isNoContent());

            assertThat(jdbc.queryForMap("SELECT status, incident_id FROM alerts WHERE id = ?", a))
                    .containsEntry("status", "IN_PROGRESS").containsEntry("incident_id", null);
            assertThat(read(send(get("/api/v1/incidents/" + id + "/alerts"), responder, null)).size()).isZero();
        }

        @Test
        void listFiltersByStatusAndSearchesTheReference() throws Exception {
            String reference = create(responder, List.of()).get("reference").asText();
            create(responder, List.of());
            create(manager, List.of()); // same tenant
            UUID otherTenant = newTenant();
            create(accessToken(newUser(otherTenant, "TIER2_RESPONDER")), List.of());

            JsonNode all = read(send(get("/api/v1/incidents?status=OPEN&sort=createdAt,desc"), responder, null));
            assertThat(all.get("totalElements").asInt()).isEqualTo(3);
            JsonNode found = read(send(get("/api/v1/incidents?q=" + reference), responder, null));
            assertThat(found.get("totalElements").asInt()).isEqualTo(1);
            assertThat(found.at("/content/0/reference").asText()).isEqualTo(reference);
        }
    }

    // ---- lifecycle -------------------------------------------------------------------

    @Nested
    class Lifecycle {

        @Test
        void fullLifecycleToClosedAndReopen() throws Exception {
            String id = create(responder, List.of()).get("id").asText();
            for (String step : List.of("INVESTIGATING", "CONTAINED", "ERADICATED", "RECOVERED", "IN_REVIEW")) {
                assertThat(transition(responder, id, step, null).get("status").asText()).isEqualTo(step);
            }

            JsonNode closed = transition(responder, id, "CLOSED", "Host rebuilt, credentials rotated");
            assertThat(closed.get("status").asText()).isEqualTo("CLOSED");
            assertThat(closed.get("resolvedAt").isNull()).isFalse();
            assertThat(closed.get("allowedTransitions").toString()).isEqualTo("[\"INVESTIGATING\"]");

            JsonNode reopened = transition(responder, id, "INVESTIGATING", null);
            assertThat(reopened.get("resolvedAt").isNull()).isTrue();
            assertThat(jdbc.queryForList("""
                    SELECT action FROM audit_logs WHERE target_type = 'incident' AND target_id = ?
                    """, String.class, id)).contains("INCIDENT_CREATED", "INCIDENT_STATUS_CHANGED");
        }

        @Test
        void skippingAStepIsRefused() throws Exception {
            String id = create(responder, List.of()).get("id").asText();

            JsonNode refused = transition(responder, id, "RECOVERED", null);

            assertThat(refused.get("code").asText()).isEqualTo("INVALID_TRANSITION");
        }

        @Test
        void closingIsBlockedByOpenTasksAndNeedsAResolution() throws Exception {
            String id = create(responder, List.of()).get("id").asText();
            transition(responder, id, "INVESTIGATING", null);
            transition(responder, id, "IN_REVIEW", null);
            JsonNode task = read(send(post("/api/v1/incidents/" + id + "/tasks"), responder,
                    body("title", "Reset passwords")).andExpect(status().isCreated()));

            assertThat(transition(responder, id, "CLOSED", "done").get("code").asText()).isEqualTo("INCIDENT_CLOSE_BLOCKED");

            send(patch("/api/v1/incidents/" + id + "/tasks/" + task.get("id").asText()), responder,
                    body("status", "DONE", "version", task.get("version").asLong()))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.completedAt").isNotEmpty());
            assertThat(transition(responder, id, "CLOSED", "").get("code").asText()).isEqualTo("RESOLUTION_REQUIRED");
            assertThat(transition(responder, id, "CLOSED", "Passwords reset").get("status").asText()).isEqualTo("CLOSED");
        }

        @Test
        void classificationAndOwnershipAreJournaled() throws Exception {
            JsonNode incident = create(responder, List.of());
            String id = incident.get("id").asText();

            JsonNode updated = read(send(patch("/api/v1/incidents/" + id), responder,
                    body("category", "PHISHING", "severity", "MEDIUM", "version", incident.get("version").asLong()))
                    .andExpect(status().isOk()));
            assertThat(updated.get("category").asText()).isEqualTo("PHISHING");

            JsonNode owned = read(send(post("/api/v1/incidents/" + id + "/assign"), responder,
                    body("assigneeId", userId(managerEmail), "version", updated.get("version").asLong()))
                    .andExpect(status().isOk()));
            assertThat(owned.get("assigneeName").asText()).isEqualTo("Test " + managerEmail);
            assertThat(timelineTypes(id)).startsWith("ASSIGNED", "UPDATED");

            send(post("/api/v1/incidents/" + id + "/assign"), responder,
                    body("assigneeId", userId(managerEmail), "version", incident.get("version").asLong()))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("CONCURRENT_MODIFICATION"));
        }

        @Test
        void evidenceAndNotesAreRecordedWithTheCollector() throws Exception {
            String id = create(responder, List.of()).get("id").asText();

            send(post("/api/v1/incidents/" + id + "/evidence"), responder, body("kind", "FILE_HASH", "label", "Dropper",
                    "value", "invoice.exe", "sha256", "A".repeat(64))).andExpect(status().isCreated())
                    .andExpect(jsonPath("$.sha256").value("a".repeat(64)))
                    .andExpect(jsonPath("$.collectedByName").value("Test " + responderEmail));
            send(post("/api/v1/incidents/" + id + "/evidence"), responder, body("kind", "FILE_HASH", "label", "x",
                    "value", "y", "sha256", "not-a-hash")).andExpect(status().isBadRequest());
            send(post("/api/v1/incidents/" + id + "/notes"), responder, body("text", "Called the CFO"))
                    .andExpect(status().isCreated()).andExpect(jsonPath("$.type").value("NOTE"));

            assertThat(read(send(get("/api/v1/incidents/" + id), responder, null)).get("evidenceCount").asInt()).isEqualTo(1);
        }
    }

    // ---- containment -----------------------------------------------------------------

    @Nested
    class Containment {

        String requestIsolation(String incidentId) throws Exception {
            return read(send(post("/api/v1/incidents/" + incidentId + "/containment-actions"), responder,
                    body("actionType", "ISOLATE_HOST", "target", "fin-ws-042", "reason", "Encrypting shares"))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.status").value("PENDING_APPROVAL"))).get("id").asText();
        }

        @Test
        void requestApproveExecuteIsFourEyesAndSimulated() throws Exception {
            String id = create(responder, List.of()).get("id").asText();
            String action = requestIsolation(id);
            String base = "/api/v1/incidents/" + id + "/containment-actions/" + action;

            send(post(base + "/execute"), responder, null)
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("CONTAINMENT_NOT_APPROVED"));
            send(post(base + "/approve"), responder, body()).andExpect(status().isForbidden()); // lacks containment.approve

            send(post(base + "/approve"), manager, body("note", "Approved")).andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("APPROVED"))
                    .andExpect(jsonPath("$.decidedByName").value("Test " + managerEmail));
            send(post(base + "/execute"), responder, null).andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("EXECUTED"))
                    .andExpect(jsonPath("$.simulated").value(true))
                    .andExpect(jsonPath("$.executionResult").value(org.hamcrest.Matchers.startsWith("SIMULATED")));

            assertThat(timelineTypes(id)).startsWith("CONTAINMENT_EXECUTED", "CONTAINMENT_APPROVED", "CONTAINMENT_REQUESTED");
        }

        @Test
        void aManagerCannotApproveTheirOwnRequest() throws Exception {
            String id = create(manager, List.of()).get("id").asText();
            String action = read(send(post("/api/v1/incidents/" + id + "/containment-actions"), manager,
                    body("actionType", "DISABLE_ACCOUNT", "target", "j.doe", "reason", "Compromised"))).get("id").asText();

            send(post("/api/v1/incidents/" + id + "/containment-actions/" + action + "/approve"), manager, body())
                    .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("SELF_APPROVAL_FORBIDDEN"));
        }

        @Test
        void rejectionNeedsAReasonAndPendingActionsBlockClosing() throws Exception {
            String id = create(responder, List.of()).get("id").asText();
            String action = requestIsolation(id);
            transition(responder, id, "INVESTIGATING", null);
            transition(responder, id, "IN_REVIEW", null);

            assertThat(transition(responder, id, "CLOSED", "done").get("code").asText()).isEqualTo("INCIDENT_CLOSE_BLOCKED");

            String base = "/api/v1/incidents/" + id + "/containment-actions/" + action;
            send(post(base + "/reject"), manager, body("note", "")).andExpect(status().isBadRequest());
            send(post(base + "/reject"), manager, body("note", "Business critical host")).andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("REJECTED"));
            assertThat(transition(responder, id, "CLOSED", "done").get("status").asText()).isEqualTo("CLOSED");
        }

        @Test
        void containmentOfAnotherTenantsIncidentIsNotFound() throws Exception {
            String foreignIncident = create(accessToken(newUser(newTenant(), "TIER2_RESPONDER")), List.of()).get("id").asText();

            send(post("/api/v1/incidents/" + foreignIncident + "/containment-actions"), responder,
                    body("actionType", "BLOCK_IP", "target", "203.0.113.9", "reason", "C2"))
                    .andExpect(status().isNotFound());
        }
    }

    // ---- database-level guarantees (defence in depth: no service involved) ------------

    @Nested
    class DatabaseConstraints {

        @Test
        void anAlertCannotBeLinkedToAnotherTenantsIncident() throws Exception {
            UUID alertId = alert(tenant, "NEW");
            String foreignIncident = create(accessToken(newUser(newTenant(), "TIER2_RESPONDER")), List.of()).get("id").asText();

            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                    jdbc.update("UPDATE alerts SET incident_id = ?::uuid WHERE id = ?", foreignIncident, alertId))
                    .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class)
                    .hasMessageContaining("fk_alerts_incident");
        }

        @Test
        void childRowsCannotPointAtAnotherTenantsIncident() throws Exception {
            String incidentId = create(responder, List.of()).get("id").asText();
            UUID otherTenant = newTenant();
            UUID foreignUser = userId(newUser(otherTenant, "TIER2_RESPONDER"));

            org.assertj.core.api.Assertions.assertThatThrownBy(() -> jdbc.update("""
                    INSERT INTO incident_tasks (tenant_id, incident_id, title, created_by) VALUES (?, ?::uuid, 'x', ?)
                    """, otherTenant, incidentId, foreignUser))
                    .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class)
                    .hasMessageContaining("fk_incident_tasks_incident");
        }

        @Test
        void theRequesterCanNeverBeRecordedAsTheApprover() throws Exception {
            String incidentId = create(responder, List.of()).get("id").asText();
            String actionId = read(send(post("/api/v1/incidents/" + incidentId + "/containment-actions"), responder,
                    body("actionType", "BLOCK_IP", "target", "203.0.113.9", "reason", "C2"))).get("id").asText();

            org.assertj.core.api.Assertions.assertThatThrownBy(() -> jdbc.update("""
                    UPDATE containment_actions SET status = 'APPROVED', decided_by = requested_by, decided_at = now()
                     WHERE id = ?::uuid
                    """, actionId))
                    .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class)
                    .hasMessageContaining("ck_containment_four_eyes");
        }
    }

    // ---- RBAC ------------------------------------------------------------------------

    @Test
    void tier1CanReadButNotCreateOrContain() throws Exception {
        String id = create(responder, List.of()).get("id").asText();

        JsonNode detail = read(send(get("/api/v1/incidents/" + id), tier1, null).andExpect(status().isOk()));
        assertThat(detail.get("allowedTransitions").size()).isZero();
        assertThat(detail.at("/capabilities/update").asBoolean()).isFalse();

        send(post("/api/v1/incidents"), tier1, body("title", "x", "severity", "LOW", "category", "OTHER"))
                .andExpect(status().isForbidden());
        send(post("/api/v1/incidents/" + id + "/containment-actions"), tier1,
                body("actionType", "BLOCK_IP", "target", "203.0.113.9", "reason", "C2")).andExpect(status().isForbidden());
    }

    @Test
    void detectionEngineerCannotEvenReadIncidents() throws Exception {
        String engineer = accessToken(newUser(tenant, "DETECTION_ENGINEER"));

        send(get("/api/v1/incidents"), engineer, null).andExpect(status().isForbidden());
    }
}

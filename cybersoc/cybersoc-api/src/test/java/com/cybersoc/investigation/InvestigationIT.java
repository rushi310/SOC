package com.cybersoc.investigation;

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
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Investigation workspace over HTTP against PostgreSQL: lifecycle, links, observables, RBAC, isolation, audit. */
class InvestigationIT extends AbstractIntegrationTest {

    private UUID tenant;
    private String hunterEmail;
    private String hunter;
    private String auditor;
    private String tier1;

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        hunterEmail = newUser(tenant, "THREAT_HUNTER");
        hunter = accessToken(hunterEmail);
        auditor = accessToken(newUser(tenant, "AUDITOR"));
        tier1 = accessToken(newUser(tenant, "TIER1_ANALYST"));
    }

    // ---- helpers ---------------------------------------------------------------------

    UUID alert(UUID tenantId) {
        return jdbc.queryForObject("""
                INSERT INTO alerts (tenant_id, title, severity, status, source) VALUES (?, 'alert', 'HIGH', 'NEW', 'EDR')
                RETURNING id
                """, UUID.class, tenantId);
    }

    UUID incident(UUID tenantId) {
        return jdbc.queryForObject("""
                INSERT INTO incidents (tenant_id, title, severity) VALUES (?, 'incident', 'HIGH') RETURNING id
                """, UUID.class, tenantId);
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

    JsonNode create(String token, List<UUID> alertIds, List<UUID> incidentIds) throws Exception {
        return read(send(post("/api/v1/investigations"), token, body("title", "Beaconing from finance workstation",
                "priority", "HIGH", "hypothesis", "C2 or updater?", "alertIds", alertIds, "incidentIds", incidentIds))
                .andExpect(status().isCreated()));
    }

    String id(JsonNode node) {
        return node.get("id").asText();
    }

    ResultActions transition(String id, String target, String verdict, String conclusion) throws Exception {
        long version = read(send(get("/api/v1/investigations/" + id), hunter, null)).get("version").asLong();
        return send(post("/api/v1/investigations/" + id + "/transition"), hunter,
                body("status", target, "verdict", verdict, "conclusion", conclusion, "version", version));
    }

    JsonNode observable(String id, String type, String value) throws Exception {
        return read(send(post("/api/v1/investigations/" + id + "/observables"), hunter, body("type", type, "value", value))
                .andExpect(status().isCreated()));
    }

    List<String> timelineTypes(String id) throws Exception {
        List<String> types = new ArrayList<>();
        read(send(get("/api/v1/investigations/" + id + "/timeline"), hunter, null)).forEach(e -> types.add(e.get("type").asText()));
        return types;
    }

    // ---- lifecycle -------------------------------------------------------------------

    @Nested
    class Lifecycle {

        @Test
        void createWithLinksRecordsTimelineAndAuditButLeavesTheAlertsAlone() throws Exception {
            UUID a = alert(tenant);
            UUID i = incident(tenant);

            JsonNode inv = create(hunter, List.of(a), List.of(i));

            assertThat(inv.get("reference").asText()).matches("^INV-\\d{6,}$");
            assertThat(inv.get("status").asText()).isEqualTo("OPEN");
            assertThat(inv.get("alertCount").asInt()).isEqualTo(1);
            assertThat(inv.get("incidentCount").asInt()).isEqualTo(1);
            assertThat(inv.get("createdByName").asText()).isEqualTo("Test " + hunterEmail);
            assertThat(inv.get("allowedTransitions").toString()).isEqualTo("[\"ACTIVE\"]");
            assertThat(inv.get("capabilities").get("manage").asBoolean()).isTrue();
            assertThat(timelineTypes(id(inv))).containsExactly("INCIDENTS_LINKED", "ALERTS_LINKED", "CREATED");
            assertThat(jdbc.queryForObject("SELECT status FROM alerts WHERE id = ?", String.class, a)).isEqualTo("NEW");
            assertThat(jdbc.queryForList("SELECT action FROM audit_logs WHERE target_type = 'investigation' AND target_id = ?",
                    String.class, id(inv))).contains("INVESTIGATION_CREATED", "INVESTIGATION_ALERTS_LINKED",
                    "INVESTIGATION_INCIDENTS_LINKED");
        }

        @Test
        void concludingNeedsAnActiveInvestigationAVerdictAndAConclusion() throws Exception {
            String id = id(create(hunter, List.of(), List.of()));

            transition(id, "CONCLUDED", "BENIGN", "x").andExpect(status().isConflict())
                    .andExpect(jsonPath("$.code").value("INVALID_TRANSITION"));
            transition(id, "ACTIVE", null, null).andExpect(status().isOk());
            transition(id, "CONCLUDED", null, "no verdict").andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("CONCLUSION_REQUIRED"));

            JsonNode done = read(transition(id, "CONCLUDED", "MALICIOUS", "C2 confirmed").andExpect(status().isOk()));

            assertThat(done.get("verdict").asText()).isEqualTo("MALICIOUS");
            assertThat(done.get("concludedAt").isNull()).isFalse();
            assertThat(done.get("allowedTransitions").toString()).isEqualTo("[\"ACTIVE\"]");
        }

        @Test
        void aConcludedInvestigationIsReadOnlyAndReopeningClearsTheVerdict() throws Exception {
            String id = id(create(hunter, List.of(), List.of()));
            transition(id, "ACTIVE", null, null);
            transition(id, "CONCLUDED", "BENIGN", "Approved maintenance").andExpect(status().isOk());

            send(post("/api/v1/investigations/" + id + "/notes"), hunter, body("text", "late note"))
                    .andExpect(status().isConflict());
            send(post("/api/v1/investigations/" + id + "/observables"), hunter, body("type", "DOMAIN", "value", "a.example"))
                    .andExpect(status().isConflict());

            JsonNode reopened = read(transition(id, "ACTIVE", null, null).andExpect(status().isOk()));

            assertThat(reopened.get("verdict").isNull()).isTrue();
            assertThat(reopened.get("conclusion").isNull()).isTrue();
            assertThat(timelineTypes(id).get(0)).isEqualTo("STATUS_CHANGED");
        }

        @Test
        void staleVersionsAreRefused() throws Exception {
            JsonNode inv = create(hunter, List.of(), List.of());
            send(patch("/api/v1/investigations/" + id(inv)), hunter,
                    body("title", "Renamed", "version", inv.get("version").asLong())).andExpect(status().isOk());

            send(patch("/api/v1/investigations/" + id(inv)), hunter,
                    body("priority", "LOW", "version", inv.get("version").asLong()))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("CONCURRENT_MODIFICATION"));
        }

        @Test
        void theOwnerMustBeAbleToWorkInvestigations() throws Exception {
            JsonNode inv = create(hunter, List.of(), List.of());
            String tier1Email = jdbc.queryForObject(
                    "SELECT u.email FROM users u JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id"
                            + " WHERE u.tenant_id = ? AND r.code = 'TIER1_ANALYST'", String.class, tenant);

            send(post("/api/v1/investigations/" + id(inv) + "/assign"), hunter,
                    body("ownerId", userId(tier1Email), "version", inv.get("version").asLong()))
                    .andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("INVALID_ASSIGNEE"));

            JsonNode owned = read(send(post("/api/v1/investigations/" + id(inv) + "/assign"), hunter,
                    body("ownerId", userId(hunterEmail), "version", inv.get("version").asLong())).andExpect(status().isOk()));
            assertThat(owned.get("ownerName").asText()).isEqualTo("Test " + hunterEmail);

            JsonNode mine = read(send(get("/api/v1/investigations?owner=me&status=OPEN"), hunter, null));
            assertThat(mine.get("totalElements").asInt()).isEqualTo(1);
        }
    }

    // ---- links ---------------------------------------------------------------------

    @Nested
    class Links {

        @Test
        void recordsOfAnotherTenantCannotBeLinkedAndNothingIsCreatedHalfway() throws Exception {
            UUID mine = alert(tenant);
            UUID foreign = alert(newTenant());
            long before = jdbc.queryForObject("SELECT count(*) FROM investigations WHERE tenant_id = ?", Long.class, tenant);

            send(post("/api/v1/investigations"), hunter, body("title", "x", "priority", "LOW",
                    "alertIds", List.of(mine, foreign))).andExpect(status().isNotFound());

            assertThat(jdbc.queryForObject("SELECT count(*) FROM investigations WHERE tenant_id = ?", Long.class, tenant))
                    .isEqualTo(before);
        }

        @Test
        void linkingIsIdempotentAndUnlinkingIsJournaled() throws Exception {
            String id = id(create(hunter, List.of(), List.of()));
            UUID a = alert(tenant);
            UUID i = incident(tenant);

            send(post("/api/v1/investigations/" + id + "/alerts"), hunter, body("ids", List.of(a))).andExpect(status().isOk());
            JsonNode again = read(send(post("/api/v1/investigations/" + id + "/alerts"), hunter, body("ids", List.of(a))));
            send(post("/api/v1/investigations/" + id + "/incidents"), hunter, body("ids", List.of(i))).andExpect(status().isOk());

            assertThat(again).hasSize(1);
            assertThat(timelineTypes(id).stream().filter("ALERTS_LINKED"::equals)).hasSize(1);

            send(delete("/api/v1/investigations/" + id + "/alerts/" + a), hunter, null).andExpect(status().isNoContent());
            send(delete("/api/v1/investigations/" + id + "/alerts/" + a), hunter, null).andExpect(status().isNotFound());
            assertThat(read(send(get("/api/v1/investigations/" + id + "/alerts"), hunter, null))).isEmpty();
            assertThat(read(send(get("/api/v1/investigations/" + id + "/incidents"), hunter, null)).get(0)
                    .get("reference").asText()).startsWith("INC-");
            assertThat(timelineTypes(id).get(0)).isEqualTo("ALERT_UNLINKED");
        }
    }

    // ---- observables and relationships ---------------------------------------------

    @Nested
    class ObservablesAndRelationships {

        @Test
        void observablesAreNormalisedAndDeduplicated() throws Exception {
            String id = id(create(hunter, List.of(), List.of()));

            JsonNode url = observable(id, "URL", "hxxps://Evil[.]Example/login");

            assertThat(url.get("value").asText()).isEqualTo("https://evil.example/login");
            send(post("/api/v1/investigations/" + id + "/observables"), hunter,
                    body("type", "URL", "value", "HTTPS://evil.example:443/login"))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("OBSERVABLE_EXISTS"));
            send(post("/api/v1/investigations/" + id + "/observables"), hunter, body("type", "IP_ADDRESS", "value", "999.1.1.1"))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_OBSERVABLE"));
        }

        @Test
        void relationshipsConnectObservablesOfTheSameInvestigationOnly() throws Exception {
            String id = id(create(hunter, List.of(), List.of()));
            String host = id(observable(id, "HOSTNAME", "FIN-WS-042"));
            String ip = id(observable(id, "IP_ADDRESS", "203.0.113.45"));
            String other = id(create(hunter, List.of(), List.of()));
            String foreignObservable = id(observable(other, "DOMAIN", "cdn-update.example"));

            JsonNode rel = read(send(post("/api/v1/investigations/" + id + "/relationships"), hunter,
                    body("sourceId", host, "targetId", ip, "relation", "COMMUNICATED_WITH", "note", "1,412 sessions"))
                    .andExpect(status().isCreated()));

            assertThat(rel.get("sourceValue").asText()).isEqualTo("fin-ws-042");
            assertThat(rel.get("targetValue").asText()).isEqualTo("203.0.113.45");
            send(post("/api/v1/investigations/" + id + "/relationships"), hunter,
                    body("sourceId", host, "targetId", ip, "relation", "COMMUNICATED_WITH"))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("RELATIONSHIP_EXISTS"));
            send(post("/api/v1/investigations/" + id + "/relationships"), hunter,
                    body("sourceId", host, "targetId", host, "relation", "RELATED_TO"))
                    .andExpect(status().isBadRequest());
            send(post("/api/v1/investigations/" + id + "/relationships"), hunter,
                    body("sourceId", host, "targetId", foreignObservable, "relation", "RELATED_TO"))
                    .andExpect(status().isNotFound());
        }

        @Test
        void removingAnObservableRemovesItsRelationships() throws Exception {
            String id = id(create(hunter, List.of(), List.of()));
            String host = id(observable(id, "HOSTNAME", "fin-ws-042"));
            String ip = id(observable(id, "IP_ADDRESS", "203.0.113.45"));
            send(post("/api/v1/investigations/" + id + "/relationships"), hunter,
                    body("sourceId", host, "targetId", ip, "relation", "COMMUNICATED_WITH")).andExpect(status().isCreated());

            send(delete("/api/v1/investigations/" + id + "/observables/" + ip), hunter, null).andExpect(status().isNoContent());

            assertThat(read(send(get("/api/v1/investigations/" + id + "/relationships"), hunter, null))).isEmpty();
            assertThat(read(send(get("/api/v1/investigations/" + id + "/observables"), hunter, null))).hasSize(1);
            assertThat(timelineTypes(id).get(0)).isEqualTo("OBSERVABLE_REMOVED");
        }

        @Test
        void evidenceAndNotesAreRecordedWithTheirAuthor() throws Exception {
            String id = id(create(hunter, List.of(), List.of()));

            send(post("/api/v1/investigations/" + id + "/evidence"), hunter, body("kind", "QUERY_RESULT",
                    "label", "Proxy log query", "value", "count=1412", "sha256", "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"))
                    .andExpect(status().isCreated()).andExpect(jsonPath("$.sha256").value(
                            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
            send(post("/api/v1/investigations/" + id + "/notes"), hunter, body("text", "Interval jitter under 1 s."))
                    .andExpect(status().isCreated()).andExpect(jsonPath("$.authorName").value("Test " + hunterEmail));

            JsonNode detail = read(send(get("/api/v1/investigations/" + id), hunter, null));
            assertThat(detail.get("evidenceCount").asInt()).isEqualTo(1);
            assertThat(detail.get("noteCount").asInt()).isEqualTo(1);
        }
    }

    // ---- access control and isolation -----------------------------------------------

    @Nested
    class AccessControl {

        @Test
        void tier1CannotSeeInvestigationsAndTheAuditorCannotChangeThem() throws Exception {
            String id = id(create(hunter, List.of(), List.of()));

            send(get("/api/v1/investigations"), tier1, null).andExpect(status().isForbidden());
            send(get("/api/v1/investigations/" + id), auditor, null).andExpect(status().isOk())
                    .andExpect(jsonPath("$.capabilities.manage").value(false))
                    .andExpect(jsonPath("$.allowedTransitions").isEmpty());
            send(post("/api/v1/investigations"), auditor, body("title", "x", "priority", "LOW"))
                    .andExpect(status().isForbidden());
            send(post("/api/v1/investigations/" + id + "/notes"), auditor, body("text", "x"))
                    .andExpect(status().isForbidden());
        }

        @Test
        void investigationsOfAnotherTenantAreNotFound() throws Exception {
            UUID otherTenant = newTenant();
            String otherHunter = accessToken(newUser(otherTenant, "THREAT_HUNTER"));
            String id = id(create(hunter, List.of(), List.of()));

            send(get("/api/v1/investigations/" + id), otherHunter, null).andExpect(status().isNotFound());
            send(get("/api/v1/investigations/" + id + "/observables"), otherHunter, null).andExpect(status().isNotFound());
            send(post("/api/v1/investigations/" + id + "/notes"), otherHunter, body("text", "x"))
                    .andExpect(status().isNotFound());
            assertThat(read(send(get("/api/v1/investigations"), otherHunter, null)).get("totalElements").asInt()).isZero();
        }

        @Test
        void theAssigneeListOffersOnlyPeopleWhoCanWorkInvestigations() throws Exception {
            JsonNode people = read(send(get("/api/v1/users/assignees?capability=INVESTIGATIONS"), hunter, null)
                    .andExpect(status().isOk()));

            assertThat(people).extracting(p -> p.get("displayName").asText()).containsExactly("Test " + hunterEmail);
            send(get("/api/v1/users/assignees?capability=INVESTIGATIONS"), auditor, null).andExpect(status().isForbidden());
        }
    }

    // ---- database constraints (second line of defence) -----------------------------

    @Nested
    class DatabaseConstraints {

        @Test
        void aLinkToAnotherTenantsAlertIsRejected() throws Exception {
            String id = id(create(hunter, List.of(), List.of()));
            UUID foreign = alert(newTenant());

            assertThatThrownBy(() -> jdbc.update("""
                    INSERT INTO investigation_alerts (tenant_id, investigation_id, alert_id, linked_by)
                    VALUES (?, ?::uuid, ?, ?)""", tenant, id, foreign, userId(hunterEmail)))
                    .isInstanceOf(DataIntegrityViolationException.class)
                    .hasMessageContaining("fk_investigation_alerts_alert");
        }

        @Test
        void aRelationshipCannotReachIntoAnotherInvestigation() throws Exception {
            String id = id(create(hunter, List.of(), List.of()));
            String mine = id(observable(id, "HOSTNAME", "fin-ws-042"));
            String other = id(create(hunter, List.of(), List.of()));
            String theirs = id(observable(other, "HOSTNAME", "fin-ws-043"));

            assertThatThrownBy(() -> jdbc.update("""
                    INSERT INTO investigation_relationships (tenant_id, investigation_id, source_id, target_id, relation,
                                                             created_by)
                    VALUES (?, ?::uuid, ?::uuid, ?::uuid, 'RELATED_TO', ?)""", tenant, id, mine, theirs, userId(hunterEmail)))
                    .isInstanceOf(DataIntegrityViolationException.class)
                    .hasMessageContaining("fk_investigation_relationships_target");
        }

        @Test
        void aConcludedRowWithoutAVerdictIsRejected() {
            assertThatThrownBy(() -> jdbc.update("""
                    INSERT INTO investigations (tenant_id, title, status, priority, conclusion, concluded_at, created_by)
                    VALUES (?, 'x', 'CONCLUDED', 'LOW', 'text', now(), ?)""", tenant, userId(hunterEmail)))
                    .isInstanceOf(DataIntegrityViolationException.class)
                    .hasMessageContaining("ck_investigations_concluded");
        }
    }
}

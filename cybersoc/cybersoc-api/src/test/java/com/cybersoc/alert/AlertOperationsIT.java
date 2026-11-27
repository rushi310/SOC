package com.cybersoc.alert;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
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

/** Alert queue and triage over HTTP against PostgreSQL: rules, history, audit, RBAC and tenant isolation. */
class AlertOperationsIT extends AbstractIntegrationTest {

    private UUID tenant;
    private String analystEmail;
    private String analyst;
    private String colleagueEmail;
    private String hunter;

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        analystEmail = newUser(tenant, "TIER1_ANALYST");
        analyst = accessToken(analystEmail);
        colleagueEmail = newUser(tenant, "TIER2_RESPONDER");
        hunter = accessToken(newUser(tenant, "THREAT_HUNTER"));
    }

    // ---- helpers ---------------------------------------------------------------------

    UUID alert(UUID tenantId, String title, String severity, String status, String sourceIp, String age) {
        String closed = "CLOSED".equals(status) ? "now()" : "NULL";
        String disposition = "CLOSED".equals(status) ? "'FALSE_POSITIVE'" : "NULL";
        return jdbc.queryForObject("""
                INSERT INTO alerts (tenant_id, title, severity, status, source, source_ip, risk_score, detected_at,
                                    closed_at, disposition)
                VALUES (?, ?, ?, ?, 'EDR', ?::inet, 50, now() - ?::interval, %s, %s) RETURNING id
                """.formatted(closed, disposition), UUID.class, tenantId, title, severity, status, sourceIp, age);
    }

    ResultActions getAs(String token, String path) throws Exception {
        return mvc.perform(get(path).header(HttpHeaders.AUTHORIZATION, bearer(token)));
    }

    ResultActions postAs(String token, String path, Map<String, ?> body) throws Exception {
        return mvc.perform(post(path).header(HttpHeaders.AUTHORIZATION, bearer(token))
                .contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body)));
    }

    JsonNode json(ResultActions result) throws Exception {
        return json.readTree(result.andReturn().getResponse().getContentAsString());
    }

    long version(UUID alertId) {
        return jdbc.queryForObject("SELECT version FROM alerts WHERE id = ?", Long.class, alertId);
    }

    static Map<String, Object> body(Object... kv) {
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            map.put((String) kv[i], kv[i + 1]);
        }
        return map;
    }

    // ---- queue -----------------------------------------------------------------------

    @Nested
    class Queue {

        @Test
        void filtersSortsAndPagesOnTheServerWithinTheCallersTenant() throws Exception {
            alert(tenant, "Credential dumping", "CRITICAL", "NEW", "10.1.1.5", "1 hour");
            alert(tenant, "Port scan", "LOW", "NEW", "10.1.1.6", "2 hours");
            alert(tenant, "Phishing click", "HIGH", "IN_PROGRESS", "10.9.9.9", "3 hours");
            alert(tenant, "Old noise", "MEDIUM", "CLOSED", "10.1.1.7", "4 hours");
            UUID other = newTenant();
            alert(other, "Credential dumping elsewhere", "CRITICAL", "NEW", "10.1.1.5", "1 hour");

            JsonNode page = json(getAs(analyst, "/api/v1/alerts?status=NEW,IN_PROGRESS&sort=severity,desc&size=2"));
            assertThat(page.get("totalElements").asInt()).isEqualTo(3);
            assertThat(page.get("totalPages").asInt()).isEqualTo(2);
            assertThat(page.at("/content/0/severity").asText()).isEqualTo("CRITICAL");
            assertThat(page.at("/content/1/severity").asText()).isEqualTo("HIGH");

            JsonNode second = json(getAs(analyst, "/api/v1/alerts?status=NEW,IN_PROGRESS&sort=severity,desc&size=2&page=1"));
            assertThat(second.at("/content/0/severity").asText()).isEqualTo("LOW");

            JsonNode search = json(getAs(analyst, "/api/v1/alerts?q=credential"));
            assertThat(search.get("totalElements").asInt()).isEqualTo(1); // the other tenant's alert is invisible

            JsonNode byIp = json(getAs(analyst, "/api/v1/alerts?q=10.1.1"));
            assertThat(byIp.get("totalElements").asInt()).isEqualTo(3);
        }

        @Test
        void likeWildcardsInTheSearchAreLiteral() throws Exception {
            alert(tenant, "100% CPU on host", "LOW", "NEW", "10.0.0.1", "1 hour");
            alert(tenant, "Something else", "LOW", "NEW", "10.0.0.2", "1 hour");

            JsonNode result = json(mvc.perform(get("/api/v1/alerts").param("q", "%")
                    .header(HttpHeaders.AUTHORIZATION, bearer(analyst))));
            assertThat(result.get("totalElements").asInt()).isEqualTo(1);
        }

        @Test
        void filtersByAssignee() throws Exception {
            UUID mine = alert(tenant, "Mine", "LOW", "NEW", "10.0.0.1", "1 hour");
            alert(tenant, "Nobody's", "LOW", "NEW", "10.0.0.2", "1 hour");
            jdbc.update("UPDATE alerts SET assignee_id = ? WHERE id = ?", userId(analystEmail), mine);

            assertThat(json(getAs(analyst, "/api/v1/alerts?assignee=me")).at("/content/0/title").asText()).isEqualTo("Mine");
            assertThat(json(getAs(analyst, "/api/v1/alerts?assignee=unassigned")).get("totalElements").asInt()).isEqualTo(1);
        }

        @Test
        void rejectsUnknownSortFieldsAndOversizedPages() throws Exception {
            getAs(analyst, "/api/v1/alerts?sort=password").andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_SORT"));
            getAs(analyst, "/api/v1/alerts?size=500").andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"));
        }

        @Test
        void alertOfAnotherTenantIsNotFound() throws Exception {
            UUID foreign = alert(newTenant(), "Secret", "HIGH", "NEW", "10.0.0.1", "1 hour");

            getAs(analyst, "/api/v1/alerts/" + foreign).andExpect(status().isNotFound())
                    .andExpect(jsonPath("$.code").value("RESOURCE_NOT_FOUND"));
            postAs(analyst, "/api/v1/alerts/" + foreign + "/start", body("version", 0))
                    .andExpect(status().isNotFound());
        }
    }

    // ---- triage ----------------------------------------------------------------------

    @Nested
    class Triage {

        @Test
        void fullLifecycleWritesHistoryAndAudit() throws Exception {
            UUID id = alert(tenant, "Suspicious PowerShell", "HIGH", "NEW", "10.0.0.1", "1 hour");

            JsonNode started = json(postAs(analyst, "/api/v1/alerts/" + id + "/start", body("version", version(id)))
                    .andExpect(status().isOk()));
            assertThat(started.get("status").asText()).isEqualTo("IN_PROGRESS");
            assertThat(started.get("assigneeId").asText()).isEqualTo(userId(analystEmail).toString());
            assertThat(started.get("allowedActions").toString()).contains("CLOSE", "ESCALATE").doesNotContain("START");

            JsonNode closed = json(postAs(analyst, "/api/v1/alerts/" + id + "/close",
                    body("disposition", "TRUE_POSITIVE", "note", "Confirmed", "version", version(id)))
                    .andExpect(status().isOk()));
            assertThat(closed.get("status").asText()).isEqualTo("CLOSED");
            assertThat(closed.get("disposition").asText()).isEqualTo("TRUE_POSITIVE");
            assertThat(closed.get("allowedActions").toString()).contains("REOPEN");

            JsonNode reopened = json(postAs(analyst, "/api/v1/alerts/" + id + "/reopen",
                    body("reason", "New evidence", "version", version(id))).andExpect(status().isOk()));
            assertThat(reopened.get("status").asText()).isEqualTo("IN_PROGRESS");
            assertThat(reopened.get("disposition").isNull()).isTrue();

            JsonNode history = json(getAs(analyst, "/api/v1/alerts/" + id + "/events"));
            List<String> types = new ArrayList<>();
            history.forEach(e -> types.add(e.get("type").asText() + ":" + e.get("toValue").asText()));
            assertThat(types).hasSize(4).contains("STATUS_CHANGED:IN_PROGRESS", "STATUS_CHANGED:CLOSED (TRUE_POSITIVE)");
            assertThat(history.at("/0/actorName").asText()).startsWith("Test ");

            assertThat(jdbc.queryForList("""
                    SELECT action FROM audit_logs WHERE target_type = 'alert' AND target_id = ? ORDER BY created_at
                    """, String.class, id.toString()))
                    .containsExactly("ALERT_STATUS_CHANGED", "ALERT_CLOSED", "ALERT_REOPENED");
        }

        @Test
        void invalidTransitionsAreRefused() throws Exception {
            UUID id = alert(tenant, "x", "LOW", "IN_PROGRESS", "10.0.0.1", "1 hour");

            postAs(analyst, "/api/v1/alerts/" + id + "/start", body("version", version(id)))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INVALID_TRANSITION"));
            postAs(analyst, "/api/v1/alerts/" + id + "/reopen", body("reason", "r", "version", version(id)))
                    .andExpect(status().isConflict());
        }

        @Test
        void staleVersionIsAConflictNotASilentOverwrite() throws Exception {
            UUID id = alert(tenant, "x", "LOW", "NEW", "10.0.0.1", "1 hour");
            long seen = version(id);
            postAs(analyst, "/api/v1/alerts/" + id + "/start", body("version", seen)).andExpect(status().isOk());

            postAs(analyst, "/api/v1/alerts/" + id + "/close", body("disposition", "DUPLICATE", "version", seen))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("CONCURRENT_MODIFICATION"));
        }

        @Test
        void closingNeedsADisposition() throws Exception {
            UUID id = alert(tenant, "x", "LOW", "NEW", "10.0.0.1", "1 hour");

            postAs(analyst, "/api/v1/alerts/" + id + "/close", body("version", version(id)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errors[0].field").value("disposition"));
        }

        @Test
        void assignmentRequiresAnEligibleUserOfTheSameTenant() throws Exception {
            UUID id = alert(tenant, "x", "LOW", "NEW", "10.0.0.1", "1 hour");
            String hunterEmail = newUser(tenant, "THREAT_HUNTER"); // has alerts.read but not alerts.assign
            String foreignEmail = newUser(newTenant(), "TIER1_ANALYST");

            postAs(analyst, "/api/v1/alerts/" + id + "/assign", body("assigneeId", userId(hunterEmail), "version", version(id)))
                    .andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("INVALID_ASSIGNEE"));
            postAs(analyst, "/api/v1/alerts/" + id + "/assign", body("assigneeId", userId(foreignEmail), "version", version(id)))
                    .andExpect(status().isUnprocessableEntity());

            JsonNode assigned = json(postAs(analyst, "/api/v1/alerts/" + id + "/assign",
                    body("assigneeId", userId(colleagueEmail), "version", version(id))).andExpect(status().isOk()));
            assertThat(assigned.get("assigneeName").asText()).isEqualTo("Test " + colleagueEmail);

            JsonNode unassigned = json(postAs(analyst, "/api/v1/alerts/" + id + "/assign",
                    body("assigneeId", null, "version", version(id))).andExpect(status().isOk()));
            assertThat(unassigned.get("assigneeId").isNull()).isTrue();

            JsonNode history = json(getAs(analyst, "/api/v1/alerts/" + id + "/events"));
            assertThat(history.at("/0/type").asText()).isEqualTo("UNASSIGNED");
            assertThat(history.at("/0/fromValue").asText()).isEqualTo("Test " + colleagueEmail);
        }

        @Test
        void commentsAppearInTheHistory() throws Exception {
            UUID id = alert(tenant, "x", "LOW", "NEW", "10.0.0.1", "1 hour");

            postAs(analyst, "/api/v1/alerts/" + id + "/comments", body("text", "Checked the proxy logs"))
                    .andExpect(status().isCreated()).andExpect(jsonPath("$.note").value("Checked the proxy logs"));
        }
    }

    // ---- RBAC ------------------------------------------------------------------------

    @Test
    void readOnlyRolesCanViewButNotChangeAlerts() throws Exception {
        UUID id = alert(tenant, "x", "LOW", "NEW", "10.0.0.1", "1 hour");

        JsonNode detail = json(getAs(hunter, "/api/v1/alerts/" + id).andExpect(status().isOk()));
        assertThat(detail.get("allowedActions").size()).isZero();
        postAs(hunter, "/api/v1/alerts/" + id + "/start", body("version", version(id))).andExpect(status().isForbidden());
        postAs(hunter, "/api/v1/alerts/" + id + "/close", body("disposition", "DUPLICATE", "version", version(id)))
                .andExpect(status().isForbidden());
        assertThat(jdbc.queryForObject("SELECT status FROM alerts WHERE id = ?", String.class, id)).isEqualTo("NEW");
    }

    @Test
    void assigneeDirectoryListsOnlyEligibleUsersOfTheTenant() throws Exception {
        newUser(newTenant(), "TIER1_ANALYST");

        JsonNode list = json(getAs(analyst, "/api/v1/users/assignees?capability=ALERTS").andExpect(status().isOk()));
        List<String> names = new ArrayList<>();
        list.forEach(u -> names.add(u.get("displayName").asText()));
        assertThat(names).containsExactlyInAnyOrder("Test " + analystEmail, "Test " + colleagueEmail);
        assertThat(list.get(0).has("email")).isFalse();

        getAs(analyst, "/api/v1/users/assignees?capability=INCIDENTS").andExpect(status().isForbidden());
    }
}

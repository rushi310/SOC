package com.cybersoc.hunting;

import static org.assertj.core.api.Assertions.assertThat;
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
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Threat hunting over HTTP against PostgreSQL: hunts, runs, findings → alerts/investigations/rules, RBAC, isolation. */
class HuntingIT extends AbstractIntegrationTest {

    private UUID tenant;
    private String hunterEmail;
    private String hunter;
    private String manager;
    private String responder;

    static final String ENCODED = "event.type = process and process.command_line contains \"-enc\"";

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        hunterEmail = newUser(tenant, "THREAT_HUNTER");
        hunter = accessToken(hunterEmail);
        manager = accessToken(newUser(tenant, "SOC_MANAGER"));
        responder = accessToken(newUser(tenant, "TIER2_RESPONDER"));
        process(tenant, "fin-ws-042", "powershell.exe -nop -enc SQBFAFgA", "10.20.1.42");
        process(tenant, "hr-ws-008", "powershell.exe -enc JABjAGwA", "10.20.2.8");
        process(tenant, "eng-ws-101", "powershell.exe -File inventory.ps1", "10.20.3.1");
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

    void process(UUID tenantId, String host, String commandLine, String ip) {
        jdbc.update("""
                INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, host_name, source_ip,
                                              process_name, command_line, parent_process)
                VALUES (?, ?, 'PROCESS', 'SIM-Test', ?, ?::inet, 'powershell.exe', ?, 'winword.exe')
                """, tenantId, Timestamp.from(Instant.now().minus(1, ChronoUnit.HOURS)), host, ip, commandLine);
    }

    JsonNode hunt(String token, String query) throws Exception {
        return read(send(post("/api/v1/hunting/hunts"), token, body("title", "Encoded PowerShell",
                "hypothesis", "Office starts hidden PowerShell", "query", query, "techniqueIds", List.of("T1059.001")))
                .andExpect(status().isCreated()));
    }

    JsonNode run(String token, String id) throws Exception {
        return read(send(post("/api/v1/hunting/hunts/" + id + "/runs"), token, Map.of()).andExpect(status().isCreated()));
    }

    long version(String id) throws Exception {
        return read(send(get("/api/v1/hunting/hunts/" + id), hunter, null)).get("version").asLong();
    }

    List<String> timeline(String id) throws Exception {
        List<String> types = new ArrayList<>();
        read(send(get("/api/v1/hunting/hunts/" + id + "/timeline"), responder, null)).forEach(e -> types.add(e.get("type").asText()));
        return types;
    }

    static String id(JsonNode node) {
        return node.get("id").asText();
    }

    // ---- tests -----------------------------------------------------------------------

    @Test
    void aRunKeepsASnapshotOfItsResults() throws Exception {
        send(post("/api/v1/hunting/hunts"), hunter, body("title", "x", "query", "host.nam = x"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_QUERY"));
        JsonNode created = hunt(hunter, ENCODED);
        String id = id(created);
        assertThat(created.get("reference").asText()).startsWith("HNT-");
        assertThat(created.get("status").asText()).isEqualTo("ACTIVE");
        assertThat(created.get("techniques").get(0).get("name").asText()).isEqualTo("PowerShell");

        JsonNode run = run(hunter, id);
        assertThat(run.get("run").get("matchCount").asLong()).isEqualTo(2);
        assertThat(run.get("events")).hasSize(2);
        assertThat(run.get("simulated").asBoolean()).isTrue();

        // the snapshot survives the telemetry being purged
        jdbc.update("DELETE FROM telemetry_events WHERE tenant_id = ?", tenant);
        JsonNode stored = read(send(get("/api/v1/hunting/hunts/" + id + "/runs/" + run.get("run").get("id").asText()),
                responder, null).andExpect(status().isOk()));
        assertThat(stored.get("events")).hasSize(2);
        assertThat(read(send(get("/api/v1/hunting/hunts/" + id + "/runs"), responder, null))).hasSize(1);
        JsonNode detail = read(send(get("/api/v1/hunting/hunts/" + id), responder, null));
        assertThat(detail.get("runCount").asLong()).isEqualTo(1);
        assertThat(detail.get("lastMatchCount").asLong()).isEqualTo(2);
        assertThat(detail.get("capabilities").get("manage").asBoolean()).isFalse();
        assertThat(timeline(id)).containsExactly("RUN", "CREATED");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_logs WHERE action = 'HUNT_RUN' AND target_id = ?",
                Long.class, id)).isEqualTo(1);
    }

    @Test
    void aggregatedHuntsReturnGroups() throws Exception {
        String id = id(hunt(hunter, "event.type = process | count by process.name"));
        JsonNode run = run(hunter, id);

        assertThat(run.get("run").get("aggregated").asBoolean()).isTrue();
        assertThat(run.get("groupBy").get(0).asText()).isEqualTo("process.name");
        assertThat(run.get("groups").get(0).get("keys").get("process.name").asText()).isEqualTo("powershell.exe");
        assertThat(run.get("groups").get(0).get("count").asLong()).isEqualTo(3);
    }

    @Test
    void aFindingBecomesAnAlertLinkedToTheHunt() throws Exception {
        String id = id(hunt(hunter, ENCODED));
        String eventId = run(hunter, id).get("events").get(0).get("id").asText();

        JsonNode alert = read(send(post("/api/v1/hunting/hunts/" + id + "/alerts"), hunter,
                body("eventId", eventId, "severity", "HIGH", "note", "hidden window")).andExpect(status().isCreated()));

        assertThat(alert.get("origin").asText()).isEqualTo("RAISED");
        assertThat(alert.get("eventId").asText()).isEqualTo(eventId);
        assertThat(alert.get("reference").asText()).startsWith("ALT-");
        Map<String, Object> row = jdbc.queryForMap(
                "SELECT source, status, host(source_ip) AS ip, description FROM alerts WHERE id = ?::uuid",
                alert.get("alertId").asText());
        assertThat(row).containsEntry("source", "Threat hunt").containsEntry("status", "NEW");
        assertThat((String) row.get("description")).contains("HNT-").contains("hidden window").contains("SIMULATED");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_logs WHERE action = 'ALERT_RAISED' AND actor_user_id = ?",
                Long.class, userId(hunterEmail))).isEqualTo(1);

        UUID foreignEvent = jdbc.queryForObject("""
                INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor) VALUES (?, now(), 'DNS', 'x')
                RETURNING id""", UUID.class, newTenant());
        send(post("/api/v1/hunting/hunts/" + id + "/alerts"), hunter, body("eventId", foreignEvent, "severity", "LOW"))
                .andExpect(status().isNotFound());

        UUID existing = jdbc.queryForObject("""
                INSERT INTO alerts (tenant_id, title, severity, status, source) VALUES (?, 'old', 'LOW', 'NEW', 'EDR')
                RETURNING id""", UUID.class, tenant);
        JsonNode linked = read(send(post("/api/v1/hunting/hunts/" + id + "/alerts/link"), hunter,
                body("ids", List.of(existing))).andExpect(status().isOk()));
        assertThat(linked).hasSize(2);
        send(delete("/api/v1/hunting/hunts/" + id + "/alerts/" + existing), hunter, null).andExpect(status().isNoContent());
        assertThat(timeline(id)).contains("ALERT_RAISED", "ALERTS_LINKED", "ALERT_UNLINKED");
    }

    @Test
    void anInvestigationIsOpenedWithTheHuntsAlerts() throws Exception {
        String id = id(hunt(hunter, ENCODED));
        String eventId = run(hunter, id).get("events").get(0).get("id").asText();
        send(post("/api/v1/hunting/hunts/" + id + "/alerts"), hunter, body("eventId", eventId, "severity", "HIGH"))
                .andExpect(status().isCreated());

        send(post("/api/v1/hunting/hunts/" + id + "/investigations"), responder, body("priority", "HIGH"))
                .andExpect(status().isForbidden()); // hunts.read only
        JsonNode opened = read(send(post("/api/v1/hunting/hunts/" + id + "/investigations"), manager,
                body("priority", "HIGH")).andExpect(status().isCreated()));

        assertThat(opened.get("reference").asText()).startsWith("INV-");
        JsonNode investigation = read(send(get("/api/v1/investigations/" + opened.get("id").asText()), manager, null));
        assertThat(investigation.get("alertCount").asInt()).isEqualTo(1);
        assertThat(investigation.get("hypothesis").asText()).contains("HNT-");
        assertThat(read(send(get("/api/v1/hunting/hunts/" + id + "/investigations"), responder, null))).hasSize(1);

        String outsiderInvestigation = jdbc.queryForObject("SELECT id::text FROM investigations WHERE tenant_id <> ? LIMIT 1",
                String.class, tenant);
        if (outsiderInvestigation != null) {
            send(post("/api/v1/hunting/hunts/" + id + "/investigations/link"), hunter,
                    body("ids", List.of(outsiderInvestigation))).andExpect(status().isNotFound());
        }
    }

    @Test
    void aHuntIsPromotedToADraftRule() throws Exception {
        String id = id(hunt(hunter, ENCODED + " | count by host.name"));

        send(post("/api/v1/hunting/hunts/" + id + "/promote"), manager, body("severity", "HIGH"))
                .andExpect(status().isForbidden()); // no detections.manage
        JsonNode created = read(send(post("/api/v1/hunting/hunts/" + id + "/promote"), hunter,
                body("severity", "HIGH", "threshold", 2, "windowMinutes", 30)).andExpect(status().isCreated()));

        JsonNode rule = read(send(get("/api/v1/detections/rules/" + created.get("id").asText()), hunter, null));
        assertThat(rule.get("status").asText()).isEqualTo("DRAFT");
        assertThat(rule.get("latest").get("query").asText()).isEqualTo(ENCODED);
        assertThat(rule.get("latest").get("groupBy").toString()).isEqualTo("[\"host.name\"]");
        assertThat(rule.get("latest").get("threshold").asInt()).isEqualTo(2);
        assertThat(rule.get("latest").get("changeNote").asText()).contains("HNT-");
        assertThat(rule.get("techniques").get(0).get("id").asText()).isEqualTo("T1059.001");
        assertThat(read(send(get("/api/v1/hunting/hunts/" + id + "/rules"), responder, null))).hasSize(1);
    }

    @Test
    void aConcludedHuntIsReadOnlyUntilReopened() throws Exception {
        String id = id(hunt(hunter, ENCODED));
        send(post("/api/v1/hunting/hunts/" + id + "/conclude"), hunter, body("outcome", "NO_FINDINGS", "version", version(id)))
                .andExpect(status().isBadRequest());
        JsonNode concluded = read(send(post("/api/v1/hunting/hunts/" + id + "/conclude"), hunter,
                body("outcome", "THREAT_FOUND", "conclusion", "two hosts", "version", version(id))).andExpect(status().isOk()));
        assertThat(concluded.get("status").asText()).isEqualTo("CONCLUDED");

        send(post("/api/v1/hunting/hunts/" + id + "/runs"), hunter, Map.of())
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INVALID_TRANSITION"));
        send(patch("/api/v1/hunting/hunts/" + id), hunter, body("title", "new", "version", version(id)))
                .andExpect(status().isConflict());

        JsonNode reopened = read(send(post("/api/v1/hunting/hunts/" + id + "/reopen"), hunter,
                body("version", version(id), "note", "new lead")).andExpect(status().isOk()));
        assertThat(reopened.get("status").asText()).isEqualTo("ACTIVE");
        assertThat(reopened.get("outcome").isNull()).isTrue();
        assertThat(timeline(id)).contains("CONCLUDED", "REOPENED");
    }

    @Test
    void queryChangesAreValidatedAndJournaled() throws Exception {
        String id = id(hunt(hunter, ENCODED));
        send(patch("/api/v1/hunting/hunts/" + id), hunter, body("query", "event.type = registry", "version", version(id)))
                .andExpect(status().isBadRequest());
        send(patch("/api/v1/hunting/hunts/" + id), hunter,
                body("query", "event.type = dns", "techniqueIds", List.of("T1071.004"), "version", version(id)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.query").value("event.type = dns"));
        assertThat(timeline(id)).contains("QUERY_CHANGED", "TECHNIQUES_CHANGED");
        send(patch("/api/v1/hunting/hunts/" + id), hunter, body("title", "stale", "version", 0))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("CONCURRENT_MODIFICATION"));
    }

    @Test
    void permissionsIsolationAndDashboard() throws Exception {
        String id = id(hunt(hunter, ENCODED));
        run(hunter, id);
        String tier1 = accessToken(newUser(tenant, "TIER1_ANALYST"));
        String auditor = accessToken(newUser(tenant, "AUDITOR"));

        send(get("/api/v1/hunting/hunts"), tier1, null).andExpect(status().isForbidden());
        send(get("/api/v1/hunting/hunts/" + id), auditor, null).andExpect(status().isOk());
        send(post("/api/v1/hunting/hunts"), auditor, body("title", "x", "query", "*")).andExpect(status().isForbidden());
        send(post("/api/v1/hunting/hunts/" + id + "/runs"), responder, Map.of()).andExpect(status().isForbidden());

        String outsider = accessToken(newUser(newTenant(), "THREAT_HUNTER"));
        send(get("/api/v1/hunting/hunts/" + id), outsider, null).andExpect(status().isNotFound());
        send(post("/api/v1/hunting/hunts/" + id + "/runs"), outsider, Map.of()).andExpect(status().isNotFound());
        assertThat(read(send(get("/api/v1/hunting/hunts"), outsider, null)).get("totalElements").asLong()).isZero();

        JsonNode dashboard = read(send(get("/api/v1/hunting/dashboard"), auditor, null).andExpect(status().isOk()));
        assertThat(dashboard.get("hunts").get("active").asLong()).isEqualTo(1);
        assertThat(dashboard.get("runsLast7Days").asLong()).isEqualTo(1);
        assertThat(dashboard.get("runsByDay")).hasSize(7);
        assertThat(dashboard.get("telemetryByDay")).hasSize(14);
        assertThat(dashboard.get("telemetryLast24h").get("PROCESS").asLong()).isEqualTo(3);
        assertThat(dashboard.get("techniques").get(0).get("id").asText()).isEqualTo("T1059.001");
        assertThat(dashboard.get("techniques").get(0).get("activeRules").asLong()).isZero();
        assertThat(dashboard.get("simulated").asBoolean()).isTrue();
    }
}

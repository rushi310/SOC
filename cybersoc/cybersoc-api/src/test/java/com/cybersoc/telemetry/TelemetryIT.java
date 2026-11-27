package com.cybersoc.telemetry;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.support.AbstractIntegrationTest;
import com.cybersoc.telemetry.query.EventMatcher;
import com.cybersoc.telemetry.query.QueryParser;
import com.cybersoc.telemetry.query.TelemetryField;
import com.fasterxml.jackson.databind.JsonNode;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** The telemetry query layer over HTTP against PostgreSQL: validation, search, isolation, RBAC, audit, semantics. */
class TelemetryIT extends AbstractIntegrationTest {

    private UUID tenant;
    private String hunter;
    private String auditor;
    private String tier1;

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        hunter = accessToken(newUser(tenant, "THREAT_HUNTER"));
        auditor = accessToken(newUser(tenant, "AUDITOR"));
        tier1 = accessToken(newUser(tenant, "TIER1_ANALYST"));
    }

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

    /** Inserts one synthetic event; {@code fields} uses column names. */
    UUID event(UUID tenantId, String type, Map<String, Object> fields) {
        Map<String, Object> values = new LinkedHashMap<>(fields);
        StringBuilder columns = new StringBuilder("tenant_id, occurred_at, event_type, sensor");
        StringBuilder marks = new StringBuilder("?, ?, ?, 'SIM-Test'");
        List<Object> args = new java.util.ArrayList<>(List.of(tenantId,
                java.sql.Timestamp.from(Instant.now().minus(1, ChronoUnit.HOURS)), type));
        values.forEach((column, value) -> {
            columns.append(", ").append(column);
            marks.append(column.endsWith("_ip") ? ", ?::inet" : ", ?");
            args.add(value);
        });
        return jdbc.queryForObject("INSERT INTO telemetry_events (" + columns + ") VALUES (" + marks + ") RETURNING id",
                UUID.class, args.toArray());
    }

    static Map<String, Object> search(String query) {
        Map<String, Object> body = new HashMap<>();
        body.put("query", query);
        return body;
    }

    @Test
    void searchIsScopedToTheTenantAuditedAndSimulated() throws Exception {
        event(tenant, "DNS", Map.of("host_name", "fin-ws-042", "dns_query", "cdn-update.example"));
        event(newTenant(), "DNS", Map.of("host_name", "other-tenant", "dns_query", "cdn-update.example"));

        JsonNode result = read(send(post("/api/v1/telemetry/search"), hunter,
                search("dns.query = \"CDN-UPDATE.example\"")).andExpect(status().isOk()));

        assertThat(result.get("matchCount").asLong()).isEqualTo(1);
        assertThat(result.get("simulated").asBoolean()).isTrue();
        assertThat(result.get("events").get(0).get("hostName").asText()).isEqualTo("fin-ws-042");
        assertThat(result.get("events").get(0).get("simulated").asBoolean()).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_logs WHERE action = 'TELEMETRY_SEARCHED' AND tenant_id = ?",
                Long.class, tenant)).isEqualTo(1);

        String foreign = jdbc.queryForObject("SELECT id::text FROM telemetry_events WHERE host_name = 'other-tenant'", String.class);
        send(get("/api/v1/telemetry/events/" + foreign), hunter, null).andExpect(status().isNotFound());
        send(get("/api/v1/telemetry/events/" + result.get("events").get(0).get("id").asText()), auditor, null)
                .andExpect(status().isOk());
    }

    @Test
    void aggregationCountsByGroup() throws Exception {
        for (int i = 0; i < 3; i++) {
            event(tenant, "AUTHENTICATION", Map.of("source_ip", "203.0.113.77", "auth_outcome", "FAILURE", "user_name", "u" + i));
        }
        event(tenant, "AUTHENTICATION", Map.of("source_ip", "10.20.0.5", "auth_outcome", "FAILURE", "user_name", "x"));

        JsonNode result = read(send(post("/api/v1/telemetry/search"), hunter,
                search("auth.outcome = failure | count by source.ip")).andExpect(status().isOk()));

        assertThat(result.get("aggregated").asBoolean()).isTrue();
        assertThat(result.get("matchCount").asLong()).isEqualTo(4);
        assertThat(result.get("groups").get(0).get("keys").get("source.ip").asText()).isEqualTo("203.0.113.77");
        assertThat(result.get("groups").get(0).get("count").asLong()).isEqualTo(3);
    }

    @Test
    void invalidQueriesAndRangesAreRefusedWithAPosition() throws Exception {
        send(post("/api/v1/telemetry/search"), hunter, search("host.nam = x"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_QUERY"));

        JsonNode check = read(send(post("/api/v1/telemetry/validate"), auditor,
                Map.of("query", "event.type = registry")).andExpect(status().isOk()));
        assertThat(check.get("valid").asBoolean()).isFalse();
        assertThat(check.get("errors").get(0).get("position").asInt()).isEqualTo(13);

        JsonNode filterOnly = read(send(post("/api/v1/telemetry/validate"), auditor,
                Map.of("query", "* | count by host.name", "allowAggregation", false)));
        assertThat(filterOnly.get("valid").asBoolean()).isFalse();

        Map<String, Object> tooLong = search("*");
        tooLong.put("from", Instant.now().minus(40, ChronoUnit.DAYS).toString());
        send(post("/api/v1/telemetry/search"), hunter, tooLong)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_TIME_RANGE"));
    }

    @Test
    void permissions() throws Exception {
        send(get("/api/v1/telemetry/fields"), auditor, null).andExpect(status().isOk())
                .andExpect(jsonPath("$[0].name").value("event.type"));
        send(post("/api/v1/telemetry/search"), auditor, search("*")).andExpect(status().isForbidden());
        send(get("/api/v1/telemetry/fields"), tier1, null).andExpect(status().isForbidden());
        send(get("/api/v1/attack/matrix"), tier1, null).andExpect(status().isForbidden());
    }

    @Test
    void attackMatrixListsTacticsInOrderWithSubTechniques() throws Exception {
        JsonNode matrix = read(send(get("/api/v1/attack/matrix"), auditor, null).andExpect(status().isOk()));

        assertThat(matrix).hasSize(14);
        assertThat(matrix.get(0).get("name").asText()).isEqualTo("Reconnaissance");
        assertThat(matrix.get(13).get("name").asText()).isEqualTo("Impact");
        JsonNode execution = matrix.get(3);
        List<String> ids = new java.util.ArrayList<>();
        execution.get("techniques").forEach(t -> ids.add(t.get("id").asText()));
        assertThat(ids).contains("T1059", "T1059.001", "T1053.005");
    }

    /**
     * The SQL compiler and the in-memory matcher (used by rule test cases) must agree. Each event gets a distinct
     * host name; for every query, the hosts PostgreSQL returns must equal the hosts the matcher accepts.
     */
    @Test
    void sqlAndInMemoryMatchingAgree() throws Exception {
        List<Map<String, Object>> events = List.of(
                Map.of("host_name", "h1", "process_name", "PowerShell.exe", "command_line", "powershell -EncodedCommand AA"),
                Map.of("host_name", "h2", "process_name", "pwsh.exe", "command_line", "pwsh -enc 50%_off"),
                Map.of("host_name", "h3", "process_name", "cmd.exe"),
                Map.of("host_name", "h4", "source_ip", "10.20.1.42", "destination_port", 443, "bytes_out", 900_000_000L),
                Map.of("host_name", "h5", "source_ip", "203.0.113.77", "destination_port", 53),
                Map.of("host_name", "h6"));
        Map<String, Map<TelemetryField, Object>> memory = new LinkedHashMap<>();
        for (Map<String, Object> e : events) {
            event(tenant, "PROCESS", e);
            Map<String, Object> byField = new HashMap<>();
            e.forEach((column, value) -> byField.put(java.util.Arrays.stream(TelemetryField.values())
                    .filter(f -> f.column().equals(column)).findFirst().orElseThrow().fieldName(), value));
            byField.put("event.type", "process");
            memory.put((String) e.get("host_name"), EventMatcher.event(byField));
        }
        List<String> queries = List.of(
                "process.name in (powershell.exe, pwsh.exe)",
                "process.command_line contains \"-enc\"",
                "process.command_line contains \"50%_\"",
                "process.command_line contains \"50%x\"",
                "not process.command_line contains enc",
                "process.name != cmd.exe",
                "not process.name = cmd.exe",
                "source.ip cidr 10.0.0.0/8 or destination.port = 53",
                "not source.ip cidr 10.0.0.0/8",
                "source.ip exists and network.bytes_out >= 900000000",
                "process.name startswith P and not (process.name endswith .exe and host.name = h2)",
                "*");
        for (String query : queries) {
            JsonNode result = read(send(post("/api/v1/telemetry/search"), hunter, search(query)).andExpect(status().isOk()));
            Set<String> fromSql = new TreeSet<>();
            result.get("events").forEach(e -> fromSql.add(e.get("hostName").asText()));
            Set<String> fromMemory = new TreeSet<>();
            memory.forEach((host, e) -> {
                if (EventMatcher.matches(QueryParser.parse(query).filter(), e)) {
                    fromMemory.add(host);
                }
            });
            assertThat(fromSql).as(query).isEqualTo(fromMemory);
        }
    }

    @Test
    void onlySimulatedEventsCanBeStored() {
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, simulated)
                VALUES (?, now(), 'DNS', 'real-sensor', FALSE)
                """, tenant)).hasMessageContaining("ck_telemetry_events_simulated");
    }
}

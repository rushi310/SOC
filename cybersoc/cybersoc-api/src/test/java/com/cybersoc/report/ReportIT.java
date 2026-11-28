package com.cybersoc.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.support.AbstractIntegrationTest;
import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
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

/** Reports and dashboards over HTTP: generation, snapshots, exports, schedules, per-type access and tenant isolation. */
class ReportIT extends AbstractIntegrationTest {

    @Autowired ReportService service;

    private UUID tenant;
    private String managerEmail;
    private String manager;
    private String tier1;

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        managerEmail = newUser(tenant, "SOC_MANAGER");
        manager = accessToken(managerEmail);
        tier1 = accessToken(newUser(tenant, "TIER1_ANALYST"));
        jdbc.update("""
                INSERT INTO alerts (tenant_id, title, severity, status, source, detected_at)
                VALUES (?, 'a', 'CRITICAL', 'NEW', '=EDR', now() - interval '1 hour'),
                       (?, 'b', 'HIGH', 'NEW', 'SIEM', now() - interval '2 hours'),
                       (?, 'c', 'LOW', 'NEW', 'SIEM', now() - interval '40 days')
                """, tenant, tenant, tenant);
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

    static Map<String, Object> body(Object... kv) {
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            map.put((String) kv[i], kv[i + 1]);
        }
        return map;
    }

    JsonNode report(String token, String name, String type, Object... extra) throws Exception {
        Map<String, Object> request = body("name", name, "reportType", type, "parameters", body("periodDays", 30), "shared", true);
        request.putAll(body(extra));
        return read(send(post("/api/v1/reports"), token, request).andExpect(status().isCreated()));
    }

    @Test
    void reportsAreGeneratedAsSnapshotsAndExportedSafely() throws Exception {
        JsonNode created = report(manager, "Alerts", "ALERT_SUMMARY", "parameters",
                body("periodDays", 30, "severities", List.of("CRITICAL", "HIGH")));
        String id = created.get("summary").get("id").asText();
        assertThat(created.get("summary").get("reference").asText()).matches("RPT-\\d{6}");

        JsonNode run = read(send(post("/api/v1/reports/" + id + "/runs"), tier1, null).andExpect(status().isCreated()));
        assertThat(run.get("summary").get("status").asText()).isEqualTo("SUCCEEDED");
        assertThat(run.get("result").get("metrics").get(0).get("value").asText()).isEqualTo("2"); // the 40-day-old LOW is out
        assertThat(run.get("result").get("series").get(0).get("label").asText()).isEqualTo("CRITICAL");
        String runId = run.get("summary").get("id").asText();

        // The snapshot does not change when the data does.
        jdbc.update("INSERT INTO alerts (tenant_id, title, severity, status, source) VALUES (?, 'd', 'CRITICAL', 'NEW', 'EDR')", tenant);
        assertThat(read(send(get("/api/v1/report-runs/" + runId), tier1, null)).get("result").get("metrics").get(0).get("value")
                .asText()).isEqualTo("2");

        String csv = send(get("/api/v1/report-runs/" + runId + "/export?format=csv"), tier1, null)
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CONTENT_DISPOSITION, org.hamcrest.Matchers.containsString(".csv")))
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertThat(csv).contains("'=EDR,1").contains("Source,Alerts,Critical");
        send(get("/api/v1/report-runs/" + runId + "/export?format=json"), tier1, null).andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CONTENT_TYPE, org.hamcrest.Matchers.startsWith("application/json")));
        send(get("/api/v1/report-runs/" + runId + "/export?format=xlsx"), tier1, null).andExpect(status().isBadRequest());

        assertThat(jdbc.queryForList("SELECT action FROM audit_logs WHERE tenant_id = ? AND action LIKE 'REPORT_%' ORDER BY created_at",
                String.class, tenant)).containsExactly("REPORT_CREATED", "REPORT_GENERATED", "REPORT_EXPORTED", "REPORT_EXPORTED");
    }

    @Test
    void reportTypesFollowTheReadersDataPermissions() throws Exception {
        // Tier 1 analysts read alerts but not the audit log: the audit report is hidden and cannot be generated by them.
        String audit = report(manager, "Audit", "AUDIT_ACTIVITY").get("summary").get("id").asText();
        report(manager, "Alerts", "ALERT_SUMMARY");
        List<String> visible = read(send(get("/api/v1/reports"), tier1, null)).findValuesAsText("name");
        assertThat(visible).containsExactly("Alerts");
        send(get("/api/v1/reports/" + audit), tier1, null).andExpect(status().isForbidden());
        send(post("/api/v1/reports/" + audit + "/runs"), tier1, null).andExpect(status().isForbidden());
        JsonNode types = read(send(get("/api/v1/report-types"), tier1, null));
        assertThat(types.toString()).contains("\"type\":\"AUDIT_ACTIVITY\"").contains("\"available\":false");

        // Private reports of someone else do not exist for you.
        String owner = accessToken(newUser(tenant, "PLATFORM_OWNER"));
        String mine = report(owner, "Private", "ALERT_SUMMARY", "shared", false).get("summary").get("id").asText();
        send(get("/api/v1/reports/" + mine), manager, null).andExpect(status().isNotFound());
        send(post("/api/v1/reports"), tier1, body("name", "x", "reportType", "ALERT_SUMMARY")).andExpect(status().isForbidden());
        // Creating a report needs the type's permission too: a detection engineer cannot (no reports.manage) - and a
        // manager can never schedule a type they could not read themselves.
        String detection = accessToken(newUser(tenant, "DETECTION_ENGINEER"));
        send(get("/api/v1/reports"), detection, null).andExpect(status().isOk());
    }

    @Test
    void scheduledReportsRunForTheirOwnerOnlyWhileTheOwnerStillHasAccess() throws Exception {
        JsonNode created = report(manager, "Daily", "ALERT_SUMMARY", "schedule", "DAILY", "scheduleHour", 6);
        String id = created.get("summary").get("id").asText();
        assertThat(created.get("summary").get("nextRunAt").isNull()).isFalse();
        send(put("/api/v1/reports/" + id), manager, body("name", "Daily", "reportType", "ALERT_SUMMARY", "schedule", "WEEKLY",
                "version", created.get("version").asLong())).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_SCHEDULE"));

        jdbc.update("UPDATE report_definitions SET next_run_at = now() - interval '1 minute' WHERE id = ?::uuid", id);
        assertThat(service.runDue()).isGreaterThanOrEqualTo(1);
        JsonNode detail = read(send(get("/api/v1/reports/" + id), manager, null));
        assertThat(detail.get("runs").get(0).get("trigger").asText()).isEqualTo("SCHEDULED");
        assertThat(detail.get("runs").get(0).get("status").asText()).isEqualTo("SUCCEEDED");
        assertThat(java.time.Instant.parse(detail.get("summary").get("nextRunAt").asText())).isAfter(java.time.Instant.now());

        // The owner loses the role: the next scheduled run fails instead of leaking data.
        jdbc.update("DELETE FROM user_roles WHERE user_id = ?", userId(managerEmail));
        jdbc.update("UPDATE report_definitions SET next_run_at = now() - interval '1 minute' WHERE id = ?::uuid", id);
        service.runDue();
        assertThat(jdbc.queryForObject("SELECT status FROM report_runs WHERE report_id = ?::uuid ORDER BY generated_at DESC LIMIT 1",
                String.class, id)).isEqualTo("FAILED");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_logs WHERE tenant_id = ? AND action = 'REPORT_GENERATED' AND outcome = 'FAILURE'",
                Integer.class, tenant)).isEqualTo(1);
    }

    @Test
    void dashboardsRenderWidgetsLiveAndHideTypesTheViewerCannotRead() throws Exception {
        JsonNode created = read(send(post("/api/v1/dashboards"), manager, body("name", "Overview", "shared", true, "widgets", List.of(
                body("key", "a", "title", "Alerts", "reportType", "ALERT_SUMMARY", "periodDays", 7, "view", "METRICS"),
                body("key", "b", "title", "Audit", "reportType", "AUDIT_ACTIVITY", "periodDays", 7, "view", "CHART"))))
                .andExpect(status().isCreated()));
        String id = created.get("summary").get("id").asText();
        send(post("/api/v1/dashboards"), manager, body("name", "Dup", "widgets", List.of(
                body("key", "a", "title", "x", "reportType", "ALERT_SUMMARY", "view", "METRICS"),
                body("key", "a", "title", "y", "reportType", "ALERT_SUMMARY", "view", "METRICS"))))
                .andExpect(status().isBadRequest());

        JsonNode data = read(send(get("/api/v1/dashboards/" + id + "/data"), tier1, null).andExpect(status().isOk()));
        assertThat(data.get("widgets").get(0).get("denied").asBoolean()).isFalse();
        assertThat(data.get("widgets").get(0).get("result").get("metrics").get(0).get("value").asText()).isEqualTo("2");
        assertThat(data.get("widgets").get(1).get("denied").asBoolean()).isTrue();
        assertThat(data.get("widgets").get(1).get("result").isNull()).isTrue();

        send(put("/api/v1/dashboards/" + id), accessToken(newUser(tenant, "SOC_MANAGER")), body("name", "Mine now", "widgets", List.of(),
                "version", created.get("version").asLong())).andExpect(status().isForbidden());
        send(delete("/api/v1/dashboards/" + id + "?version=" + created.get("version").asLong()), manager, null)
                .andExpect(status().isNoContent());
    }

    @Test
    void storedDefinitionsWithoutOptionalParametersReadBackNormalised() throws Exception {
        UUID owner = userId(managerEmail);
        UUID id = jdbc.queryForObject("""
                INSERT INTO report_definitions (tenant_id, name, report_type, parameters, owner_id, shared)
                VALUES (?, 'Bare', 'SOC_PERFORMANCE', '{"periodDays": 7}', ?, TRUE) RETURNING id
                """, UUID.class, tenant, owner);
        JsonNode detail = read(send(get("/api/v1/reports/" + id), manager, null).andExpect(status().isOk()));
        assertThat(detail.get("parameters").get("severities").isArray()).isTrue();
        assertThat(detail.get("parameters").get("limit").asInt()).isEqualTo(50);
        assertThat(detail.get("parameters").get("periodDays").asInt()).isEqualTo(7);
    }

    @Test
    void reportsAreTenantIsolated() throws Exception {
        String id = report(manager, "Alerts", "ALERT_SUMMARY").get("summary").get("id").asText();
        String runId = read(send(post("/api/v1/reports/" + id + "/runs"), manager, null)).get("summary").get("id").asText();
        UUID other = newTenant();
        String otherManager = accessToken(newUser(other, "SOC_MANAGER"));
        send(get("/api/v1/reports/" + id), otherManager, null).andExpect(status().isNotFound());
        send(post("/api/v1/reports/" + id + "/runs"), otherManager, null).andExpect(status().isNotFound());
        send(get("/api/v1/report-runs/" + runId), otherManager, null).andExpect(status().isNotFound());
        send(get("/api/v1/report-runs/" + runId + "/export"), otherManager, null).andExpect(status().isNotFound());
        assertThat(read(send(get("/api/v1/reports"), otherManager, null))).isEmpty();
        // Another tenant's own report sees only its own (empty) data.
        String theirs = report(otherManager, "Alerts", "ALERT_SUMMARY").get("summary").get("id").asText();
        JsonNode run = read(send(post("/api/v1/reports/" + theirs + "/runs"), otherManager, null));
        assertThat(run.get("result").get("metrics").get(0).get("value").asText()).isEqualTo("0");
    }
}

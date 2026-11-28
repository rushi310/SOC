package com.cybersoc.accesscontrol;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.cybersoc.support.AbstractIntegrationTest;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

/**
 * Cross-feature guard for Batch 7: every record of tenant A is invisible to an all-powerful user of tenant B (404, never
 * 403 or the data), and B's lists never contain A's rows.
 */
class TenantIsolationIT extends AbstractIntegrationTest {

    private JsonNode call(String method, String path, String token, Object body) throws Exception {
        var request = method.equals("GET") ? get(path) : post(path);
        request.header(HttpHeaders.AUTHORIZATION, bearer(token));
        if (body != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body));
        }
        String content = mvc.perform(request).andReturn().getResponse().getContentAsString();
        return content.isEmpty() ? null : json.readTree(content);
    }

    private int status(String method, String path, String token) throws Exception {
        var request = method.equals("GET") ? get(path) : post(path).contentType(MediaType.APPLICATION_JSON).content("{}");
        return mvc.perform(request.header(HttpHeaders.AUTHORIZATION, bearer(token))).andReturn().getResponse().getStatus();
    }

    @Test
    void recordsOfOneTenantDoNotExistForAnother() throws Exception {
        UUID tenantA = newTenant();
        String a = accessToken(newUser(tenantA, "PLATFORM_OWNER"));
        String b = accessToken(newUser(newTenant(), "PLATFORM_OWNER"));

        String asset = call("POST", "/api/v1/assets", a, Map.of("hostname", "iso-srv", "assetType", "SERVER", "criticality", "HIGH",
                "ipAddress", "10.66.0.1")).get("summary").get("id").asText();
        String vuln = call("POST", "/api/v1/vulnerabilities", a, Map.of("externalId", "SYN-2026-9001", "title", "Iso",
                "cvssScore", 7.5, "affectedTypes", List.of("SERVER"))).get("id").asText();
        String exposure = call("POST", "/api/v1/exposures", a, Map.of("assetId", asset, "kind", "VULNERABILITY",
                "vulnerabilityId", vuln)).get("summary").get("id").asText();
        String run = call("POST", "/api/v1/asset-discovery/runs", a, Map.of("source", "SIM_NETWORK_SCAN", "scope", "10.66.0.0/24"))
                .get("summary").get("id").asText();
        String report = call("POST", "/api/v1/reports", a, Map.of("name", "Iso", "reportType", "ASSET_INVENTORY"))
                .get("summary").get("id").asText();
        String reportRun = call("POST", "/api/v1/reports/" + report + "/runs", a, null).get("summary").get("id").asText();
        String dashboard = call("POST", "/api/v1/dashboards", a, Map.of("name", "Iso", "widgets", List.of()))
                .get("summary").get("id").asText();
        String role = call("POST", "/api/v1/admin/roles", a, Map.of("name", "Iso role", "permissions", List.of("assets.read")))
                .get("id").asText();
        String user = jdbc.queryForObject("SELECT id::text FROM users WHERE tenant_id = ? LIMIT 1", String.class, tenantA);

        Map<String, String> paths = new LinkedHashMap<>();
        paths.put("/api/v1/assets/" + asset, "GET");
        paths.put("/api/v1/assets/" + asset + "/history", "GET");
        paths.put("/api/v1/assets/" + asset + "/relations", "GET");
        paths.put("/api/v1/exposures/assets/" + asset + "/risk", "GET");
        paths.put("/api/v1/vulnerabilities/" + vuln, "GET");
        paths.put("/api/v1/exposures/" + exposure, "GET");
        paths.put("/api/v1/exposures/" + exposure + "/history", "GET");
        paths.put("/api/v1/asset-discovery/runs/" + run, "GET");
        paths.put("/api/v1/reports/" + report, "GET");
        paths.put("/api/v1/reports/" + report + "/runs", "POST");
        paths.put("/api/v1/report-runs/" + reportRun, "GET");
        paths.put("/api/v1/report-runs/" + reportRun + "/export", "GET");
        paths.put("/api/v1/dashboards/" + dashboard, "GET");
        paths.put("/api/v1/dashboards/" + dashboard + "/data", "GET");
        paths.put("/api/v1/admin/roles/" + role, "GET");
        paths.put("/api/v1/admin/users/" + user, "GET");
        for (Map.Entry<String, String> e : paths.entrySet()) {
            assertThat(status(e.getValue(), e.getKey(), b)).as(e.getValue() + " " + e.getKey()).isEqualTo(404);
            assertThat(status(e.getValue(), e.getKey(), a)).as("owner: " + e.getKey()).isBetween(200, 201);
        }
        for (String list : List.of("/api/v1/assets?status=ALL", "/api/v1/exposures?status=OPEN")) {
            assertThat(call("GET", list, b, null).get("totalElements").asLong()).as(list).isZero();
        }
        for (String list : List.of("/api/v1/vulnerabilities", "/api/v1/asset-discovery/runs", "/api/v1/reports", "/api/v1/dashboards",
                "/api/v1/exposure-scans")) {
            assertThat(call("GET", list, b, null).size()).as(list).isZero();
        }
        assertThat(call("GET", "/api/v1/admin/roles", b, null).findValuesAsText("name")).doesNotContain("Iso role");
    }
}

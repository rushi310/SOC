package com.cybersoc.dashboard;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.support.AbstractIntegrationTest;
import com.fasterxml.jackson.databind.JsonNode;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;

/**
 * Dashboard endpoints against a tenant with a known, hand-built data set.
 * A second tenant gets "noise" data that must never show up (tenant isolation).
 */
class DashboardIT extends AbstractIntegrationTest {

    private UUID tenant;
    private String token;
    private String analystEmail;

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        analystEmail = newUser(tenant, "TIER1_ANALYST");
        token = accessToken(analystEmail);
        UUID analyst = userId(analystEmail);
        UUID integration = jdbc.queryForObject("""
                INSERT INTO integrations (tenant_id, name, category, connector_type, vendor, status)
                VALUES (?, 'Test EDR', 'EDR', 'SIM_EDR', 'Simulated', 'HEALTHY') RETURNING id
                """, UUID.class, tenant);

        // Last 24h: 3 alerts (1 critical, 2 open assigned to the analyst). Detected 5 min after occurring.
        alert(tenant, "CRITICAL", "NEW", "2 hours", integration, analyst);
        alert(tenant, "HIGH", "IN_PROGRESS", "3 hours", integration, analyst);
        alert(tenant, "LOW", "NEW", "4 hours", integration, null);
        // Previous 24h: 2 alerts, both critical.
        alert(tenant, "CRITICAL", "NEW", "30 hours", integration, null);
        alert(tenant, "CRITICAL", "NEW", "40 hours", integration, null);

        // Incidents: one open (assigned), one resolved in 60 min within SLA, one resolved in 180 min breaching SLA.
        jdbc.update("""
                INSERT INTO incidents (tenant_id, title, severity, status, assignee_id, created_at)
                VALUES (?, 'Open incident', 'HIGH', 'INVESTIGATING', ?, now() - interval '1 hour')
                """, tenant, analyst);
        // Closed incidents carry closed_at and a resolution summary (required since V4).
        jdbc.update("""
                INSERT INTO incidents (tenant_id, title, severity, status, sla_due_at, resolved_at, created_at,
                                       closed_at, resolution_summary)
                VALUES (?, 'Fast', 'MEDIUM', 'CLOSED', now() - interval '2 days',
                        now() - interval '3 days', now() - interval '3 days 1 hour', now() - interval '3 days', 'fixed')
                """, tenant);
        jdbc.update("""
                INSERT INTO incidents (tenant_id, title, severity, status, sla_due_at, resolved_at, created_at,
                                       closed_at, resolution_summary)
                VALUES (?, 'Slow', 'CRITICAL', 'CLOSED', now() - interval '4 days 2 hours',
                        now() - interval '4 days', now() - interval '4 days 3 hours', now() - interval '4 days', 'fixed')
                """, tenant);

        jdbc.update("""
                INSERT INTO assets (tenant_id, hostname, asset_type, status, retired_at)
                VALUES (?, 'ws-1', 'ENDPOINT', 'ACTIVE', NULL), (?, 'ws-2', 'ENDPOINT', 'ACTIVE', NULL),
                       (?, 'old', 'SERVER', 'RETIRED', now())
                """, tenant, tenant, tenant);

        // Noise in another tenant: must never be counted.
        UUID other = newTenant();
        for (int i = 0; i < 5; i++) {
            alert(other, "CRITICAL", "NEW", "1 hour", null, null);
        }
        jdbc.update("INSERT INTO incidents (tenant_id, title, severity) VALUES (?, 'other', 'HIGH')", other);
    }

    @Test
    void summaryComputesKpisForTheCallersTenantOnly() throws Exception {
        JsonNode summary = getJson("/api/v1/dashboard/summary");

        assertThat(summary.at("/totalAlerts/value").asLong()).isEqualTo(3);
        assertThat(summary.at("/totalAlerts/previous").asLong()).isEqualTo(2);
        assertThat(summary.at("/totalAlerts/changePercent").asDouble()).isEqualTo(50.0);
        assertThat(summary.at("/criticalAlerts/value").asLong()).isEqualTo(1);
        assertThat(summary.at("/criticalAlerts/changePercent").asDouble()).isEqualTo(-50.0);
        assertThat(summary.get("openIncidents").asLong()).isEqualTo(1);
        assertThat(summary.get("incidentsOpenedLast24h").asLong()).isEqualTo(1);
        assertThat(summary.get("monitoredAssets").asLong()).isEqualTo(2);
        assertThat(summary.get("mttdMinutes").asDouble()).isEqualTo(5.0);
        assertThat(summary.get("mttrMinutes").asDouble()).isEqualTo(120.0);   // (60 + 180) / 2
        assertThat(summary.get("slaCompliancePercent").asDouble()).isEqualTo(50.0);
    }

    @Test
    void trendIsZeroFilledOneRowPerUtcDayEndingToday() throws Exception {
        JsonNode trend = getJson("/api/v1/dashboard/alert-trend?days=7");

        assertThat(trend.size()).isEqualTo(7);
        assertThat(trend.get(6).get("date").asText())
                .isEqualTo(LocalDate.ofInstant(Instant.now(), ZoneOffset.UTC).toString());
        long total = 0;
        for (JsonNode day : trend) {
            total += day.get("total").asLong();
        }
        assertThat(total).isEqualTo(5);
    }

    @Test
    void severityDistributionAlwaysHasFourOrderedRows() throws Exception {
        JsonNode rows = getJson("/api/v1/dashboard/severity-distribution?hours=24");

        assertThat(rows.size()).isEqualTo(4);
        assertThat(rows.get(0).get("severity").asText()).isEqualTo("CRITICAL");
        assertThat(rows.get(0).get("count").asLong()).isEqualTo(1);
        assertThat(rows.get(1).get("count").asLong()).isEqualTo(1);
        assertThat(rows.get(2).get("severity").asText()).isEqualTo("MEDIUM");
        assertThat(rows.get(2).get("count").asLong()).isZero();
        assertThat(rows.get(3).get("count").asLong()).isEqualTo(1);
    }

    @Test
    void workloadCountsOpenItemsPerAssignableAnalyst() throws Exception {
        JsonNode rows = getJson("/api/v1/dashboard/analyst-workload");

        assertThat(rows.size()).isEqualTo(1);
        assertThat(rows.get(0).get("openAlerts").asLong()).isEqualTo(2);
        assertThat(rows.get(0).get("openIncidents").asLong()).isEqualTo(1);
    }

    @Test
    void integrationHealthReportsSimulatedConnectorsWithRecentAlertCounts() throws Exception {
        JsonNode rows = getJson("/api/v1/dashboard/integration-health");

        assertThat(rows.size()).isEqualTo(1);
        assertThat(rows.get(0).get("simulated").asBoolean()).isTrue();
        assertThat(rows.get(0).get("alertsLast24h").asLong()).isEqualTo(3);
    }

    @Test
    void recentIncidentsAreNewestFirstWithReferences() throws Exception {
        JsonNode rows = getJson("/api/v1/dashboard/recent-incidents?limit=5");

        assertThat(rows.size()).isEqualTo(3);
        assertThat(rows.get(0).get("title").asText()).isEqualTo("Open incident");
        assertThat(rows.get(0).get("reference").asText()).startsWith("INC-");
        assertThat(rows.get(0).get("assigneeName").asText()).contains(analystEmail);
    }

    @Test
    void liveAlertsSupportsASinceCursorForPolling() throws Exception {
        JsonNode latest = getJson("/api/v1/dashboard/live-alerts?limit=10");
        assertThat(latest.size()).isEqualTo(5);
        assertThat(latest.get(0).get("severity").asText()).isEqualTo("CRITICAL");
        assertThat(latest.get(0).get("sourceIp").asText()).doesNotContain("/");

        String cursor = latest.get(0).get("detectedAt").asText();
        assertThat(getJson("/api/v1/dashboard/live-alerts?since=" + cursor).size()).isZero();

        alert(tenant, "MEDIUM", "NEW", "0 seconds", null, null);
        JsonNode fresh = getJson("/api/v1/dashboard/live-alerts?since=" + cursor);
        assertThat(fresh.size()).isEqualTo(1);
        assertThat(fresh.get(0).get("severity").asText()).isEqualTo("MEDIUM");
    }

    @Test
    void outOfRangeParametersAreRejected() throws Exception {
        mvc.perform(get("/api/v1/dashboard/alert-trend?days=31").header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"));
        mvc.perform(get("/api/v1/dashboard/live-alerts?limit=500").header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void dashboardRequiresAuthentication() throws Exception {
        mvc.perform(get("/api/v1/dashboard/summary"))
                .andExpect(status().isUnauthorized());
    }

    // ------------------------------------------------------------------------------------------

    private JsonNode getJson(String path) throws Exception {
        String body = mvc.perform(get(path).header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return json.readTree(body);
    }

    private void alert(UUID tenantId, String severity, String status, String age, UUID integrationId, UUID assignee) {
        jdbc.update("""
                INSERT INTO alerts (tenant_id, title, severity, status, source, integration_id, assignee_id,
                                    source_ip, destination_ip, occurred_at, detected_at)
                VALUES (?, 'Test alert', ?, ?, 'EDR', ?, ?, '192.168.1.10', '10.0.0.5',
                        now() - CAST(? AS interval) - interval '5 minutes', now() - CAST(? AS interval))
                """, tenantId, severity, status, integrationId, assignee, age, age);
    }
}

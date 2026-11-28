package com.cybersoc.exposure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.support.AbstractIntegrationTest;
import com.fasterxml.jackson.databind.JsonNode;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Exposure management over HTTP against PostgreSQL: catalogue, workflow, risk, scans, RBAC and tenant isolation. */
class ExposureIT extends AbstractIntegrationTest {

    @Autowired ExposureService service;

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

    String asset(String hostname, String type, String criticality, boolean internet) throws Exception {
        return read(send(post("/api/v1/assets"), manager, body("hostname", hostname, "assetType", type, "criticality",
                criticality, "internetFacing", internet, "dataClassification", "RESTRICTED"))
                .andExpect(status().isCreated())).get("summary").get("id").asText();
    }

    String vulnerability(String id, double cvss, boolean exploited, List<String> types) throws Exception {
        return read(send(post("/api/v1/vulnerabilities"), manager, body("externalId", id, "title", "Vuln " + id,
                "cvssScore", cvss, "knownExploited", exploited, "affectedTypes", types)).andExpect(status().isCreated()))
                .get("id").asText();
    }

    JsonNode exposure(String assetId, String vulnId) throws Exception {
        return read(send(post("/api/v1/exposures"), manager, body("assetId", assetId, "kind", "VULNERABILITY",
                "vulnerabilityId", vulnId)).andExpect(status().isCreated()));
    }

    int assetRisk(String assetId) {
        return jdbc.queryForObject("SELECT risk_score FROM assets WHERE id = ?::uuid", Integer.class, assetId);
    }

    @Test
    void catalogueEntriesTakeTheirSeverityFromCvss() throws Exception {
        JsonNode v = read(send(post("/api/v1/vulnerabilities"), manager, body("externalId", "syn-2026-1001", "title", "RCE",
                "cvssScore", 9.8, "affectedTypes", List.of("server"))).andExpect(status().isCreated()));
        assertThat(v.get("externalId").asText()).isEqualTo("SYN-2026-1001");
        assertThat(v.get("severity").asText()).isEqualTo("CRITICAL");
        send(post("/api/v1/vulnerabilities"), manager, body("externalId", "SYN-2026-1001", "title", "again", "severity", "LOW"))
                .andExpect(status().isConflict());
        send(post("/api/v1/vulnerabilities"), manager, body("externalId", "SYN-2026-1002", "title", "x", "cvssScore", 5.0,
                "severity", "HIGH")).andExpect(status().isBadRequest());
        send(post("/api/v1/vulnerabilities"), manager, body("externalId", "BAD-1", "title", "x", "severity", "LOW"))
                .andExpect(status().isBadRequest());
        send(post("/api/v1/vulnerabilities"), tier1, body("externalId", "SYN-2026-1003", "title", "x", "severity", "LOW"))
                .andExpect(status().isForbidden());
        send(get("/api/v1/vulnerabilities?q=rce"), tier1, null).andExpect(jsonPath("$.length()").value(1));
    }

    @Test
    void exposuresAreScoredAndMoveThroughTheRemediationWorkflow() throws Exception {
        String assetId = asset("web-01", "SERVER", "CRITICAL", true);
        String vulnId = vulnerability("SYN-2026-2001", 7.8, false, List.of("SERVER"));
        JsonNode created = exposure(assetId, vulnId);
        String id = created.get("summary").get("id").asText();
        // (78 + 10 internet) × 1.0 + 5 restricted = 93; due in 30 days (HIGH).
        assertThat(created.get("summary").get("riskScore").asInt()).isEqualTo(93);
        assertThat(created.get("riskFactors").size()).isGreaterThan(2);
        assertThat(Duration.between(Instant.parse(created.get("summary").get("firstSeenAt").asText()),
                Instant.parse(created.get("summary").get("dueAt").asText())).toDays()).isEqualTo(30);
        assertThat(assetRisk(assetId)).isEqualTo(93);

        send(post("/api/v1/exposures"), manager, body("assetId", assetId, "kind", "VULNERABILITY", "vulnerabilityId", vulnId))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("EXPOSURE_EXISTS"));

        // Lower the asset's criticality: the exposure and the asset are rescored at once.
        JsonNode assetDetail = read(send(get("/api/v1/assets/" + assetId), manager, null));
        send(put("/api/v1/assets/" + assetId), manager, body("hostname", "web-01", "assetType", "SERVER", "criticality", "LOW",
                "internetFacing", true, "dataClassification", "RESTRICTED", "version", assetDetail.get("version").asLong()))
                .andExpect(status().isOk());
        assertThat(read(send(get("/api/v1/exposures/" + id), manager, null)).get("summary").get("riskScore").asInt())
                .isEqualTo(49); // 88 × 0.5 = 44 + 5

        String responderEmail = newUser(tenant, "TIER2_RESPONDER");
        UUID responder = userId(responderEmail);
        long version = created.get("version").asLong();
        JsonNode started = read(send(post("/api/v1/exposures/" + id + "/start-remediation"), manager,
                body("version", version, "assigneeId", responder.toString())).andExpect(status().isOk()));
        assertThat(started.get("summary").get("status").asText()).isEqualTo("IN_REMEDIATION");
        assertThat(started.get("summary").get("assigneeId").asText()).isEqualTo(responder.toString());
        send(post("/api/v1/exposures/" + id + "/assign"), manager, body("version", started.get("version").asLong(),
                "assigneeId", userId(newUser(tenant, "TIER1_ANALYST")).toString()))
                .andExpect(status().isUnprocessableEntity());

        String tier2 = accessToken(responderEmail);
        JsonNode remediated = read(send(post("/api/v1/exposures/" + id + "/remediate"), tier2,
                body("version", started.get("version").asLong(), "note", "Patched")).andExpect(status().isOk()));
        assertThat(remediated.get("summary").get("status").asText()).isEqualTo("REMEDIATED");
        assertThat(remediated.get("allowedActions").toString()).contains("REOPEN").doesNotContain("REMEDIATE\"");
        assertThat(assetRisk(assetId)).isZero();
        send(post("/api/v1/exposures/" + id + "/remediate"), tier2, body("version", remediated.get("version").asLong(),
                "note", "again")).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INVALID_TRANSITION"));

        JsonNode reopened = read(send(post("/api/v1/exposures/" + id + "/reopen"), tier2,
                body("version", remediated.get("version").asLong(), "note", "Regression")).andExpect(status().isOk()));
        send(post("/api/v1/exposures/" + id + "/comments"), tier2, body("text", "Vendor contacted")).andExpect(status().isCreated());

        List<String> history = new ArrayList<>();
        read(send(get("/api/v1/exposures/" + id + "/history"), tier1, null)).forEach(e -> history.add(e.get("type").asText()));
        assertThat(history).startsWith("COMMENT").endsWith("CREATED").containsExactlyInAnyOrder("COMMENT", "STATUS_CHANGED",
                "STATUS_CHANGED", "STATUS_CHANGED", "ASSIGNED", "CREATED");
        assertThat(reopened.get("summary").get("status").asText()).isEqualTo("OPEN");
        assertThat(jdbc.queryForList("SELECT action FROM audit_logs WHERE target_type = 'exposure' AND target_id = ? ORDER BY created_at",
                String.class, id)).containsExactly("EXPOSURE_CREATED", "EXPOSURE_STATUS_CHANGED", "EXPOSURE_STATUS_CHANGED",
                "EXPOSURE_STATUS_CHANGED");

        // Read-only users see no actions and cannot change anything.
        assertThat(read(send(get("/api/v1/exposures/" + id), tier1, null)).get("allowedActions")).isEmpty();
        send(post("/api/v1/exposures/" + id + "/remediate"), tier1, body("version", 1, "note", "x")).andExpect(status().isForbidden());
    }

    @Test
    void riskAcceptancesAreBoundedExcludedFromAssetRiskAndExpire() throws Exception {
        String assetId = asset("vpn-01", "NETWORK", "HIGH", true);
        String vulnId = vulnerability("SYN-2026-3001", 9.1, true, List.of("NETWORK"));
        JsonNode created = exposure(assetId, vulnId);
        String id = created.get("summary").get("id").asText();
        long version = created.get("version").asLong();
        send(post("/api/v1/exposures/" + id + "/accept-risk"), manager, body("version", version, "reason", "Compensating control",
                "until", Instant.now().plus(Duration.ofDays(120)).toString()))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_ACCEPTANCE"));
        JsonNode accepted = read(send(post("/api/v1/exposures/" + id + "/accept-risk"), manager, body("version", version,
                "reason", "Compensating control", "until", Instant.now().plus(Duration.ofDays(10)).toString()))
                .andExpect(status().isOk()));
        assertThat(accepted.get("acceptanceReason").asText()).isEqualTo("Compensating control");
        assertThat(assetRisk(assetId)).isZero();
        assertThat(read(send(get("/api/v1/exposures/assets/" + assetId + "/risk"), tier1, null)).get("liveExposures")).hasSize(1);

        jdbc.update("UPDATE exposures SET accepted_until = now() - interval '1 minute' WHERE id = ?::uuid", id);
        assertThat(service.expireAcceptances()).isGreaterThanOrEqualTo(1);
        JsonNode expired = read(send(get("/api/v1/exposures/" + id), manager, null));
        assertThat(expired.get("summary").get("status").asText()).isEqualTo("OPEN");
        assertThat(assetRisk(assetId)).isEqualTo(100);
        assertThat(read(send(get("/api/v1/exposures/" + id + "/history"), manager, null)).get(0).get("type").asText())
                .isEqualTo("ACCEPTANCE_EXPIRED");
    }

    @Test
    void simulatedScansAreDeterministicAndRespectRemediation() throws Exception {
        String vulnId = vulnerability("SYN-2026-4001", 6.5, false, List.of("ENDPOINT"));
        List<String> assets = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            assets.add(asset("scan-ws-" + i, "ENDPOINT", "MEDIUM", false));
        }
        JsonNode first = read(send(post("/api/v1/exposure-scans"), manager, null).andExpect(status().isCreated()));
        assertThat(first.get("simulated").asBoolean()).isTrue();
        assertThat(first.get("assetsScanned").asInt()).isEqualTo(40);
        int found = first.get("newFindings").asInt();
        long expected = assets.stream().filter(a -> true).count();
        int javaCount = 0;
        for (int i = 0; i < 40; i++) {
            javaCount += SimulatedScanner.finds("scan-ws-" + i, "ENDPOINT", "SYN-2026-4001", List.of("ENDPOINT")) ? 1 : 0;
        }
        assertThat(found).isEqualTo(javaCount).isLessThan((int) expected);
        // The SQL form used by the demo seed agrees with the Java scanner.
        for (int i = 0; i < 40; i++) {
            Integer sql = jdbc.queryForObject("SELECT ('x' || substr(md5(? || '|' || ?), 1, 4))::bit(16)::int % 100",
                    Integer.class, "scan-ws-" + i, "SYN-2026-4001");
            assertThat(sql).isEqualTo(SimulatedScanner.bucket("scan-ws-" + i, "SYN-2026-4001"));
        }

        JsonNode again = read(send(post("/api/v1/exposure-scans"), manager, null));
        assertThat(again.get("newFindings").asInt()).isZero();
        assertThat(again.get("seenAgain").asInt()).isEqualTo(found);

        if (found > 0) {
            JsonNode one = read(send(get("/api/v1/exposures?vulnerabilityId=" + vulnId), manager, null)).get("content").get(0);
            JsonNode detail = read(send(get("/api/v1/exposures/" + one.get("id").asText()), manager, null));
            send(post("/api/v1/exposures/" + one.get("id").asText() + "/remediate"), manager,
                    body("version", detail.get("version").asLong(), "note", "Patched")).andExpect(status().isOk());
            JsonNode third = read(send(post("/api/v1/exposure-scans"), manager, null));
            assertThat(third.get("newFindings").asInt()).isZero();
            assertThat(third.get("seenAgain").asInt()).isEqualTo(found - 1);
        }
        JsonNode dashboard = read(send(get("/api/v1/exposures/dashboard"), tier1, null).andExpect(status().isOk()));
        assertThat(dashboard.get("trend")).hasSize(8);
        assertThat(dashboard.get("recentScans").size()).isGreaterThanOrEqualTo(2);
        assertThatThrownBy(() -> jdbc.update("INSERT INTO exposure_scans (tenant_id, simulated, started_by) VALUES (?, FALSE, ?)",
                tenant, userId(managerEmail))).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void searchFiltersAndTenantIsolation() throws Exception {
        String assetId = asset("db-01", "SERVER", "HIGH", false);
        JsonNode misconfig = read(send(post("/api/v1/exposures"), manager, body("assetId", assetId, "kind", "EXPOSED_SERVICE",
                "title", "Database port open", "severity", "HIGH", "port", 5432)).andExpect(status().isCreated()));
        send(post("/api/v1/exposures"), manager, body("assetId", assetId, "kind", "EXPOSED_SERVICE", "title", "No port",
                "severity", "LOW")).andExpect(status().isBadRequest());
        String id = misconfig.get("summary").get("id").asText();
        jdbc.update("UPDATE exposures SET due_at = now() - interval '1 day' WHERE id = ?::uuid", id);

        assertThat(read(send(get("/api/v1/exposures?overdue=true"), tier1, null)).get("totalElements").asInt()).isEqualTo(1);
        assertThat(read(send(get("/api/v1/exposures?q=database&severity=HIGH&status=OPEN"), tier1, null)).get("totalElements")
                .asInt()).isEqualTo(1);
        assertThat(read(send(get("/api/v1/exposures?assignee=me"), tier1, null)).get("totalElements").asInt()).isZero();
        send(get("/api/v1/exposures?sort=nope"), tier1, null).andExpect(status().isBadRequest());

        UUID other = newTenant();
        String otherManager = accessToken(newUser(other, "SOC_MANAGER"));
        send(get("/api/v1/exposures/" + id), otherManager, null).andExpect(status().isNotFound());
        send(post("/api/v1/exposures/" + id + "/comments"), otherManager, body("text", "x")).andExpect(status().isNotFound());
        send(get("/api/v1/exposures/assets/" + assetId + "/risk"), otherManager, null).andExpect(status().isNotFound());
        send(post("/api/v1/exposures"), otherManager, body("assetId", assetId, "kind", "MISCONFIGURATION", "title", "x",
                "severity", "LOW")).andExpect(status().isUnprocessableEntity());
        send(post("/api/v1/exposure-scans"), otherManager, body("assetId", assetId)).andExpect(status().isNotFound());
        assertThat(read(send(get("/api/v1/exposures"), otherManager, null)).get("totalElements").asInt()).isZero();
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO exposures (tenant_id, asset_id, kind, title, severity, due_at)
                VALUES (?, ?::uuid, 'MISCONFIGURATION', 'x', 'LOW', now())
                """, other, assetId)).isInstanceOf(DataIntegrityViolationException.class);
        String noRole = accessToken(newUser(tenant, "DETECTION_ENGINEER"));
        send(get("/api/v1/exposures"), noRole, null).andExpect(status().isForbidden());
    }

    @Autowired com.cybersoc.common.scheduling.JobLocks jobLocks;

    /** Regression (Batch 9): the hourly job passed lockAtLeast > lockAtMost and was rejected on every tick. */
    @Test
    void theScheduledMaintenanceJobRunsAndRecordsItsLease() {
        jdbc.update("DELETE FROM scheduler_locks WHERE name = 'exposure-maintenance'");
        new ExposureMaintenance(service, jobLocks).run();
        assertThat(jdbc.queryForObject("SELECT last_outcome FROM scheduler_locks WHERE name = 'exposure-maintenance'", String.class))
                .isEqualTo("SUCCEEDED");
        // Seeded demo assets with live exposures now have a score.
        assertThat(jdbc.queryForObject("SELECT count(*) FROM assets WHERE risk_score > 0", Integer.class)).isPositive();
    }
}

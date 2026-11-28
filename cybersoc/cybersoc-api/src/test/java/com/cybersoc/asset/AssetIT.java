package com.cybersoc.asset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.alert.AlertService;
import com.cybersoc.alert.AlertService.NewAlert;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.support.AbstractIntegrationTest;
import com.fasterxml.jackson.databind.JsonNode;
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

/** Asset inventory over HTTP against PostgreSQL: lifecycle, history, links, discovery, RBAC and tenant isolation. */
class AssetIT extends AbstractIntegrationTest {

    @Autowired AlertService alertService;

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

    static Map<String, Object> asset(String hostname, String ip) {
        return body("hostname", hostname, "assetType", "SERVER", "criticality", "HIGH", "ipAddress", ip,
                "environment", "PRODUCTION", "dataClassification", "CONFIDENTIAL", "tags", List.of("PCI", "web"),
                "internetFacing", true, "ownerTeam", "Platform");
    }

    JsonNode create(String token, Map<String, Object> request) throws Exception {
        return read(send(post("/api/v1/assets"), token, request).andExpect(status().isCreated()));
    }

    static String id(JsonNode detail) {
        return detail.get("summary").get("id").asText();
    }

    UUID alert(UUID tenantId, String sourceIp) {
        return jdbc.queryForObject("""
                INSERT INTO alerts (tenant_id, title, severity, status, source, source_ip)
                VALUES (?, 'Suspicious login', 'HIGH', 'NEW', 'SIEM', ?::inet) RETURNING id
                """, UUID.class, tenantId, sourceIp);
    }

    String reference(String table, UUID id) {
        return jdbc.queryForObject("SELECT reference FROM " + table + " WHERE id = ?", String.class, id);
    }

    // ---- tests -----------------------------------------------------------------------

    @Test
    void assetsAreNormalisedVersionedAuditedAndKeepAHistory() throws Exception {
        JsonNode created = create(manager, asset("Web-Portal.Corp.Example.", "10.30.0.20"));
        String id = id(created);
        assertThat(created.get("summary").get("hostname").asText()).isEqualTo("web-portal.corp.example");
        assertThat(created.get("summary").get("reference").asText()).matches("AST-\\d{6}");
        assertThat(created.get("summary").get("tags").toString()).isEqualTo("[\"pci\",\"web\"]");
        assertThat(created.get("capabilities").get("manage").asBoolean()).isTrue();

        send(post("/api/v1/assets"), manager, asset("WEB-PORTAL.corp.example", null))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("HOSTNAME_TAKEN"));
        send(post("/api/v1/assets"), manager, asset("bad host", null)).andExpect(status().isBadRequest());
        send(post("/api/v1/assets"), manager, body("hostname", "x1", "assetType", "SERVER", "criticality", "LOW",
                "tags", List.of("Not A Tag!"))).andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_TAG"));

        Map<String, Object> update = asset("web-portal.corp.example", "10.30.0.21");
        update.put("criticality", "CRITICAL");
        update.put("ownerId", userId(managerEmail).toString());
        update.put("version", created.get("version").asLong());
        JsonNode updated = read(send(put("/api/v1/assets/" + id), manager, update).andExpect(status().isOk()));
        assertThat(updated.get("summary").get("criticality").asText()).isEqualTo("CRITICAL");
        assertThat(updated.get("summary").get("ownerName").asText()).startsWith("Test ");
        // A stale version is refused instead of overwriting the change.
        send(put("/api/v1/assets/" + id), manager, update).andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("CONCURRENT_MODIFICATION"));

        String foreignUser = newUser(newTenant(), "SOC_MANAGER");
        update.put("ownerId", userId(foreignUser).toString());
        update.put("version", updated.get("version").asLong());
        send(put("/api/v1/assets/" + id), manager, update).andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.code").value("INVALID_OWNER"));

        send(post("/api/v1/assets/" + id + "/retire"), manager, body("version", updated.get("version").asLong()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.summary.status").value("RETIRED"));
        send(get("/api/v1/assets?q=web-portal"), manager, null).andExpect(jsonPath("$.totalElements").value(0));
        send(get("/api/v1/assets?q=web-portal&status=ALL"), manager, null).andExpect(jsonPath("$.totalElements").value(1));

        List<String> history = new ArrayList<>();
        read(send(get("/api/v1/assets/" + id + "/history"), tier1, null)).forEach(e -> history.add(e.get("type").asText()));
        assertThat(history).containsExactly("RETIRED", "UPDATED", "CREATED");
        JsonNode updatedEvent = read(send(get("/api/v1/assets/" + id + "/history"), tier1, null)).get(1);
        assertThat(updatedEvent.get("details").get("criticality").asText()).isEqualTo("CRITICAL");

        assertThat(jdbc.queryForList("SELECT action FROM audit_logs WHERE target_type = 'asset' AND target_id = ? ORDER BY created_at",
                String.class, id)).containsExactly("ASSET_CREATED", "ASSET_UPDATED", "ASSET_RETIRED");
    }

    @Test
    void searchFiltersSortsAndCountsFacets() throws Exception {
        create(manager, asset("srv-a", "10.1.0.1"));
        Map<String, Object> low = asset("ws-b", "10.1.0.2");
        low.putAll(body("assetType", "ENDPOINT", "criticality", "LOW", "internetFacing", false, "tags", List.of("finance"),
                "environment", "CORPORATE"));
        create(manager, low);

        JsonNode page = read(send(get("/api/v1/assets?sort=hostname,asc"), tier1, null).andExpect(status().isOk()));
        assertThat(page.get("totalElements").asLong()).isEqualTo(2);
        assertThat(page.get("content").get(0).get("hostname").asText()).isEqualTo("srv-a");
        assertThat(read(send(get("/api/v1/assets?type=ENDPOINT&criticality=LOW"), tier1, null)).get("totalElements").asLong())
                .isEqualTo(1);
        assertThat(read(send(get("/api/v1/assets?q=10.1.0.2"), tier1, null)).get("content").get(0).get("hostname").asText())
                .isEqualTo("ws-b");
        assertThat(read(send(get("/api/v1/assets?tag=finance"), tier1, null)).get("totalElements").asLong()).isEqualTo(1);
        assertThat(read(send(get("/api/v1/assets?internetFacing=true"), tier1, null)).get("totalElements").asLong()).isEqualTo(1);
        send(get("/api/v1/assets?sort=password"), tier1, null).andExpect(status().isBadRequest());

        JsonNode facets = read(send(get("/api/v1/assets/facets"), tier1, null));
        assertThat(facets.get("active").asLong()).isEqualTo(2);
        assertThat(facets.get("internetFacing").asLong()).isEqualTo(1);
        assertThat(facets.get("byEnvironment").get("CORPORATE").asLong()).isEqualTo(1);
    }

    @Test
    void assetsLinkToAlertsIncidentsAndInvestigationsAndSuggestMatches() throws Exception {
        String id = id(create(manager, asset("fin-ws-042", "10.20.1.42")));
        UUID alertId = alert(tenant, "10.20.1.42");
        String alertRef = reference("alerts", alertId);
        UUID incidentId = jdbc.queryForObject("INSERT INTO incidents (tenant_id, title, severity) VALUES (?, 'Beacon', 'HIGH') RETURNING id",
                UUID.class, tenant);

        JsonNode relations = read(send(get("/api/v1/assets/" + id + "/relations"), manager, null));
        assertThat(relations.get("suggestions").get(0).get("reference").asText()).isEqualTo(alertRef);
        assertThat(relations.get("suggestions").get(0).get("reason").asText()).isEqualTo("Source IP matches");

        send(post("/api/v1/assets/" + id + "/links"), manager, body("type", "ALERT", "reference", alertRef.toLowerCase()))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.links[0].reference").value(alertRef))
                .andExpect(jsonPath("$.suggestions.length()").value(0));
        send(post("/api/v1/assets/" + id + "/links"), manager, body("type", "ALERT", "reference", alertRef))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("ALREADY_LINKED"));
        send(post("/api/v1/assets/" + id + "/links"), manager, body("type", "INCIDENT", "reference",
                reference("incidents", incidentId), "note", "Affected host")).andExpect(status().isCreated());
        send(post("/api/v1/assets/" + id + "/links"), manager, body("type", "ALERT", "reference", "ALT-999999"))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("TARGET_NOT_FOUND"));

        // The alert and the incident both show the asset; the incident also through its linked alert.
        jdbc.update("UPDATE alerts SET incident_id = ? WHERE id = ?", incidentId, alertId);
        JsonNode forAlert = read(send(get("/api/v1/assets/related?alertId=" + alertId), tier1, null).andExpect(status().isOk()));
        assertThat(forAlert.get(0).get("relation").asText()).isEqualTo("LINKED");
        JsonNode forIncident = read(send(get("/api/v1/assets/related?incidentId=" + incidentId), tier1, null));
        assertThat(forIncident).hasSize(1);
        send(get("/api/v1/assets/related"), tier1, null).andExpect(status().isBadRequest());

        // A detection engineer reads assets and alerts but not incidents: incident links are hidden from them.
        String detection = accessToken(newUser(tenant, "DETECTION_ENGINEER"));
        JsonNode visible = read(send(get("/api/v1/assets/" + id + "/relations"), detection, null));
        assertThat(visible.get("links")).hasSize(1);
        assertThat(visible.get("links").get(0).get("type").asText()).isEqualTo("ALERT");
        send(get("/api/v1/assets/related?incidentId=" + incidentId), detection, null).andExpect(status().isForbidden());

        String linkId = visible.get("links").get(0).get("id").asText();
        send(delete("/api/v1/assets/" + id + "/links/" + linkId), manager, null).andExpect(status().isOk())
                .andExpect(jsonPath("$.links.length()").value(1));
        assertThat(jdbc.queryForList("SELECT action FROM audit_logs WHERE target_id = ? AND action LIKE 'ASSET_%LINKED' ORDER BY created_at",
                String.class, id)).containsExactly("ASSET_LINKED", "ASSET_LINKED", "ASSET_UNLINKED");
    }

    @Test
    void newAlertsAreLinkedAutomaticallyToTheAssetsTheyName() throws Exception {
        String id = id(create(manager, asset("dc-01", "10.20.0.10")));
        AlertService.RaisedAlert raised = alertService.raise(new NewAlert(tenant, "Kerberoasting", null, Severity.HIGH, "EDR",
                "203.0.113.9", "10.20.0.10", Instant.now(), null, null, "test", null));

        JsonNode related = read(send(get("/api/v1/assets/related?alertId=" + raised.id()), tier1, null));
        assertThat(related.get(0).get("relation").asText()).isEqualTo("LINKED_AUTOMATICALLY");
        JsonNode links = read(send(get("/api/v1/assets/" + id + "/relations"), tier1, null)).get("links");
        assertThat(links.get(0).get("origin").asText()).isEqualTo("AUTOMATIC");
        assertThat(read(send(get("/api/v1/assets/" + id + "/history"), tier1, null)).get(0).get("type").asText())
                .isEqualTo("LINKED");
    }

    @Test
    void simulatedDiscoveryMatchesKnownHostsAndQueuesNewOnesForReview() throws Exception {
        String known = id(create(manager, asset("known-srv", "10.77.0.10")));
        send(post("/api/v1/asset-discovery/runs"), manager, body("source", "SIM_NETWORK_SCAN", "scope", "8.8.8.0/24"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_SCOPE"));
        send(post("/api/v1/asset-discovery/runs"), tier1, body("source", "SIM_NETWORK_SCAN", "scope", "10.77.0.0/24"))
                .andExpect(status().isForbidden());

        JsonNode run = read(send(post("/api/v1/asset-discovery/runs"), manager,
                body("source", "SIM_NETWORK_SCAN", "scope", "10.77.0.0/24")).andExpect(status().isCreated()));
        assertThat(run.get("summary").get("simulated").asBoolean()).isTrue();
        assertThat(run.get("summary").get("matched").asInt()).isEqualTo(1);
        List<String> pending = new ArrayList<>();
        run.get("results").forEach(r -> {
            if (r.get("reviewStatus").asText().equals("PENDING")) {
                pending.add(r.get("id").asText());
            }
        });
        assertThat(pending).hasSize(run.get("summary").get("newCount").asInt()).isNotEmpty();
        assertThat(jdbc.queryForObject("SELECT last_seen_at IS NOT NULL FROM assets WHERE id = ?::uuid", Boolean.class, known)).isTrue();

        // The same scope always finds the same hosts.
        JsonNode again = read(send(post("/api/v1/asset-discovery/runs"), manager,
                body("source", "SIM_NETWORK_SCAN", "scope", "10.77.0.0/24")));
        assertThat(again.get("summary").get("found").asInt()).isEqualTo(run.get("summary").get("found").asInt());

        String runId = run.get("summary").get("id").asText();
        JsonNode reviewed = read(send(post("/api/v1/asset-discovery/runs/" + runId + "/review"), manager,
                body("resultIds", List.of(pending.get(0)), "decision", "ACCEPT", "criticality", "LOW")).andExpect(status().isOk()));
        assertThat(reviewed.get("summary").get("pending").asInt()).isEqualTo(pending.size() - 1);
        String createdId = null;
        for (JsonNode r : reviewed.get("results")) {
            if (r.get("id").asText().equals(pending.get(0))) {
                createdId = r.get("assetId").asText();
            }
        }
        JsonNode createdAsset = read(send(get("/api/v1/assets/" + createdId), tier1, null));
        assertThat(createdAsset.get("source").asText()).isEqualTo("DISCOVERY");
        assertThat(createdAsset.get("summary").get("criticality").asText()).isEqualTo("LOW");

        send(post("/api/v1/asset-discovery/runs/" + runId + "/review"), manager,
                body("resultIds", List.of(pending.get(0)), "decision", "IGNORE"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("ALREADY_REVIEWED"));

        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO asset_discovery_runs (tenant_id, source, scope, simulated, started_by)
                VALUES (?, 'SIM_NETWORK_SCAN', '10.0.0.0/24', FALSE, ?)
                """, tenant, userId(managerEmail))).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void rolesAndTenantsAreEnforced() throws Exception {
        String id = id(create(manager, asset("srv-x", "10.5.0.1")));
        send(post("/api/v1/assets"), tier1, asset("srv-y", null)).andExpect(status().isForbidden());
        String auditor = accessToken(newUser(tenant, "AUDITOR"));
        send(get("/api/v1/assets/" + id), auditor, null).andExpect(status().isOk())
                .andExpect(jsonPath("$.capabilities.manage").value(false));
        String noRole = accessToken(newUser(tenant));
        send(get("/api/v1/assets"), noRole, null).andExpect(status().isForbidden());

        UUID other = newTenant();
        String otherManager = accessToken(newUser(other, "SOC_MANAGER"));
        send(get("/api/v1/assets/" + id), otherManager, null).andExpect(status().isNotFound());
        send(get("/api/v1/assets/" + id + "/relations"), otherManager, null).andExpect(status().isNotFound());
        send(post("/api/v1/assets/" + id + "/links"), otherManager, body("type", "ALERT", "reference", "ALT-000001"))
                .andExpect(status().isNotFound());
        assertThat(read(send(get("/api/v1/assets?status=ALL"), otherManager, null)).get("totalElements").asLong()).isZero();

        // A foreign alert can be neither linked by reference nor queried for related assets.
        UUID foreignAlert = alert(other, "10.5.0.1");
        send(post("/api/v1/assets/" + id + "/links"), manager, body("type", "ALERT", "reference", reference("alerts", foreignAlert)))
                .andExpect(status().isNotFound());
        send(get("/api/v1/assets/related?alertId=" + foreignAlert), manager, null).andExpect(status().isNotFound());
        // The database itself refuses a cross-tenant link.
        assertThatThrownBy(() -> jdbc.update("INSERT INTO asset_links (tenant_id, asset_id, alert_id, origin) VALUES (?, ?::uuid, ?, 'AUTOMATIC')",
                tenant, id, foreignAlert)).isInstanceOf(DataIntegrityViolationException.class);
    }
}

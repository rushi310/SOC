package com.cybersoc.intel;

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

/** Threat intelligence over HTTP against PostgreSQL: curation, scoring, enrichment, links, RBAC and isolation. */
class ThreatIntelIT extends AbstractIntegrationTest {

    private UUID tenant;
    private String analystEmail;
    private String analyst;
    private String responder;
    private String hunter;

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        analystEmail = newUser(tenant, "THREAT_INTEL_ANALYST");
        analyst = accessToken(analystEmail);
        responder = accessToken(newUser(tenant, "TIER2_RESPONDER"));
        hunter = accessToken(newUser(tenant, "THREAT_HUNTER"));
    }

    // ---- helpers ---------------------------------------------------------------------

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

    JsonNode indicator(String type, String value, Object... extra) throws Exception {
        Map<String, Object> request = body(extra);
        request.put("type", type);
        request.put("value", value);
        return read(send(post("/api/v1/intel/indicators"), analyst, request).andExpect(status().isCreated()));
    }

    UUID alert(UUID tenantId, String sourceIp) {
        return jdbc.queryForObject("""
                INSERT INTO alerts (tenant_id, title, severity, status, source, source_ip)
                VALUES (?, 'alert', 'HIGH', 'NEW', 'FIREWALL', ?::inet) RETURNING id
                """, UUID.class, tenantId, sourceIp);
    }

    static String id(JsonNode node) {
        return node.get("id").asText();
    }

    // ---- indicators ------------------------------------------------------------------

    @Nested
    class Indicators {

        @Test
        void valuesAreNormalisedAndDuplicatesRefused() throws Exception {
            JsonNode ioc = indicator("URL", "hxxps://Invoices-Portal[.]Example/view", "tags", List.of(" Phishing ", "phishing"));

            assertThat(ioc.get("value").asText()).isEqualTo("https://invoices-portal.example/view");
            assertThat(ioc.get("tags").toString()).isEqualTo("[\"phishing\"]");
            assertThat(ioc.get("scoreSource").asText()).isEqualTo("NONE");
            assertThat(ioc.get("verdict").asText()).isEqualTo("UNKNOWN");
            assertThat(ioc.get("tlp").asText()).isEqualTo("AMBER");
            send(post("/api/v1/intel/indicators"), analyst, body("type", "URL", "value", "https://invoices-portal.example:443/view"))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INDICATOR_EXISTS"));
            send(get("/api/v1/intel/indicators/lookup?type=URL&value=hxxps://invoices-portal[.]example/view"), responder, null)
                    .andExpect(status().isOk()).andExpect(jsonPath("$.id").value(id(ioc)));
            send(post("/api/v1/intel/indicators"), analyst, body("type", "HOSTNAME", "value", "fin-ws-042"))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("NOT_AN_INDICATOR_TYPE"));
        }

        @Test
        void enrichmentScoresAnUnscoredIndicatorAndLabelsEveryResultSimulated() throws Exception {
            JsonNode ioc = indicator("IP_ADDRESS", "203.0.113.45");

            JsonNode run = read(send(post("/api/v1/intel/indicators/" + id(ioc) + "/enrich"), analyst, null)
                    .andExpect(status().isOk()));

            assertThat(run.get("scoreApplied").asBoolean()).isTrue();
            assertThat(run.get("indicator").get("scoreSource").asText()).isEqualTo("ENRICHMENT");
            assertThat(run.get("indicator").get("confidence").asInt()).isBetween(5, 95);
            assertThat(run.get("indicator").get("lastEnrichedAt").isNull()).isFalse();
            List<String> providers = new ArrayList<>();
            run.get("results").forEach(r -> {
                providers.add(r.get("provider").asText());
                assertThat(r.get("simulated").asBoolean()).isTrue();
                assertThat(r.get("summary").asText()).startsWith("SIMULATED");
            });
            assertThat(providers).containsExactlyInAnyOrder("SIM-Reputation", "SIM-GeoIP");
            assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_logs WHERE action = 'INDICATOR_ENRICHED' AND target_id = ?",
                    Long.class, id(ioc))).isEqualTo(1);

            JsonNode again = read(send(post("/api/v1/intel/indicators/" + id(ioc) + "/enrich"), analyst, null));
            assertThat(again.get("indicator").get("reputation").asInt())
                    .isEqualTo(run.get("indicator").get("reputation").asInt()); // deterministic simulation
            assertThat(read(send(get("/api/v1/intel/indicators/" + id(ioc) + "/enrichments"), responder, null))).hasSize(4);
        }

        @Test
        void anAnalystScoreIsPinnedUntilReleased() throws Exception {
            JsonNode ioc = indicator("DOMAIN", "cdn-update.example", "reputation", 5, "confidence", 90);
            assertThat(ioc.get("verdict").asText()).isEqualTo("BENIGN");

            JsonNode run = read(send(post("/api/v1/intel/indicators/" + id(ioc) + "/enrich"), analyst, null));

            assertThat(run.get("scoreApplied").asBoolean()).isFalse();
            assertThat(run.get("indicator").get("reputation").asInt()).isEqualTo(5);

            JsonNode released = read(send(post("/api/v1/intel/indicators/" + id(ioc) + "/score"), analyst,
                    body("useEnrichment", true, "version", run.get("indicator").get("version").asLong()))
                    .andExpect(status().isOk()));
            assertThat(released.get("scoreSource").asText()).isEqualTo("ENRICHMENT");

            send(post("/api/v1/intel/indicators/" + id(ioc) + "/score"), analyst,
                    body("reputation", 90, "version", released.get("version").asLong()))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("SCORE_REQUIRED"));
        }

        @Test
        void searchFiltersByVerdictTypeAndText() throws Exception {
            indicator("IP_ADDRESS", "198.51.100.23", "reputation", 88, "confidence", 80);
            indicator("DOMAIN", "benign.example", "reputation", 10, "confidence", 80);
            indicator("DOMAIN", "unscored.example");

            JsonNode malicious = read(send(get("/api/v1/intel/indicators?verdict=MALICIOUS"), responder, null));
            JsonNode domains = read(send(get("/api/v1/intel/indicators?type=DOMAIN&sort=value,asc"), responder, null));
            JsonNode text = read(send(get("/api/v1/intel/indicators?q=unscored"), responder, null));

            assertThat(malicious.get("totalElements").asInt()).isEqualTo(1);
            assertThat(malicious.get("content").get(0).get("value").asText()).isEqualTo("198.51.100.23");
            assertThat(domains.get("content")).extracting(n -> n.get("value").asText())
                    .containsExactly("benign.example", "unscored.example");
            assertThat(text.get("totalElements").asInt()).isEqualTo(1);
            send(get("/api/v1/intel/indicators?sort=drop"), responder, null).andExpect(status().isBadRequest());
        }

        @Test
        void revokingAndStaleVersions() throws Exception {
            JsonNode ioc = indicator("DOMAIN", "sso-login.example");
            long version = ioc.get("version").asLong();

            send(post("/api/v1/intel/indicators/" + id(ioc) + "/status"), analyst,
                    body("status", "REVOKED", "reason", "Partner domain", "version", version)).andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("REVOKED"));
            send(patch("/api/v1/intel/indicators/" + id(ioc)), analyst, body("tlp", "GREEN", "version", version))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("CONCURRENT_MODIFICATION"));
        }
    }

    // ---- links to alerts -------------------------------------------------------------

    @Nested
    class AlertLinks {

        @Test
        void ipIndicatorsMatchAlertsAndCanBeLinked() throws Exception {
            JsonNode ioc = indicator("IP_ADDRESS", "203.0.113.45", "reputation", 90, "confidence", 80);
            UUID matching = alert(tenant, "203.0.113.45");
            UUID other = alert(tenant, "192.0.2.1");

            JsonNode before = read(send(get("/api/v1/intel/indicators/" + id(ioc) + "/alerts"), responder, null));
            assertThat(before).hasSize(1);
            assertThat(before.get(0).get("match").asText()).isEqualTo("SOURCE_IP");

            send(post("/api/v1/intel/indicators/" + id(ioc) + "/alerts"), analyst, body("alertIds", List.of(other)))
                    .andExpect(status().isOk());

            JsonNode after = read(send(get("/api/v1/intel/indicators/" + id(ioc) + "/alerts"), responder, null));
            assertThat(after).extracting(a -> a.get("match").asText()).containsExactly("LINKED", "SOURCE_IP");
            assertThat(read(send(get("/api/v1/intel/alerts/" + matching + "/indicators"), responder, null)).get(0)
                    .get("match").asText()).isEqualTo("SOURCE_IP");
            assertThat(read(send(get("/api/v1/intel/alerts/" + other + "/indicators"), responder, null)).get(0)
                    .get("verdict").asText()).isEqualTo("MALICIOUS");
            JsonNode detail = read(send(get("/api/v1/intel/indicators/" + id(ioc)), responder, null));
            assertThat(detail.get("alertCount").asInt()).isEqualTo(1);
            assertThat(detail.get("lastSeen").isNull()).isFalse();

            send(delete("/api/v1/intel/indicators/" + id(ioc) + "/alerts/" + other), analyst, null)
                    .andExpect(status().isNoContent());
        }

        @Test
        void alertsOfAnotherTenantAreNotFound() throws Exception {
            JsonNode ioc = indicator("DOMAIN", "evil.example");
            UUID foreign = alert(newTenant(), "192.0.2.9");

            send(post("/api/v1/intel/indicators/" + id(ioc) + "/alerts"), analyst, body("alertIds", List.of(foreign)))
                    .andExpect(status().isNotFound());
            send(get("/api/v1/intel/alerts/" + foreign + "/indicators"), responder, null).andExpect(status().isNotFound());
        }
    }

    // ---- actors, campaigns, reports --------------------------------------------------

    @Nested
    class ActorsCampaignsReports {

        @Test
        void actorsAndCampaignsHaveUniqueNamesAndCountTheirIndicators() throws Exception {
            JsonNode actor = read(send(post("/api/v1/intel/actors"), analyst, body("name", "Glass Heron",
                    "aliases", List.of("GH-01"), "motivation", "FINANCIAL", "sophistication", "HIGH"))
                    .andExpect(status().isCreated()));
            send(post("/api/v1/intel/actors"), analyst, body("name", "glass heron", "motivation", "UNKNOWN",
                    "sophistication", "UNKNOWN")).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("NAME_EXISTS"));
            JsonNode campaign = read(send(post("/api/v1/intel/campaigns"), analyst, body("name", "Operation Paper Lantern",
                    "actorId", id(actor), "status", "ACTIVE")).andExpect(status().isCreated()));

            indicator("DOMAIN", "cdn-update.example", "actorId", id(actor), "campaignId", id(campaign));

            JsonNode detail = read(send(get("/api/v1/intel/actors/" + id(actor)), responder, null));
            assertThat(detail.get("campaignCount").asInt()).isEqualTo(1);
            assertThat(detail.get("indicatorCount").asInt()).isEqualTo(1);
            assertThat(detail.get("capabilities").get("manage").asBoolean()).isFalse();
            assertThat(read(send(get("/api/v1/intel/campaigns?actorId=" + id(actor)), responder, null)).get(0)
                    .get("actorName").asText()).isEqualTo("Glass Heron");
            assertThat(read(send(get("/api/v1/intel/indicators?campaignId=" + id(campaign)), responder, null))
                    .get("totalElements").asInt()).isEqualTo(1);
        }

        @Test
        void attributionToAnotherTenantsActorIsRefused() throws Exception {
            UUID otherTenant = newTenant();
            String otherAnalyst = accessToken(newUser(otherTenant, "THREAT_INTEL_ANALYST"));
            String foreignActor = id(read(send(post("/api/v1/intel/actors"), otherAnalyst,
                    body("name", "Copper Lynx", "motivation", "ESPIONAGE", "sophistication", "ADVANCED"))));

            send(post("/api/v1/intel/campaigns"), analyst, body("name", "x", "actorId", foreignActor, "status", "ACTIVE"))
                    .andExpect(status().isNotFound());
            send(post("/api/v1/intel/indicators"), analyst, body("type", "DOMAIN", "value", "x.example", "actorId", foreignActor))
                    .andExpect(status().isNotFound());
            send(get("/api/v1/intel/actors/" + foreignActor), analyst, null).andExpect(status().isNotFound());
        }

        @Test
        void draftsAreHiddenFromReadersAndPublishedReportsAreFinal() throws Exception {
            JsonNode ioc = indicator("DOMAIN", "cdn-update.example");
            JsonNode draft = read(send(post("/api/v1/intel/reports"), analyst, body("title", "Paper Lantern", "tlp", "AMBER",
                    "summary", "Invoice lures"))
                    .andExpect(status().isCreated()));
            assertThat(draft.get("reference").asText()).matches("^TIR-\\d{6,}$");
            send(post("/api/v1/intel/reports/" + id(draft) + "/indicators"), analyst, body("indicatorIds", List.of(id(ioc))))
                    .andExpect(status().isOk());

            send(get("/api/v1/intel/reports/" + id(draft)), responder, null).andExpect(status().isNotFound());
            assertThat(read(send(get("/api/v1/intel/reports"), responder, null)).get("totalElements").asInt()).isZero();
            send(post("/api/v1/intel/reports/" + id(draft) + "/publish"), analyst, body("version", draft.get("version").asLong()))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("REPORT_INCOMPLETE"));

            JsonNode edited = read(send(patch("/api/v1/intel/reports/" + id(draft)), analyst, body("title", "Paper Lantern",
                    "tlp", "AMBER", "summary", "Invoice lures", "body", "Details", "version", draft.get("version").asLong())));
            JsonNode published = read(send(post("/api/v1/intel/reports/" + id(draft) + "/publish"), analyst,
                    body("version", edited.get("version").asLong())).andExpect(status().isOk()));

            assertThat(published.get("status").asText()).isEqualTo("PUBLISHED");
            send(get("/api/v1/intel/reports/" + id(draft)), responder, null).andExpect(status().isOk())
                    .andExpect(jsonPath("$.indicatorCount").value(1));
            send(patch("/api/v1/intel/reports/" + id(draft)), analyst, body("title", "x", "tlp", "RED",
                    "version", published.get("version").asLong()))
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("REPORT_PUBLISHED"));
            send(delete("/api/v1/intel/reports/" + id(draft) + "/indicators/" + id(ioc)), analyst, null)
                    .andExpect(status().isConflict());
            assertThat(read(send(get("/api/v1/intel/indicators/" + id(ioc) + "/reports"), responder, null))).hasSize(1);
        }
    }

    // ---- investigations ----------------------------------------------------------------

    @Nested
    class Investigations {

        String investigation(String token) throws Exception {
            return id(read(send(post("/api/v1/investigations"), token, body("title", "Beaconing", "priority", "HIGH"))
                    .andExpect(status().isCreated())));
        }

        String observable(String token, String investigationId, String type, String value) throws Exception {
            return id(read(send(post("/api/v1/investigations/" + investigationId + "/observables"), token,
                    body("type", type, "value", value)).andExpect(status().isCreated())));
        }

        @Test
        void anObservableCanBePromotedToAnIndicatorOnce() throws Exception {
            String inv = investigation(analyst);
            String obs = observable(analyst, inv, "IP_ADDRESS", "203.0.113.45");

            JsonNode first = read(send(post("/api/v1/investigations/" + inv + "/observables/" + obs + "/promote"), analyst, null)
                    .andExpect(status().isOk()));
            JsonNode second = read(send(post("/api/v1/investigations/" + inv + "/observables/" + obs + "/promote"), analyst, null));

            assertThat(first.get("created").asBoolean()).isTrue();
            assertThat(second.get("created").asBoolean()).isFalse();
            assertThat(second.get("indicatorId").asText()).isEqualTo(first.get("indicatorId").asText());
            JsonNode observables = read(send(get("/api/v1/investigations/" + inv + "/observables"), analyst, null));
            assertThat(observables.get(0).get("indicatorId").asText()).isEqualTo(first.get("indicatorId").asText());
            assertThat(observables.get(0).get("indicatorVerdict").asText()).isEqualTo("UNKNOWN");
            JsonNode linked = read(send(get("/api/v1/investigations/" + inv + "/indicators"), analyst, null));
            assertThat(linked).hasSize(1);
            JsonNode indicator = read(send(get("/api/v1/intel/indicators/" + first.get("indicatorId").asText()), analyst, null));
            assertThat(indicator.get("source").asText()).startsWith("Investigation INV-");
            assertThat(indicator.get("investigationCount").asInt()).isEqualTo(1);
            assertThat(read(send(get("/api/v1/investigations/" + inv), analyst, null)).get("capabilities").get("promote")
                    .asBoolean()).isTrue();
        }

        @Test
        void promotingNeedsIntelManageAndAnIndicatorType() throws Exception {
            String inv = investigation(hunter);
            String ip = observable(hunter, inv, "IP_ADDRESS", "203.0.113.45");
            String host = observable(hunter, inv, "HOSTNAME", "fin-ws-042");

            send(post("/api/v1/investigations/" + inv + "/observables/" + ip + "/promote"), hunter, null)
                    .andExpect(status().isForbidden());
            // The denial is audited even though the path is longer than the target_id column (kept in full in details).
            assertThat(jdbc.queryForObject("""
                    SELECT details->>'path' FROM audit_logs WHERE action = 'AUTHZ_ACCESS_DENIED' AND tenant_id = ?
                    ORDER BY created_at DESC LIMIT 1""", String.class, tenant)).endsWith("/observables/" + ip + "/promote");
            assertThat(read(send(get("/api/v1/investigations/" + inv), hunter, null)).get("capabilities").get("promote")
                    .asBoolean()).isFalse();
            send(post("/api/v1/investigations/" + inv + "/observables/" + host + "/promote"), analyst, null)
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("NOT_AN_INDICATOR_TYPE"));
        }

        @Test
        void investigatorsLinkExistingIndicatorsOfTheirOwnTenantOnly() throws Exception {
            String inv = investigation(hunter);
            JsonNode ioc = indicator("DOMAIN", "cdn-update.example");
            UUID otherTenant = newTenant();
            String otherAnalyst = accessToken(newUser(otherTenant, "THREAT_INTEL_ANALYST"));
            String foreign = id(read(send(post("/api/v1/intel/indicators"), otherAnalyst,
                    body("type", "DOMAIN", "value", "cdn-update.example")).andExpect(status().isCreated())));

            send(post("/api/v1/investigations/" + inv + "/indicators"), hunter, body("ids", List.of(foreign)))
                    .andExpect(status().isNotFound());
            send(post("/api/v1/investigations/" + inv + "/indicators"), hunter, body("ids", List.of(id(ioc))))
                    .andExpect(status().isOk());
            send(delete("/api/v1/investigations/" + inv + "/indicators/" + id(ioc)), hunter, null)
                    .andExpect(status().isNoContent());

            assertThat(read(send(get("/api/v1/investigations/" + inv + "/timeline"), hunter, null)))
                    .extracting(e -> e.get("type").asText()).contains("INDICATORS_LINKED", "INDICATOR_UNLINKED");
        }
    }

    // ---- access control and constraints ----------------------------------------------

    @Nested
    class AccessControl {

        @Test
        void readersCannotCurate() throws Exception {
            String detection = accessToken(newUser(tenant, "DETECTION_ENGINEER"));
            JsonNode ioc = indicator("DOMAIN", "evil.example");

            send(get("/api/v1/intel/indicators/" + id(ioc)), detection, null).andExpect(status().isOk())
                    .andExpect(jsonPath("$.capabilities.manage").value(false));
            send(post("/api/v1/intel/indicators"), responder, body("type", "DOMAIN", "value", "x.example"))
                    .andExpect(status().isForbidden());
            send(post("/api/v1/intel/indicators/" + id(ioc) + "/enrich"), detection, null).andExpect(status().isForbidden());
            send(post("/api/v1/intel/actors"), hunter, body("name", "x", "motivation", "UNKNOWN", "sophistication", "UNKNOWN"))
                    .andExpect(status().isForbidden());
        }

        @Test
        void indicatorsAreIsolatedPerTenantButTheSameValueMayExistInEach() throws Exception {
            JsonNode mine = indicator("DOMAIN", "shared.example");
            UUID otherTenant = newTenant();
            String otherAnalyst = accessToken(newUser(otherTenant, "THREAT_INTEL_ANALYST"));

            send(post("/api/v1/intel/indicators"), otherAnalyst, body("type", "DOMAIN", "value", "shared.example"))
                    .andExpect(status().isCreated());
            send(get("/api/v1/intel/indicators/" + id(mine)), otherAnalyst, null).andExpect(status().isNotFound());
            send(post("/api/v1/intel/indicators/" + id(mine) + "/enrich"), otherAnalyst, null).andExpect(status().isNotFound());
        }

        @Test
        void theDatabaseRejectsCrossTenantAttribution() throws Exception {
            UUID otherTenant = newTenant();
            String otherAnalyst = accessToken(newUser(otherTenant, "THREAT_INTEL_ANALYST"));
            String foreignActor = id(read(send(post("/api/v1/intel/actors"), otherAnalyst,
                    body("name", "Copper Lynx", "motivation", "ESPIONAGE", "sophistication", "ADVANCED"))));

            assertThatThrownBy(() -> jdbc.update("""
                    INSERT INTO indicators (tenant_id, type, value, source, actor_id, created_by)
                    VALUES (?, 'DOMAIN', 'x.example', 'test', ?::uuid, ?)""", tenant, foreignActor, userId(analystEmail)))
                    .isInstanceOf(DataIntegrityViolationException.class)
                    .hasMessageContaining("fk_indicators_actor");
        }
    }
}

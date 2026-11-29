package com.cybersoc.playbook;

import static org.assertj.core.api.Assertions.assertThat;

import com.cybersoc.detection.DetectionEngine;
import com.cybersoc.integration.connector.Connector.ActionResult;
import com.jayway.jsonpath.JsonPath;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

/**
 * Races and suspended tenants (Phase 19.1/19.2). Written before the fix: on the Phase 18 code the race tests reached the
 * connector twice and the suspension tests kept working for a suspended tenant. Valid in both execution modes.
 */
@TestPropertySource(properties = "cybersoc.playbooks.execution-mode=legacy")
class PlaybookProtectionIT extends PlaybookFaultTestBase {

    @Autowired protected DetectionEngine engine;

    @Test
    void twoSimultaneousApprovalsExecuteTheActionOnce() throws Exception {
        connector.behaviours.put("a", t -> {
            sleep(400);
            return ActionResult.ok("done", Map.of());
        });
        String run = start(playbook("MANUAL", approval(), action("x", "wipe", "a", 1, "STOP")));
        List<MockHttpServletResponse> answers = together(() -> decide(run, 0, true, manager, null),
                () -> decide(run, 0, true, managerTwo, null));
        assertThat(connector.effects("a")).as("effects on the target").isOne();
        assertThat(answers).extracting(MockHttpServletResponse::getStatus).containsExactlyInAnyOrder(200, 409);
        assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
        assertThat(audits("PLAYBOOK_STEP_APPROVED")).isOne();
    }

    @Test
    void twoSimultaneousRetriesExecuteTheActionOnce() throws Exception {
        connector.behaviours.put("a", t -> ActionResult.failed("no"));
        String run = start(playbook("MANUAL", action("x", "wipe", "a", 1, "STOP")));
        assertThat(runStatus(run)).isEqualTo("FAILED");
        connector.effects.clear();
        connector.behaviours.put("a", t -> {
            sleep(400);
            return ActionResult.ok("done", Map.of());
        });
        String path = "/api/v1/playbook-runs/" + run + "/retry";
        List<MockHttpServletResponse> answers = together(() -> send("POST", path, responder, null),
                () -> send("POST", path, manager, null));
        assertThat(connector.effects("a")).as("effects on the target").isOne();
        assertThat(answers).extracting(MockHttpServletResponse::getStatus).containsExactlyInAnyOrder(200, 409);
    }

    @Test
    void theWorkerAndARetryByAPersonDoNotRunTheSameStepTwice() throws Exception {
        connector.behaviours.put("a", t -> ActionResult.retryable("busy, nothing was executed"));
        String run = start(playbook("MANUAL", action("x", "wipe", "a", 5, "STOP")));
        assertThat(runStatus(run)).isEqualTo("RETRY_WAIT");
        connector.effects.clear();
        connector.behaviours.put("a", t -> {
            sleep(400);
            return ActionResult.ok("done", Map.of());
        });
        together(playbooks::processDue, playbooks::processDue);
        assertThat(connector.effects("a")).isOne();
        assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
    }

    @Test
    void aSuspendedTenantCannotIngest() throws Exception {
        String detail = ok(send("GET", "/api/v1/integrations/" + integration, manager, null));
        String token = JsonPath.read(ok(send("POST", "/api/v1/integrations/" + integration + "/ingest-token", manager,
                Map.of("version", JsonPath.read(detail, "$.version")))), "$.token");
        assertThat(ingest(token).getStatus()).isEqualTo(202);
        suspend(tenant);
        MockHttpServletResponse refused = ingest(token);
        assertThat(refused.getStatus()).as(refused.getContentAsString()).isEqualTo(403);
        assertThat(refused.getContentAsString()).contains("TENANT_SUSPENDED");
        assertThat(count("SELECT count(*) FROM alerts WHERE tenant_id = ?", tenant)).isOne();
        reactivate(tenant);
        assertThat(ingest(token).getStatus()).isEqualTo(202);
    }

    private MockHttpServletResponse ingest(String token) throws Exception {
        return mvc.perform(MockMvcRequestBuilders.post("/api/v1/ingest/events").header("X-Ingest-Token", token)
                .contentType(MediaType.APPLICATION_JSON).content("{\"events\":[{\"kind\":\"alert\"}]}")).andReturn().getResponse();
    }

    @Test
    void aSuspendedTenantsPendingAutomationIsPausedAndResumes() throws Exception {
        connector.behaviours.put("a", t -> ActionResult.retryable("busy, nothing was executed"));
        String run = start(playbook("MANUAL", action("x", "contain", "a", 5, "STOP")));
        connector.effects.clear();
        connector.behaviours.clear();
        suspend(tenant);
        playbooks.processDue();
        assertThat(connector.effects("a")).as("nothing runs while suspended").isZero();
        assertThat(jdbc.queryForObject("SELECT status FROM playbook_runs WHERE id = ?", String.class, UUID.fromString(run)))
                .isEqualTo("RETRY_WAIT");
        assertThat(count("SELECT count(*) FROM playbook_step_attempts WHERE tenant_id = ?", tenant)).as("history kept").isOne();
        reactivate(tenant);
        makeDue(run);
        playbooks.processDue();
        assertThat(connector.effects("a")).isOne();
        assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
    }

    @Test
    void aNewAlertOfASuspendedTenantStartsNoPlaybook() throws Exception {
        playbook("ALERT", action("x", "contain", "a", 1, "STOP"));
        suspend(tenant);
        assertThat(playbooks.onAlert(tenant, alert(), "ALT-1", "t", "HIGH", "Test", null, null)).isZero();
        assertThat(connector.effects("a")).isZero();
        assertThat(count("SELECT count(*) FROM playbook_runs WHERE tenant_id = ?", tenant)).isZero();
    }

    protected UUID alert() {
        return jdbc.queryForObject("""
                INSERT INTO alerts (tenant_id, title, severity, status, source)
                VALUES (?, 't', 'HIGH', 'NEW', 'Test') RETURNING id""", UUID.class, tenant);
    }

    /** For runs whose worker delay would otherwise have to pass. */
    protected void makeDue(String run) {
        jdbc.update("UPDATE playbook_run_steps SET next_attempt_at = now() - interval '1 second' WHERE run_id = ? AND status = 'RETRY_WAIT'",
                UUID.fromString(run));
    }

    @Test
    void theDetectionEngineSkipsSuspendedTenants() throws Exception {
        String engineer = accessToken(newUser(tenant, "DETECTION_ENGINEER"));
        assertThat(engineer).isNotBlank();
        int before = engine.evaluateAll().rulesEvaluated();
        UUID owner = jdbc.queryForObject("SELECT id FROM users WHERE tenant_id = ? LIMIT 1", UUID.class, tenant);
        UUID rule = jdbc.queryForObject("""
                INSERT INTO detection_rules (tenant_id, name, status, latest_version, deployed_version, owner_id, created_by,
                                             deployed_by, deployed_at)
                VALUES (?, 'Suspended tenant rule', 'ACTIVE', 1, 1, ?, ?, ?, now()) RETURNING id""", UUID.class,
                tenant, owner, owner, owner);
        jdbc.update("""
                INSERT INTO detection_rule_versions (tenant_id, rule_id, version_no, query, group_by, threshold, window_minutes,
                                                     severity, created_by)
                SELECT ?, ?, 1, query, group_by, threshold, window_minutes, severity, ?
                  FROM detection_rule_versions ORDER BY created_at LIMIT 1""", tenant, rule, owner);
        assertThat(engine.evaluateAll().rulesEvaluated()).as("evaluated while active").isEqualTo(before + 1);
        suspend(tenant);
        assertThat(engine.evaluateAll().rulesEvaluated()).as("skipped while suspended").isEqualTo(before);
    }
}

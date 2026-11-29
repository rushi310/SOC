package com.cybersoc.playbook;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.TestPropertySource;

/**
 * What the LEGACY mode (an explicit rollback since Review A) does wrong, on record until it is removed, and how it lives together with runs
 * of the isolated executor. If one of the first two tests fails, legacy mode was changed.
 */
@TestPropertySource(properties = "cybersoc.playbooks.execution-mode=legacy")
class PlaybookLegacyIT extends PlaybookFaultTestBase {

    @Test
    void knownProblemHistoryIsLostWhenALaterStepBreaks() throws Exception {
        connector.behaviours.put("second", t -> {
            throw new IllegalStateException("connector bug");
        });
        startRaw(playbook("MANUAL", action("one", "contain", "first", 1, "STOP"), action("two", "contain", "second", 1, "STOP")), responder);
        assertThat(connector.effects("first")).as("the action happened").isOne();
        assertThat(audits("INTEGRATION_ACTION_EXECUTED")).as("but left no audit row").isZero();
        assertThat(count("SELECT count(*) FROM playbook_runs WHERE tenant_id = ?", tenant)).isZero();
    }

    @Test
    void knownProblemConnectorsAreCalledInsideTheTransaction() throws Exception {
        start(playbook("MANUAL", action("one", "contain", "t", 1, "STOP")));
        assertThat(connector.calls).extracting(FaultConnector.Effect::inTransaction).containsExactly(true);
        assertThat(connector.calls.get(0).key()).as("and without a key").isNull();
    }

    @Test
    void runsEnqueuedByTheOutboxAreIsolatedInThisModeToo() throws Exception {
        playbook("ALERT", action("x", "wipe", "a", 1, "STOP"));
        UUID alert = jdbc.queryForObject("INSERT INTO alerts (tenant_id, title, severity, status, source) VALUES (?, 't', 'HIGH', 'NEW', 'Test') RETURNING id", UUID.class, tenant);
        playbooks.onAlertOnce(tenant, alert, "ALT-1", "t", "HIGH", "Test", null, null);
        assertThat(connector.calls).isEmpty();
        playbooks.processDue();
        assertThat(connector.calls).extracting(FaultConnector.Effect::inTransaction).containsExactly(false);
        assertThat(count("SELECT count(*) FROM playbook_action_executions WHERE tenant_id = ? AND status = 'SUCCEEDED'", tenant)).isOne();
    }

    @Test
    void aRetryThatWaitedTooLongIsNotExecuted() throws Exception {
        connector.behaviours.put("a", t -> com.cybersoc.integration.connector.Connector.ActionResult.retryable("later"));
        String run = start(playbook("MANUAL", action("x", "contain", "a", 5, "STOP")));
        jdbc.update("UPDATE playbook_run_steps SET next_attempt_at = now() - interval '25 hours' WHERE run_id = ?", UUID.fromString(run));
        playbooks.processDue();
        assertThat(runStatus(run)).isEqualTo("FAILED");
        assertThat(connector.calls("a")).isOne();
    }

    @Test
    void theEmergencyStopHoldsLegacyRunsToo() throws Exception {
        connector.behaviours.put("a", t -> com.cybersoc.integration.connector.Connector.ActionResult.retryable("later"));
        String pb = playbook("MANUAL", action("x", "contain", "a", 5, "STOP"));
        start(pb);
        ok(send("POST", "/api/v1/playbook-automation/stop", responder, java.util.Map.of("reason", "test")));
        playbooks.processDue();
        assertThat(connector.calls("a")).isOne();
        assertThat(startRaw(pb, responder).getStatus()).isEqualTo(409);
    }
}

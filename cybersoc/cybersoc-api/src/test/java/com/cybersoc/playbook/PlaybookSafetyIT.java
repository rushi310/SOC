package com.cybersoc.playbook;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.outbox.DeliveryDeferredException;
import com.cybersoc.integration.ConnectorGateway;
import com.cybersoc.integration.connector.Connector.ActionRequest;
import com.cybersoc.integration.connector.Connector.ActionResult;
import com.jayway.jsonpath.JsonPath;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.support.TransactionTemplate;

/** The isolated executor: nothing happens unrecorded, nothing dangerous is repeated without an independent person. */
@TestPropertySource(properties = {"cybersoc.playbooks.execution-mode=isolated", "cybersoc.playbooks.action-timeout=1s",
        "cybersoc.playbooks.claim-grace=1s", "cybersoc.playbooks.lease=30s", "spring.datasource.hikari.maximum-pool-size=4"})
class PlaybookSafetyIT extends PlaybookFaultTestBase {

    @Autowired private ConnectorGateway gateway;
    @Autowired private TransactionTemplate tx;
    @Autowired private ExecutionLedger ledger;

    // ---- helpers --------------------------------------------------------------------------

    private UUID id(String run) {
        return UUID.fromString(run);
    }

    /** The worker's delays have passed. */
    private void due(String run) {
        jdbc.update("UPDATE playbook_run_steps SET next_attempt_at = now() - interval '1 second' WHERE run_id = ? AND status = 'RETRY_WAIT'", id(run));
        jdbc.update("UPDATE playbook_run_work SET due_at = now() - interval '1 second' WHERE run_id = ?", id(run));
    }

    /** The process that held the run and its claim is gone. */
    private void workerDied(String run) {
        jdbc.update("UPDATE playbook_run_work SET lease_until = now() - interval '1 second' WHERE run_id = ? AND lease_until IS NOT NULL", id(run));
        jdbc.update("UPDATE playbook_action_executions SET deadline_at = now() - interval '1 hour' WHERE run_id = ? AND status = 'CLAIMED'", id(run));
    }

    private List<String> ledger(String run) {
        return jdbc.queryForList("SELECT status || coalesce('/' || resolution, '') FROM playbook_action_executions WHERE run_id = ? ORDER BY attempt_no, claimed_at",
                String.class, id(run));
    }

    private void unknown(String target) {
        connector.behaviours.put(target, t -> ActionResult.unknown("connection lost"));
    }

    private String startedBy(String token, Object... steps) throws Exception {
        return JsonPath.read(ok(startRaw(playbook("MANUAL", steps), token)), "$.summary.id");
    }

    // ---- unknown outcomes ------------------------------------------------------------------

    @Test
    void aDestructiveActionWithAnUnknownOutcomeIsNeverRepeatedByItself() throws Exception {
        unknown("a");
        String run = start(playbook("MANUAL", action("x", "wipe", "a", 5, "CONTINUE"), action("y", "contain", "b", 1, "STOP")));
        assertThat(runStatus(run)).isEqualTo("WAITING_APPROVAL");
        assertThat(stepStatuses(run)).containsExactly("WAITING_APPROVAL", "PENDING");
        assertThat((String) JsonPath.read(run(run), "$.steps[0].error")).contains("Outcome unknown").contains("Approve = run the action again");
        for (int i = 0; i < 3; i++) {
            due(run);
            playbooks.processDue();
        }
        assertThat(connector.calls("a")).isOne();
        assertThat(connector.calls("b")).as("no later step runs").isZero();
        assertThat(ledger(run)).containsExactly("UNKNOWN");
        assertThat(audits("INTEGRATION_ACTION_REQUESTED")).isOne();
        assertThat(audits("INTEGRATION_ACTION_OUTCOME_UNKNOWN")).isOne();
        assertThat(audits("INTEGRATION_ACTION_EXECUTED")).as("never reported as executed").isZero();
        assertThat(count("SELECT count(*) FROM playbook_step_attempts WHERE tenant_id = ? AND success", tenant)).isZero();
    }

    @Test
    void onlyAnIndependentApproverMayRepeatIt() throws Exception {
        unknown("a");
        String run = startedBy(manager, action("x", "wipe", "a", 1, "STOP"));
        assertThat(decide(run, 0, true, responder, null).getStatus()).as("no playbooks.approve").isEqualTo(403);
        MockHttpServletResponse self = decide(run, 0, true, manager, null);
        assertThat(self.getStatus()).isEqualTo(409);
        assertThat(self.getContentAsString()).contains("SELF_APPROVAL");
        assertThat((Boolean) JsonPath.read(run(run), "$.capabilities.approve")).as("as seen by the initiator").isFalse();
        assertThat(connector.calls("a")).isOne();

        connector.behaviours.clear();
        ok(decide(run, 0, true, managerTwo, Map.of("note", "checked the console")));
        assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
        assertThat(connector.calls("a")).isEqualTo(2);
        assertThat(connector.calls.get(0).key()).as("the same key, so a target that knows keys could still recognise it")
                .isEqualTo(connector.calls.get(1).key());
        assertThat(ledger(run)).containsExactly("UNKNOWN/RETRY_APPROVED", "SUCCEEDED");
        assertThat(audits("PLAYBOOK_OUTCOME_RETRY_APPROVED")).isOne();
    }

    @Test
    void whoeverRetriedTheRunCannotDecideEither() throws Exception {
        connector.behaviours.put("a", t -> ActionResult.failed("refused"));
        String run = startedBy(responder, action("x", "wipe", "a", 1, "STOP"));
        unknown("a");
        ok(send("POST", "/api/v1/playbook-runs/" + run + "/retry", manager, null));
        assertThat(runStatus(run)).isEqualTo("WAITING_APPROVAL");
        assertThat(decide(run, 0, true, manager, null).getStatus()).isEqualTo(409);
        connector.behaviours.clear();
        ok(decide(run, 0, true, managerTwo, null));
        assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
        assertThat(connector.calls.get(0).key()).as("a deliberate retry after a certain failure gets a new key")
                .isNotEqualTo(connector.calls.get(1).key());
    }

    @Test
    void twoSimultaneousDecisionsRepeatItOnce() throws Exception {
        unknown("a");
        String run = start(playbook("MANUAL", action("x", "wipe", "a", 1, "STOP")));
        connector.behaviours.put("a", t -> {
            sleep(300);
            return ActionResult.ok("done", Map.of());
        });
        List<MockHttpServletResponse> answers = together(() -> decide(run, 0, true, manager, null), () -> decide(run, 0, true, managerTwo, null));
        assertThat(answers).extracting(MockHttpServletResponse::getStatus).containsExactlyInAnyOrder(200, 409);
        assertThat(connector.calls("a")).isEqualTo(2);
    }

    @Test
    void aPersonCanConfirmThatItHappened() throws Exception {
        unknown("a");
        String run = start(playbook("MANUAL", action("x", "wipe", "a", 1, "STOP"), action("y", "contain", "b", 1, "STOP")));
        assertThat(decide(run, 0, true, manager, Map.of("outcome", "EXECUTED")).getStatus()).as("needs a note").isEqualTo(400);
        ok(decide(run, 0, true, manager, Map.of("outcome", "EXECUTED", "note", "seen in the console")));
        assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
        assertThat(connector.calls("a")).as("not repeated").isOne();
        assertThat(connector.calls("b")).isOne();
        assertThat(ledger(run)).containsExactly("UNKNOWN/CONFIRMED_EXECUTED", "SUCCEEDED");
        assertThat((String) JsonPath.read(run(run), "$.steps[0].output.message")).contains("Confirmed by a person");
        assertThat(audits("PLAYBOOK_OUTCOME_CONFIRMED")).isOne();
    }

    @Test
    void rejectingEndsTheRunWithoutRepeating() throws Exception {
        unknown("a");
        String run = start(playbook("MANUAL", action("x", "wipe", "a", 1, "STOP"), action("y", "contain", "b", 1, "STOP")));
        ok(decide(run, 0, false, manager, Map.of("note", "too risky")));
        assertThat(runStatus(run)).isEqualTo("REJECTED");
        assertThat(connector.calls).hasSize(1);
        assertThat(ledger(run)).containsExactly("UNKNOWN/REJECTED");
    }

    @Test
    void aTimeoutAndAnExceptionAreUnknownToo() throws Exception {
        connector.behaviours.put("slow", t -> {
            sleep(3000);
            return ActionResult.ok("too late", Map.of());
        });
        connector.behaviours.put("bug", t -> {
            throw new IllegalStateException("bug");
        });
        assertThat(runStatus(start(playbook("MANUAL", action("x", "wipe", "slow", 3, "STOP"))))).isEqualTo("WAITING_APPROVAL");
        assertThat(runStatus(start(playbook("MANUAL", action("x", "wipe", "bug", 3, "STOP"))))).isEqualTo("WAITING_APPROVAL");
        assertThat(connector.calls("slow")).isOne();
        assertThat(connector.calls("bug")).isOne();
    }

    // ---- automatic repetition --------------------------------------------------------------

    @Test
    void setStateIsRepeatedOnlyWithAKeyHonouringConnectorAndTheSameKey() throws Exception {
        unknown("a");
        String run = start(playbook("MANUAL", action("x", "contain", "a", 5, "STOP")));
        assertThat(runStatus(run)).as("connector without key support: a person decides").isEqualTo("WAITING_APPROVAL");

        connector.honoursKeys = true;
        unknown("b");
        String second = start(playbook("MANUAL", action("x", "contain", "b", 5, "STOP")));
        assertThat(runStatus(second)).isEqualTo("RETRY_WAIT");
        connector.behaviours.clear();
        due(second);
        playbooks.processDue();
        assertThat(runStatus(second)).isEqualTo("SUCCEEDED");
        assertThat(connector.calls("b")).isEqualTo(2);
        assertThat(connector.effects("b")).as("one effect on the target").isOne();
        assertThat(ledger(second)).containsExactly("UNKNOWN/RETRIED", "SUCCEEDED");
        assertThat(connector.calls.stream().filter(c -> c.target().equals("b")).map(FaultConnector.Effect::key).distinct()).hasSize(1);
        assertThat(audits("INTEGRATION_ACTION_REQUESTED")).as("one intent per attempt").isEqualTo(3);
    }

    @Test
    void afterFifteenMinutesItIsNotRepeatedAutomatically() throws Exception {
        connector.honoursKeys = true;
        unknown("a");
        String run = start(playbook("MANUAL", action("x", "contain", "a", 5, "STOP")));
        assertThat(runStatus(run)).isEqualTo("RETRY_WAIT");
        jdbc.update("UPDATE playbook_action_executions SET claimed_at = claimed_at - interval '16 minutes' WHERE run_id = ?", id(run));
        due(run);
        playbooks.processDue();
        assertThat(runStatus(run)).isEqualTo("WAITING_APPROVAL");
        assertThat(connector.calls("a")).isOne();
    }

    @Test
    void automaticRepetitionsAreBounded() throws Exception {
        connector.honoursKeys = true;
        unknown("a");
        String run = start(playbook("MANUAL", action("x", "contain", "a", 3, "STOP")));
        for (int i = 0; i < 6; i++) {
            due(run);
            playbooks.processDue();
        }
        assertThat(connector.calls("a")).isEqualTo(3);
        assertThat(runStatus(run)).isEqualTo("WAITING_APPROVAL");
    }

    @Test
    void readOnlyActionsAreRepeated() throws Exception {
        unknown("a");
        String run = start(playbook("MANUAL", action("x", "probe", "a", 2, "STOP")));
        assertThat(runStatus(run)).isEqualTo("RETRY_WAIT");
        connector.behaviours.clear();
        due(run);
        playbooks.processDue();
        assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
    }

    @Test
    void aConnectorThatCanTellSettlesTheOutcome() throws Exception {
        unknown("a");
        connector.outcomes = key -> Optional.of(ActionResult.ok("it was executed", Map.of()));
        String run = start(playbook("MANUAL", action("x", "wipe", "a", 1, "STOP")));
        assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
        assertThat(connector.calls("a")).isOne();

        unknown("b");
        connector.outcomes = key -> Optional.of(ActionResult.failed("it was never received"));
        assertThat(runStatus(start(playbook("MANUAL", action("x", "wipe", "b", 1, "STOP"))))).isEqualTo("FAILED");
    }

    // ---- crashes ----------------------------------------------------------------------------

    @Test
    void theIntentIsCommittedBeforeTheCallAndTheCallHoldsNoTransaction() throws Exception {
        connector.behaviours.put("a", t -> ActionResult.ok(audits("INTEGRATION_ACTION_REQUESTED") + "/"
                + count("SELECT count(*) FROM playbook_action_executions WHERE tenant_id = ? AND status = 'CLAIMED'", tenant)
                + "/" + audits("INTEGRATION_ACTION_EXECUTED"), Map.of()));
        String run = start(playbook("MANUAL", action("x", "wipe", "a", 1, "STOP")));
        assertThat((String) JsonPath.read(run(run), "$.steps[0].output.message")).as("intent/claim/outcome seen during the call").isEqualTo("1/1/0");
        assertThat(connector.calls).extracting(FaultConnector.Effect::inTransaction).containsExactly(false);
    }

    @Test
    void aWorkerThatDiesDuringTheCallLeavesAnUnknownOutcomeAndALateAnswerIsUsed() throws Exception {
        CountDownLatch called = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        connector.behaviours.put("a", t -> {
            called.countDown();
            try {
                release.await(700, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return ActionResult.ok("done after all", Map.of());
        });
        String playbook = playbook("MANUAL", action("x", "wipe", "a", 1, "STOP"));
        try (ExecutorService pool = Executors.newSingleThreadExecutor()) {
            Future<String> started = pool.submit(() -> ok(startRaw(playbook, responder)));
            assertThat(called.await(10, TimeUnit.SECONDS)).isTrue();
            String run = jdbc.queryForObject("SELECT id::text FROM playbook_runs WHERE tenant_id = ?", String.class, tenant);
            workerDied(run);
            playbooks.processDue(); // another instance
            assertThat(runStatus(run)).isEqualTo("WAITING_APPROVAL");
            assertThat(ledger(run)).containsExactly("UNKNOWN");
            assertThat(connector.calls("a")).as("not executed again").isOne();
            release.countDown();
            started.get(20, TimeUnit.SECONDS);
            assertThat(stepStatuses(run)).as("the late answer settles the step").containsExactly("SUCCEEDED");
            assertThat(runStatus(run)).as("its former worker may not move the run on").isEqualTo("RUNNING");
            playbooks.processDue();
            assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
            assertThat(ledger(run)).containsExactly("UNKNOWN/LATE_RESULT");
            assertThat(audits("INTEGRATION_ACTION_OUTCOME_UNKNOWN")).isOne();
            assertThat(audits("INTEGRATION_ACTION_EXECUTED")).isOne();
        }
    }

    @Test
    void anOutcomeThatCannotBeRecordedBecomesUnknown() throws Exception {
        jdbc.execute("CREATE OR REPLACE FUNCTION test_reject_attempt() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN "
                + "IF NEW.message = 'unrecordable' THEN RAISE EXCEPTION 'test'; END IF; RETURN NEW; END $f$");
        jdbc.execute("CREATE TRIGGER test_reject BEFORE INSERT ON playbook_step_attempts FOR EACH ROW EXECUTE FUNCTION test_reject_attempt()");
        String run;
        try {
            connector.behaviours.put("a", t -> ActionResult.ok("unrecordable", Map.of()));
            run = start(playbook("MANUAL", action("x", "wipe", "a", 1, "STOP")));
            assertThat(runStatus(run)).isEqualTo("RUNNING");
            assertThat(ledger(run)).containsExactly("CLAIMED");
            due(run);
            playbooks.processDue();
            assertThat(connector.calls("a")).as("an open claim blocks every further attempt").isOne();
        } finally {
            jdbc.execute("DROP TRIGGER test_reject ON playbook_step_attempts");
            jdbc.execute("DROP FUNCTION test_reject_attempt()");
        }
        workerDied(run);
        playbooks.processDue();
        assertThat(ledger(run)).containsExactly("UNKNOWN");
        assertThat(runStatus(run)).isEqualTo("WAITING_APPROVAL");
        assertThat(connector.calls("a")).isOne();
        assertThat(audits("INTEGRATION_ACTION_REQUESTED")).as("the attempt is on record").isOne();
    }

    @Test
    void aRunThatWasOnlyCreatedIsExecutedAfterARestart() throws Exception {
        playbook("ALERT", action("x", "contain", "a", 1, "STOP"), action("y", "contain", "b", 1, "STOP"));
        UUID alert = jdbc.queryForObject("INSERT INTO alerts (tenant_id, title, severity, status, source) VALUES (?, 't', 'HIGH', 'NEW', 'Test') RETURNING id", UUID.class, tenant);
        assertThat(playbooks.onAlert(tenant, alert, "ALT-1", "t", "HIGH", "Test", null, null)).isOne();
        assertThat(connector.calls).as("only enqueued").isEmpty();
        together(playbooks::processDue, playbooks::processDue);
        assertThat(connector.calls).hasSize(2);
        assertThat(jdbc.queryForObject("SELECT status FROM playbook_runs WHERE tenant_id = ?", String.class, tenant)).isEqualTo("SUCCEEDED");
    }

    @Test
    void historyOfAnExecutedActionSurvivesALaterFailure() throws Exception {
        connector.behaviours.put("second", t -> ActionResult.failed("no"));
        String run = start(playbook("MANUAL", action("one", "contain", "first", 1, "STOP"), action("two", "contain", "second", 1, "STOP")));
        assertThat(runStatus(run)).isEqualTo("FAILED");
        assertThat(ledger(run)).containsExactlyInAnyOrder("SUCCEEDED", "FAILED");
        assertThat(audits("INTEGRATION_ACTION_REQUESTED")).isEqualTo(2);
        assertThat(audits("INTEGRATION_ACTION_EXECUTED")).isEqualTo(2);
    }

    @Test
    void internalErrorsAreBounded() throws Exception {
        connector.behaviours.put("a", t -> ActionResult.retryable("later"));
        String run = start(playbook("MANUAL", action("x", "contain", "a", 5, "STOP")));
        jdbc.update("UPDATE playbook_runs SET steps = '[]' WHERE id = ?", id(run)); // a damaged snapshot
        for (int i = 0; i < 12; i++) {
            due(run);
            playbooks.processDue();
        }
        assertThat(jdbc.queryForObject("SELECT status FROM playbook_runs WHERE id = ?", String.class, id(run))).isEqualTo("FAILED");
        assertThat(jdbc.queryForObject("SELECT error FROM playbook_runs WHERE id = ?", String.class, id(run))).contains("Internal error");
        assertThat(connector.calls("a")).isOne();
    }

    // ---- cancel ------------------------------------------------------------------------------

    @Test
    void cancellingDuringACallKeepsTheOutcomeAndRunsNothingElse() throws Exception {
        CountDownLatch called = new CountDownLatch(1);
        connector.behaviours.put("a", t -> {
            called.countDown();
            sleep(500);
            return ActionResult.ok("done", Map.of());
        });
        String playbook = playbook("MANUAL", action("x", "wipe", "a", 1, "STOP"), action("y", "contain", "b", 1, "STOP"));
        try (ExecutorService pool = Executors.newSingleThreadExecutor()) {
            Future<String> started = pool.submit(() -> ok(startRaw(playbook, responder)));
            assertThat(called.await(10, TimeUnit.SECONDS)).isTrue();
            String run = jdbc.queryForObject("SELECT id::text FROM playbook_runs WHERE tenant_id = ?", String.class, tenant);
            ok(send("POST", "/api/v1/playbook-runs/" + run + "/cancel", manager, null));
            started.get(20, TimeUnit.SECONDS);
            assertThat(runStatus(run)).isEqualTo("CANCELLED");
            assertThat(connector.calls("b")).isZero();
            assertThat(ledger(run)).containsExactly("SUCCEEDED");
            assertThat(audits("INTEGRATION_ACTION_EXECUTED")).isOne();
        }
    }

    // ---- pausing -----------------------------------------------------------------------------

    @Test
    void suspendingTheTenantBetweenStepsPausesTheRun() throws Exception {
        connector.behaviours.put("a", t -> {
            suspend(tenant);
            return ActionResult.ok("done", Map.of());
        });
        String playbook = playbook("MANUAL", action("x", "contain", "a", 1, "STOP"), action("y", "contain", "b", 1, "STOP"));
        startRaw(playbook, responder);
        String run = jdbc.queryForObject("SELECT id::text FROM playbook_runs WHERE tenant_id = ?", String.class, tenant);
        due(run);
        playbooks.processDue();
        assertThat(connector.calls("b")).isZero();
        assertThat(ledger(run)).as("what happened before is kept").containsExactly("SUCCEEDED");
        assertThat(jdbc.queryForObject("SELECT status FROM playbook_runs WHERE id = ?", String.class, id(run))).isEqualTo("RUNNING");
        reactivate(tenant);
        due(run);
        playbooks.processDue();
        assertThat(connector.calls("b")).isOne();
        assertThat(jdbc.queryForObject("SELECT status FROM playbook_runs WHERE id = ?", String.class, id(run))).isEqualTo("SUCCEEDED");
    }

    @Test
    void workThatWaitedTooLongIsNotExecuted() throws Exception {
        connector.behaviours.put("a", t -> ActionResult.retryable("later"));
        String run = start(playbook("MANUAL", action("x", "contain", "a", 5, "CONTINUE"), action("y", "contain", "b", 1, "STOP")));
        jdbc.update("UPDATE playbook_run_work SET progress_at = now() - interval '25 hours' WHERE run_id = ?", id(run));
        due(run);
        playbooks.processDue();
        assertThat(runStatus(run)).isEqualTo("FAILED");
        assertThat(connector.calls("a")).isOne();
        assertThat(connector.calls("b")).isZero();
        connector.behaviours.clear();
        ok(send("POST", "/api/v1/playbook-runs/" + run + "/retry", manager, null));
        assertThat(runStatus(run)).as("a person may still want it").isEqualTo("SUCCEEDED");
    }

    @Test
    void theEmergencyStopHoldsEverythingInThisTenantOnly() throws Exception {
        connector.behaviours.put("a", t -> ActionResult.retryable("later"));
        String pb = playbook("MANUAL", action("x", "contain", "a", 5, "STOP"));
        String waiting = start(pb);
        String gate = start(playbook("MANUAL", approval(), action("x", "contain", "c", 1, "STOP")));
        connector.behaviours.clear();

        assertThat(send("POST", "/api/v1/playbook-automation/stop", responder, Map.of()).getStatus()).as("needs a reason").isEqualTo(400);
        ok(send("POST", "/api/v1/playbook-automation/stop", responder, Map.of("reason", "runaway playbook")));
        due(waiting);
        playbooks.processDue();
        assertThat(connector.calls("a")).isOne();
        MockHttpServletResponse refused = startRaw(pb, responder);
        assertThat(refused.getStatus()).isEqualTo(409);
        assertThat(refused.getContentAsString()).contains("AUTOMATION_STOPPED");
        assertThat(decide(gate, 0, true, manager, null).getStatus()).isEqualTo(409);
        assertThat(runStatus(waiting)).isEqualTo("RETRY_WAIT");

        UUID other = newTenant();
        String otherManager = accessToken(newUser(other, "SOC_MANAGER"));
        assertThat((Boolean) JsonPath.read(ok(send("GET", "/api/v1/playbook-automation", otherManager, null)), "$.stopped")).isFalse();

        assertThat(send("POST", "/api/v1/playbook-automation/resume", responder, Map.of("reason", "x")).getStatus())
                .as("resuming needs playbooks.approve").isEqualTo(403);
        ok(send("POST", "/api/v1/playbook-automation/resume", manager, Map.of("reason", "fixed")));
        due(waiting);
        playbooks.processDue();
        assertThat(runStatus(waiting)).isEqualTo("SUCCEEDED");
        assertThat(audits("PLAYBOOK_AUTOMATION_STOPPED")).isOne();
        assertThat(audits("PLAYBOOK_AUTOMATION_RESUMED")).isOne();
    }

    // ---- outbox, modes, resources --------------------------------------------------------------

    @Test
    void theOutboxOnlyEnqueuesAndDefersForASuspendedTenant() throws Exception {
        playbook("ALERT", action("x", "contain", "a", 1, "STOP"));
        UUID alert = jdbc.queryForObject("INSERT INTO alerts (tenant_id, title, severity, status, source) VALUES (?, 't', 'HIGH', 'NEW', 'Test') RETURNING id", UUID.class, tenant);
        suspend(tenant);
        assertThatThrownBy(() -> playbooks.onAlertOnce(tenant, alert, "ALT-1", "t", "HIGH", "Test", null, null))
                .isInstanceOf(DeliveryDeferredException.class);
        reactivate(tenant);
        tx.executeWithoutResult(s -> playbooks.onAlertOnce(tenant, alert, "ALT-1", "t", "HIGH", "Test", null, null));
        tx.executeWithoutResult(s -> playbooks.onAlertOnce(tenant, alert, "ALT-1", "t", "HIGH", "Test", null, null));
        assertThat(connector.calls).isEmpty();
        playbooks.processDue();
        assertThat(connector.calls("a")).isOne();
    }

    @Test
    void aRunOfTheLegacyExecutorContinuesHere() throws Exception {
        String run = start(playbook("MANUAL", approval(), action("x", "contain", "a", 1, "STOP")));
        jdbc.update("DELETE FROM playbook_run_work WHERE run_id = ?", id(run)); // as if created in legacy mode
        ok(decide(run, 0, true, manager, null));
        assertThat(runStatus(run)).isEqualTo("SUCCEEDED");
        assertThat(ledger(run)).containsExactly("SUCCEEDED");
    }

    @Test
    void aRunHasOneWorkerAtATimeUntilItsLeaseEnds() throws Exception {
        String run = start(playbook("MANUAL", approval()));
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        Instant now = Instant.now();
        assertThat(ledger.acquire(id(run), first, now, now.plusSeconds(30))).isTrue();
        assertThat(ledger.acquire(id(run), second, now, now.plusSeconds(30))).as("held").isFalse();
        ledger.release(id(run), second);
        assertThat(ledger.acquire(id(run), second, now, now.plusSeconds(30))).as("only the holder can release").isFalse();
        assertThat(ledger.acquire(id(run), second, now.plusSeconds(31), now.plusSeconds(60))).as("after the lease").isTrue();
        ledger.renew(id(run), first, now.plusSeconds(600));
        assertThat(ledger.acquire(id(run), first, now.plusSeconds(61), now.plusSeconds(90))).as("the former holder cannot renew").isTrue();
    }

    @Test
    void theGatewayRefusesToWorkInsideATransaction() {
        ConnectorGateway.Prepared prepared = tx.execute(s -> gateway.prepare(tenant, UUID.fromString(integration), "wipe"));
        assertThatThrownBy(() -> tx.execute(s -> gateway.call(prepared, Map.of("target", "a"),
                new ActionRequest("k", 1, Instant.now().plusSeconds(1))))).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> tx.execute(s -> gateway.reconcile(prepared, "k"))).isInstanceOf(IllegalStateException.class);
        assertThat(connector.calls).isEmpty();
        assertThat(prepared.toString()).doesNotContain("secret");
    }

    @Test
    void slowConnectorsDoNotUseUpTheConnectionPool() throws Exception {
        connector.behaviours.put("slow", t -> {
            sleep(800);
            return ActionResult.ok("done", Map.of());
        });
        String pb = playbook("MANUAL", action("x", "contain", "slow", 1, "STOP"));
        try (ExecutorService pool = Executors.newFixedThreadPool(8)) {
            List<Future<MockHttpServletResponse>> started = new java.util.ArrayList<>();
            for (int i = 0; i < 8; i++) {
                started.add(pool.submit(() -> startRaw(pb, responder))); // twice the pool size
            }
            sleep(300);
            long begin = System.nanoTime();
            ok(send("GET", "/api/v1/playbooks", manager, null));
            assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - begin)).isLessThan(700);
            for (Future<MockHttpServletResponse> f : started) {
                assertThat(f.get(30, TimeUnit.SECONDS).getStatus()).isEqualTo(201);
            }
        }
    }

    @Test
    void theLedgerRefusesASecondOpenAttemptAndASecondSuccess() throws Exception {
        String run = start(playbook("MANUAL", action("x", "contain", "a", 1, "STOP")));
        String copy = """
                INSERT INTO playbook_action_executions (id, tenant_id, run_id, run_step_id, attempt_no, generation, integration_id, action,
                    safety, idempotency_key, honours_keys, params_hash, status, claim_token, claimed_by, claimed_at, deadline_at, finished_at)
                SELECT gen_random_uuid(), tenant_id, run_id, run_step_id, ?, generation, integration_id, action, safety, idempotency_key,
                    honours_keys, params_hash, ?, gen_random_uuid(), 't', now(), now(), %s FROM playbook_action_executions WHERE run_id = ? LIMIT 1""";
        assertThatThrownBy(() -> jdbc.update(copy.formatted("now()"), 90, "SUCCEEDED", id(run))).hasMessageContaining("uq_playbook_action_executions_success");
        jdbc.update(copy.formatted("NULL"), 91, "CLAIMED", id(run));
        assertThatThrownBy(() -> jdbc.update(copy.formatted("NULL"), 92, "CLAIMED", id(run))).hasMessageContaining("uq_playbook_action_executions_open");
        UUID other = newTenant();
        assertThatThrownBy(() -> jdbc.update("UPDATE playbook_action_executions SET tenant_id = ? WHERE run_id = ?", other, id(run)))
                .as("no row can point to another tenant's run").isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
    }
}

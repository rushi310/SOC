package com.cybersoc.playbook;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.integration.IntegrationService;
import com.cybersoc.integration.connector.Connector.ActionResult;
import com.cybersoc.playbook.PlaybookDefinition.Step;
import com.cybersoc.playbook.PlaybookEnums.OnFailure;
import com.cybersoc.playbook.PlaybookEnums.RunStatus;
import com.cybersoc.playbook.PlaybookEnums.StepStatus;
import com.cybersoc.playbook.PlaybookEnums.TriggerType;
import com.cybersoc.security.ClientInfo;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import java.time.Clock;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/**
 * Runs playbooks, step by step, in the caller's transaction:
 * <ul>
 *   <li>ACTION: parameters are filled from the run's variables and the connector action runs through
 *       {@link IntegrationService} (SIMULATED). A transient failure is retried after {@code backoff × 2^(n-1)}
 *       seconds while attempts remain (the run waits in RETRY_WAIT; the scheduler resumes it). A permanent failure, or
 *       the last attempt, fails the step: the run stops, or continues when the step says {@code onFailure: CONTINUE}.</li>
 *   <li>APPROVAL: the run waits until someone with playbooks.approve, other than the person who started it, approves
 *       (the run continues) or rejects (the run ends REJECTED).</li>
 *   <li>NOTIFY: the message is filled and recorded (SIMULATED: nothing is sent).</li>
 * </ul>
 * Every attempt is stored, and every run start, decision and end is audited.
 */
@Component
class PlaybookExecutor {

    static final String AUDIT_TARGET = "playbook_run";

    /** Who is acting: a user, or nobody for automatic runs and the scheduler. */
    record Actor(UUID userId, String email) {
        static final Actor SYSTEM = new Actor(null, null);
    }

    private final PlaybookRunRepository runs;
    private final PlaybookRunStepRepository runSteps;
    private final PlaybookQueryRepository queries;
    private final IntegrationService integrations;
    private final AuditService audit;
    private final ObjectMapper json;
    private final EntityManager entityManager;
    private final Clock clock;

    PlaybookExecutor(PlaybookRunRepository runs, PlaybookRunStepRepository runSteps, PlaybookQueryRepository queries,
                     IntegrationService integrations, AuditService audit, ObjectMapper json, EntityManager entityManager,
                     Clock clock) {
        this.runs = runs;
        this.runSteps = runSteps;
        this.queries = queries;
        this.integrations = integrations;
        this.audit = audit;
        this.json = json;
        this.entityManager = entityManager;
        this.clock = clock;
    }

    /** Legacy mode: creates the run and executes it in the caller's transaction. */
    PlaybookRun start(Playbook playbook, TriggerType trigger, UUID alertId, Map<String, String> context, Actor actor) {
        PlaybookRun run = create(playbook, trigger, alertId, context, actor);
        advance(run, actor);
        return run;
    }

    /** Creates the run and its steps without executing anything. */
    PlaybookRun create(Playbook playbook, TriggerType trigger, UUID alertId, Map<String, String> context, Actor actor) {
        PlaybookRun run = runs.saveAndFlush(new PlaybookRun(playbook, trigger, alertId, context, actor.userId(), clock.instant()));
        entityManager.refresh(run); // loads the database-generated reference (RUN-000123)
        List<Step> steps = steps(playbook.getSteps());
        for (int i = 0; i < steps.size(); i++) {
            runSteps.save(new PlaybookRunStep(run, i, steps.get(i)));
        }
        runSteps.flush();
        record(run, actor, "PLAYBOOK_RUN_STARTED", Map.of("playbook", playbook.getReference(), "trigger", trigger.name()));
        return run;
    }

    /** Legacy mode: runs steps until the run finishes or has to wait (approval, retry delay). */
    void advance(PlaybookRun run, Actor actor) {
        List<Step> definitions = steps(runDefinitions(run));
        Instant now = clock.instant();
        int failedButContinued = 0;
        for (PlaybookRunStep state : runSteps.findByRunIdOrderByStepIndex(run.getId())) {
            if (state.getStatus() == StepStatus.FAILED) {
                failedButContinued++;
            }
            if (state.getStatus().finished()) {
                continue;
            }
            Step step = definitions.get(state.getStepIndex());
            if (state.getStatus() == StepStatus.WAITING_APPROVAL) {
                setStatus(run, RunStatus.WAITING_APPROVAL);
                return;
            }
            if (state.getStatus() == StepStatus.RETRY_WAIT && state.getNextAttemptAt().isAfter(now)) {
                setStatus(run, RunStatus.RETRY_WAIT);
                return;
            }
            setStatus(run, RunStatus.RUNNING);
            switch (step.type()) {
                case APPROVAL -> {
                    requestApproval(run, state, step, actor);
                    return;
                }
                case NOTIFY -> {
                    if (!notify(run, state, step, actor)) {
                        return;
                    }
                    if (state.getStatus() == StepStatus.FAILED) {
                        failedButContinued++;
                    }
                }
                case ACTION -> {
                    if (!runAction(run, state, step, actor, now)) {
                        return;
                    }
                    if (state.getStatus() == StepStatus.FAILED) {
                        failedButContinued++;
                    }
                }
            }
        }
        succeed(run, failedButContinued, actor);
    }

    // ---- shared with the isolated executor -------------------------------------------------

    void succeed(PlaybookRun run, int failedButContinued, Actor actor) {
        String note = failedButContinued == 0 ? null : failedButContinued + " step(s) failed and were skipped (continue on failure)";
        run.moveTo(RunStatus.SUCCEEDED, note, clock.instant());
        record(run, actor, "PLAYBOOK_RUN_SUCCEEDED", note == null ? Map.of() : Map.of("note", note));
    }

    void requestApproval(PlaybookRun run, PlaybookRunStep state, Step step, Actor actor) {
        state.waitForApproval(clock.instant());
        setStatus(run, RunStatus.WAITING_APPROVAL);
        record(run, actor, "PLAYBOOK_APPROVAL_REQUESTED", Map.of("step", step.name()));
    }

    /** Records the simulated notification. @return true to go on (also when the step failed and continues) */
    boolean notify(PlaybookRun run, PlaybookRunStep state, Step step, Actor actor) {
        Instant now = clock.instant();
        int attemptNo = queries.nextAttemptNo(state.getId());
        state.startAttempt(now);
        try {
            String message = PlaybookDefinition.render(step.message(), run.getContext());
            String summary = "SIMULATED: " + step.channel() + " notification recorded (nothing was sent): " + message;
            queries.recordAttempt(run.getTenantId(), state.getId(), attemptNo, true, false, summary, now, clock.instant());
            state.succeed(Map.of("channel", step.channel(), "message", message, "simulated", true), clock.instant());
            return true;
        } catch (IllegalArgumentException e) {
            queries.recordAttempt(run.getTenantId(), state.getId(), attemptNo, false, false, e.getMessage(), now, clock.instant());
            return handleFailure(run, state, step, e.getMessage(), actor);
        }
    }

    /** An action that waited too long (suspended tenant, stopped worker) is not executed any more without a person. */
    void failStale(PlaybookRun run, PlaybookRunStep state, Step step, Actor actor) {
        String reason = "Not executed: it was pending for too long. Retry the run if the action is still wanted.";
        state.fail(reason, clock.instant());
        run.moveTo(RunStatus.FAILED, "Step " + (state.getStepIndex() + 1) + " (" + step.name() + ") failed: " + reason, clock.instant());
        record(run, actor, "PLAYBOOK_RUN_FAILED", Map.of("step", step.name(), "reason", reason));
    }

    void giveUp(PlaybookRun run, String reason) {
        Instant now = clock.instant();
        runSteps.findByRunIdOrderByStepIndex(run.getId()).stream().filter(s -> !s.getStatus().finished()).findFirst()
                .ifPresent(s -> s.fail(reason, now));
        run.moveTo(RunStatus.FAILED, reason, now);
        record(run, Actor.SYSTEM, "PLAYBOOK_RUN_FAILED", Map.of("reason", reason));
    }

    /** Ends the run without repeating an action whose outcome is unknown. */
    void reject(PlaybookRun run, PlaybookRunStep step, String note, Instant now) {
        cancelRemaining(run, now);
        run.moveTo(RunStatus.REJECTED, "Step " + (step.getStepIndex() + 1) + " (" + step.getName() + "): outcome unknown, not repeated"
                + (note == null || note.isBlank() ? "" : ": " + note.trim()), now);
    }

    /** @return true to go on with the next step, false when the run waits or stopped */
    private boolean runAction(PlaybookRun run, PlaybookRunStep state, Step step, Actor actor, Instant now) {
        int attemptNo = queries.nextAttemptNo(state.getId());
        int attempt = state.startAttempt(now);
        Map<String, String> params = new LinkedHashMap<>();
        try {
            step.params().forEach((k, v) -> params.put(k, PlaybookDefinition.render(v, run.getContext())));
        } catch (IllegalArgumentException e) {
            queries.recordAttempt(run.getTenantId(), state.getId(), attemptNo, false, false, e.getMessage(), now, clock.instant());
            return handleFailure(run, state, step, e.getMessage(), actor);
        }
        ActionResult result = integrations.execute(run.getTenantId(), step.integrationId(), step.action(), params, attempt,
                actor.userId(), actor.email(), "playbook " + run.getReference());
        Instant done = clock.instant();
        queries.recordAttempt(run.getTenantId(), state.getId(), attemptNo, result.success(), result.transientFailure(),
                result.message(), now, done);
        if (result.success()) {
            Map<String, Object> output = new HashMap<>(result.output());
            output.put("message", result.message());
            output.put("simulated", true);
            state.succeed(output, done);
            return true;
        }
        if (result.transientFailure() && state.canRetry()) {
            long delay = (long) step.backoff() * (1L << Math.min(10, attempt - 1));
            state.retryAt(done.plusSeconds(delay), result.message());
            setStatus(run, RunStatus.RETRY_WAIT);
            return false;
        }
        String reason = result.transientFailure() ? result.message() + " (no attempts left)" : result.message();
        return handleFailure(run, state, step, reason, actor);
    }

    /** Fails the step; the run stops unless the step continues on failure. @return true to go on */
    boolean handleFailure(PlaybookRun run, PlaybookRunStep state, Step step, String reason, Actor actor) {
        state.fail(reason, clock.instant());
        if (step.failure() == OnFailure.CONTINUE) {
            return true;
        }
        String error = "Step " + (state.getStepIndex() + 1) + " (" + step.name() + ") failed: " + reason;
        run.moveTo(RunStatus.FAILED, error, clock.instant());
        record(run, actor, "PLAYBOOK_RUN_FAILED", Map.of("step", step.name(), "reason", reason));
        return false;
    }

    // ---- decisions and control ---------------------------------------------------------

    PlaybookRunStep step(PlaybookRun run, UUID stepId) {
        return runSteps.findByIdAndRunId(stepId, run.getId())
                .orElseThrow(() -> new com.cybersoc.common.exception.ResourceNotFoundException("Run step", stepId));
    }

    /** Decides an approval step. The caller moves an approved run on. */
    void decide(PlaybookRun run, PlaybookRunStep step, boolean approve, String note, Actor actor) {
        if (step.getStatus() != StepStatus.WAITING_APPROVAL) {
            throw Conflicts.invalidTransition("a run step", step.getStatus(), approve ? "approve" : "reject");
        }
        if (Objects.equals(run.getStartedBy(), actor.userId())) {
            throw new BusinessException(HttpStatus.CONFLICT, "SELF_APPROVAL",
                    "You started this run, so someone else must decide its approval (four-eyes).");
        }
        Instant now = clock.instant();
        step.decide(approve, actor.userId(), blankToNull(note), now);
        record(run, actor, approve ? "PLAYBOOK_STEP_APPROVED" : "PLAYBOOK_STEP_REJECTED",
                note == null || note.isBlank() ? Map.of("step", step.getName()) : Map.of("step", step.getName(), "note", note.trim()));
        if (approve) {
            setStatus(run, RunStatus.RUNNING);
        } else {
            cancelRemaining(run, now);
            run.moveTo(RunStatus.REJECTED, "Approval rejected" + (note == null || note.isBlank() ? "" : ": " + note.trim()), now);
        }
    }

    void cancel(PlaybookRun run, Actor actor) {
        Instant now = clock.instant();
        cancelRemaining(run, now);
        run.moveTo(RunStatus.CANCELLED, "Cancelled by a user", now);
        record(run, actor, "PLAYBOOK_RUN_CANCELLED", Map.of());
    }

    /** Prepares a FAILED run to resume from the step that stopped it, with a fresh set of attempts. The caller moves it on. */
    void retry(PlaybookRun run, Actor actor) {
        if (run.getStatus() != RunStatus.FAILED) {
            throw Conflicts.invalidTransition("a playbook run", run.getStatus(), "retry");
        }
        // A failed run ends at the step that stopped it: the last failed one (earlier ones continued on failure).
        PlaybookRunStep failed = runSteps.findByRunIdOrderByStepIndex(run.getId()).stream()
                .filter(x -> x.getStatus() == StepStatus.FAILED).reduce((a, b) -> b)
                .orElseThrow(() -> Conflicts.invalidTransition("a playbook run", run.getStatus(), "retry"));
        failed.reset();
        run.resume();
        record(run, actor, "PLAYBOOK_RUN_RETRIED", Map.of("step", failed.getName()));
    }

    private void cancelRemaining(PlaybookRun run, Instant now) {
        for (PlaybookRunStep step : runSteps.findByRunIdOrderByStepIndex(run.getId())) {
            if (!step.getStatus().finished()) {
                step.cancel(now);
            }
        }
    }

    // ---- helpers -----------------------------------------------------------------------

    void setStatus(PlaybookRun run, RunStatus status) {
        if (run.getStatus() != status) {
            run.moveTo(status, null, clock.instant());
        }
    }

    private static List<Map<String, Object>> runDefinitions(PlaybookRun run) {
        return run.stepsSnapshot();
    }

    List<Step> steps(List<Map<String, Object>> raw) {
        return json.convertValue(raw, new TypeReference<List<Step>>() {});
    }

    void record(PlaybookRun run, Actor actor, String action, Map<String, Object> details) {
        Map<String, Object> all = new HashMap<>(details);
        all.put("reference", run.getReference());
        all.put("playbook", run.getPlaybookName());
        audit.record(new AuditEvent(run.getTenantId(), actor.userId(), actor.email(), action, AuditLog.Outcome.SUCCESS,
                AUDIT_TARGET, run.getId().toString(), actor.userId() == null ? ClientInfo.unknown() : ClientInfo.current(), all));
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }
}

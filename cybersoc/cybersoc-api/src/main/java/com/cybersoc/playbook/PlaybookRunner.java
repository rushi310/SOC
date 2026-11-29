package com.cybersoc.playbook;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.common.scheduling.JobLocks;
import com.cybersoc.integration.ConnectorGateway;
import com.cybersoc.integration.ConnectorGateway.Kind;
import com.cybersoc.integration.ConnectorGateway.Outcome;
import com.cybersoc.integration.ConnectorGateway.Prepared;
import com.cybersoc.integration.connector.ActionSafety;
import com.cybersoc.integration.connector.Connector.ActionRequest;
import com.cybersoc.playbook.ExecutionLedger.Execution;
import com.cybersoc.playbook.ExecutionLedger.Work;
import com.cybersoc.playbook.PlaybookDefinition.Step;
import com.cybersoc.playbook.PlaybookEnums.DecisionOutcome;
import com.cybersoc.playbook.PlaybookEnums.RunStatus;
import com.cybersoc.playbook.PlaybookEnums.StepStatus;
import com.cybersoc.playbook.PlaybookEnums.StepType;
import com.cybersoc.playbook.PlaybookExecutor.Actor;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PreDestroy;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The isolated executor. A run moves in short transactions that all lock its row; connectors are called between them:
 * <ol>
 *   <li><b>claim</b>: checks that the run may act (tenant, emergency stop, state), writes the ledger row and the audit of the
 *       intent, commits;</li>
 *   <li><b>call</b>: outside any transaction, with an idempotency key and a deadline;</li>
 *   <li><b>record</b>: ledger, attempt, audit of the outcome and the run's next state, atomically.</li>
 * </ol>
 * If the process dies after a claim, nobody knows whether the action happened. {@link #recoverAbandoned} then records an
 * UNKNOWN outcome, which is never taken for success and, unless repeating is provably harmless, waits for an independent
 * person. Exactly-once is impossible without the target's help; this guarantees that nothing happens unrecorded and that
 * nothing dangerous is repeated without a decision.
 */
@Component
class PlaybookRunner {

    private static final Logger log = LoggerFactory.getLogger(PlaybookRunner.class);
    private static final int RECORD_TRIES = 3;
    private static final int PARALLEL_RUNS = 8;
    private static final int BATCH = 50;
    private static final Duration STOP_WAIT = Duration.ofSeconds(15);

    /** Everything a call needs, read in the claim's transaction. */
    private record Call(UUID executionId, Prepared prepared, Map<String, String> params, ActionRequest request) {}

    private final PlaybookRunRepository runs;
    private final PlaybookRunStepRepository runSteps;
    private final PlaybookQueryRepository queries;
    private final PlaybookExecutor executor;
    private final ConnectorGateway gateway;
    private final ExecutionLedger ledger;
    private final AutomationControl control;
    private final PlaybookProperties properties;
    private final TransactionTemplate transactions;
    private final JobLocks instance;
    private final MeterRegistry metrics;
    private final Clock clock;
    private final boolean workerEnabled;
    private final AtomicLong unresolved = new AtomicLong();
    private final AtomicLong openClaims = new AtomicLong();
    private final AtomicInteger active = new AtomicInteger();
    private volatile boolean stopping;

    @SuppressWarnings("java:S107")
    PlaybookRunner(PlaybookRunRepository runs, PlaybookRunStepRepository runSteps, PlaybookQueryRepository queries,
                   PlaybookExecutor executor, ConnectorGateway gateway, ExecutionLedger ledger, AutomationControl control,
                   PlaybookProperties properties, PlatformTransactionManager transactionManager, JobLocks instance,
                   MeterRegistry metrics, Clock clock,
                   @Value("${cybersoc.playbooks.scheduler.enabled:false}") boolean workerEnabled) {
        this.runs = runs;
        this.runSteps = runSteps;
        this.queries = queries;
        this.executor = executor;
        this.gateway = gateway;
        this.ledger = ledger;
        this.control = control;
        this.properties = properties;
        this.transactions = new TransactionTemplate(transactionManager);
        this.transactions.setPropagationBehavior(TransactionTemplate.PROPAGATION_REQUIRES_NEW);
        this.instance = instance;
        this.metrics = metrics;
        this.clock = clock;
        this.workerEnabled = workerEnabled;
        Gauge.builder("cybersoc.playbooks.outcomes.unresolved", unresolved, AtomicLong::get)
                .description("Actions whose outcome is unknown and undecided").register(metrics);
        Gauge.builder("cybersoc.playbooks.claims.open", openClaims, AtomicLong::get)
                .description("Actions being executed or abandoned").register(metrics);
    }

    /** On a normal stop, calls in progress are recorded instead of becoming unknown outcomes. */
    @PreDestroy
    void stop() {
        stopping = true;
        Instant until = clock.instant().plus(STOP_WAIT);
        while (active.get() > 0 && clock.instant().isBefore(until)) {
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
        if (active.get() > 0) {
            log.warn("{} playbook run(s) still execute an action; the recovery settles them", active.get());
        }
    }

    // ---- entry points --------------------------------------------------------------------

    boolean owns(UUID runId) {
        return ledger.owns(runId);
    }

    /** In the caller's transaction. {@code initiatedBy}: who started or retried the run, null to keep the known one. */
    void enqueue(PlaybookRun run, UUID initiatedBy, Actor actor) {
        ledger.enqueue(run.getTenantId(), run.getId(), initiatedBy, actor, clock.instant());
    }

    /** Who triggered the run's current execution (start or retry); null if unknown or automatic. */
    UUID initiator(UUID runId) {
        return ledger.work(runId).map(Work::initiatedBy).orElse(null);
    }

    /** After an automatic run was committed: continue soon, on another thread, if this instance runs the worker. */
    void nudge(UUID runId) {
        if (workerEnabled) {
            Thread.ofVirtual().name("playbook-", 0).start(() -> drive(runId, properties.workerBudget()));
        }
    }

    /**
     * Moves the run on until it finishes, waits, pauses or the budget is used. Does nothing if another worker holds it. Never
     * throws for an internal error: the run stays where it is and the worker tries again, a limited number of times.
     */
    void drive(UUID runId, Duration budget) {
        UUID token = UUID.randomUUID();
        Instant start = clock.instant();
        try {
            if (!Boolean.TRUE.equals(transactions.execute(s -> ledger.acquire(runId, token, start, start.plus(properties.lease()))))) {
                return;
            }
        } catch (RuntimeException e) {
            log.warn("Playbook run {} could not be taken", runId, e);
            return;
        }
        try {
            active.incrementAndGet();
            do {
                if (stopping) {
                    return; // between two steps; another instance, or this one after its restart, goes on
                }
                Call call = transactions.execute(s -> claimNext(runId, token));
                if (call == null) {
                    return;
                }
                Outcome outcome = gateway.call(call.prepared(), call.params(), call.request());
                if (outcome.kind() == Kind.UNKNOWN) {
                    outcome = gateway.reconcile(call.prepared(), call.request().idempotencyKey()).orElse(outcome);
                }
                if (!recordReliably(call.executionId(), outcome)) {
                    return; // finished, waits for a person, or for the worker's next round (retries)
                }
            } while (clock.instant().isBefore(start.plus(budget)));
        } catch (RuntimeException e) {
            internalError(runId, e);
        } finally {
            active.decrementAndGet();
            try {
                transactions.executeWithoutResult(s -> ledger.release(runId, token));
            } catch (RuntimeException e) {
                log.warn("The lease of playbook run {} ends by itself", runId, e);
            }
        }
    }

    /** Worker round: settles abandoned claims, then moves every due run. Returns the number of runs worked on. */
    int work() {
        recoverAbandoned();
        List<UUID> due = transactions.execute(s -> ledger.dueRuns(clock.instant(), BATCH));
        Semaphore limit = new Semaphore(PARALLEL_RUNS);
        List<Thread> threads = new ArrayList<>();
        for (UUID runId : due == null ? List.<UUID>of() : due) {
            limit.acquireUninterruptibly();
            threads.add(Thread.ofVirtual().name("playbook-", 0).start(() -> {
                try {
                    drive(runId, properties.workerBudget());
                } finally {
                    limit.release();
                }
            }));
        }
        for (Thread t : threads) {
            try {
                t.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        transactions.executeWithoutResult(s -> {
            unresolved.set(ledger.countUnresolved());
            openClaims.set(ledger.countOpenClaims());
        });
        return threads.size();
    }

    /** Claims whose worker died or hung: ask the connector if it can tell, otherwise the outcome is unknown. */
    int recoverAbandoned() {
        List<Execution> abandoned = transactions.execute(s -> ledger.abandoned(clock.instant().minus(properties.claimGrace()), BATCH));
        for (Execution e : abandoned == null ? List.<Execution>of() : abandoned) {
            try {
                Prepared prepared = transactions.execute(s -> control.mayAct(e.tenantId())
                        ? gateway.prepare(e.tenantId(), e.integrationId(), e.action()) : null);
                Outcome outcome = (prepared == null ? java.util.Optional.<Outcome>empty() : gateway.reconcile(prepared, e.key()))
                        .orElse(Outcome.unknown("The server stopped before the outcome was recorded."));
                transactions.executeWithoutResult(s -> {
                    record(e.id(), outcome);
                    // Its worker is gone or hopelessly late: do not make the run wait for the rest of the lease. If the worker
                    // does come back, its token no longer matches and it cannot move the run.
                    ledger.release(e.runId(), e.claimToken());
                });
                log.warn("Abandoned action {} of playbook run {} settled as {}", e.action(), e.runId(), outcome.kind());
            } catch (RuntimeException ex) {
                log.warn("Abandoned action {} could not be settled", e.id(), ex);
            }
        }
        return abandoned == null ? 0 : abandoned.size();
    }

    // ---- 1. claim ------------------------------------------------------------------------

    /** Advances the run without external calls; returns the next call, or null when there is nothing to call now. */
    private Call claimNext(UUID runId, UUID token) {
        PlaybookRun run = runs.lockById(runId).orElseThrow();
        Work work = ledger.work(runId).orElseThrow();
        Instant now = clock.instant();
        if (run.getStatus().finished() || !token.equals(work.leaseToken())) {
            return null;
        }
        ledger.renew(runId, token, now.plus(properties.lease()));
        String paused = control.pausedBecause(run.getTenantId());
        if (paused != null) {
            ledger.dueAt(runId, now.plus(properties.pausePoll()));
            log.info("Playbook run {} is paused: {}", run.getReference(), paused);
            return null;
        }
        Actor actor = work.actor();
        boolean stale = work.progressAt().plus(properties.maxResumeAge()).isBefore(now);
        List<Step> definitions = executor.steps(run.stepsSnapshot());
        int failedButContinued = 0;
        for (PlaybookRunStep state : runSteps.findByRunIdOrderByStepIndex(runId)) {
            if (state.getStatus() == StepStatus.FAILED) {
                failedButContinued++;
            }
            if (state.getStatus().finished()) {
                continue;
            }
            Step step = definitions.get(state.getStepIndex());
            if (state.getStatus() == StepStatus.WAITING_APPROVAL) {
                executor.setStatus(run, RunStatus.WAITING_APPROVAL);
                return null;
            }
            if (state.getStatus() == StepStatus.RETRY_WAIT && state.getNextAttemptAt().isAfter(now)) {
                executor.setStatus(run, RunStatus.RETRY_WAIT);
                ledger.dueAt(runId, state.getNextAttemptAt());
                return null;
            }
            executor.setStatus(run, RunStatus.RUNNING);
            if (step.type() == StepType.APPROVAL) {
                executor.requestApproval(run, state, step, actor);
                return null;
            }
            if (step.type() == StepType.NOTIFY) {
                if (!executor.notify(run, state, step, actor)) {
                    return null;
                }
                if (state.getStatus() == StepStatus.FAILED) {
                    failedButContinued++;
                }
                continue;
            }
            if (stale) {
                executor.failStale(run, state, step, actor);
                return null;
            }
            Execution last = ledger.last(state.getId()).orElse(null);
            if (last != null && last.status().equals("CLAIMED")) {
                ledger.dueAt(runId, now.plus(properties.pausePoll())); // its worker, or the recovery, will settle it
                return null;
            }
            Claimed claimed = claim(run, state, step, actor, last, token, now);
            if (claimed.call() != null || claimed.stop()) {
                return claimed.call();
            }
            if (state.getStatus() == StepStatus.FAILED) {
                failedButContinued++;
            }
        }
        executor.succeed(run, failedButContinued, actor);
        return null;
    }

    private record Claimed(Call call, boolean stop) {}

    private Claimed claim(PlaybookRun run, PlaybookRunStep state, Step step, Actor actor, Execution last, UUID token, Instant now) {
        boolean afterUnknown = last != null && last.unresolvedUnknown();
        if (afterUnknown && !mayRepeat(last, now)) {
            awaitDecision(run, state, step, actor, "the time for an automatic retry is over");
            return new Claimed(null, true);
        }
        int attemptNo = queries.nextAttemptNo(state.getId());
        int attempt = state.startAttempt(now);
        Map<String, String> params = new LinkedHashMap<>();
        String refusal = null;
        Prepared prepared = null;
        try {
            step.params().forEach((k, v) -> params.put(k, PlaybookDefinition.render(v, run.getContext())));
            prepared = gateway.prepare(run.getTenantId(), step.integrationId(), step.action());
            refusal = prepared.refusal();
        } catch (IllegalArgumentException e) {
            refusal = e.getMessage();
        }
        if (refusal != null) {
            // Nothing was sent, and that is certain.
            queries.recordAttempt(run.getTenantId(), state.getId(), attemptNo, false, false, refusal, now, clock.instant());
            gateway.auditOutcome(run.getTenantId(), step.integrationId(), actor.userId(), actor.email(), Kind.FAILED,
                    details(run, step.action(), attempt, null, refusal));
            boolean goOn = executor.handleFailure(run, state, step, refusal, actor);
            return new Claimed(null, !goOn);
        }
        if (afterUnknown) {
            ledger.resolve(last.id(), "RETRIED", null, "Retried automatically with the same key", now);
        }
        int generation = generation(last, attempt);
        String key = "cybersoc:" + run.getTenantId() + ":" + run.getId() + ":" + state.getStepIndex() + ":" + generation;
        Instant deadline = now.plus(properties.actionTimeout());
        UUID id = ledger.claim(run.getTenantId(), run.getId(), state.getId(), attemptNo, generation, step.integrationId(),
                step.action(), prepared.safety(), key, prepared.honoursKeys(), hash(params), token, instance.instanceId(), actor,
                now, deadline);
        gateway.auditIntent(run.getTenantId(), step.integrationId(), actor.userId(), actor.email(),
                details(run, step.action(), attempt, key, null));
        ledger.progressed(run.getId(), now);
        return new Claimed(new Call(id, prepared, params, new ActionRequest(key, attempt, deadline)), false);
    }

    /** A new key only after a failure that a person chose to retry; every other repetition reuses the key. */
    private static int generation(Execution last, int attempt) {
        if (last == null) {
            return 1;
        }
        return last.status().equals("FAILED") && attempt == 1 ? last.generation() + 1 : last.generation();
    }

    /** Whether an unknown outcome may be followed by another attempt without a person. */
    private boolean mayRepeat(Execution e, Instant now) {
        return switch (e.safety()) {
            case READ_ONLY -> true;
            case SET_STATE -> e.honoursKeys()
                    && now.isBefore(ledger.generationStart(e.stepId(), e.generation()).plus(properties.unknownRetryWindow()));
            case ONE_SHOT -> false;
        };
    }

    // ---- 3. record -----------------------------------------------------------------------

    /** @return whether the run can move on right now */
    private boolean recordReliably(UUID executionId, Outcome outcome) {
        for (int i = 1; ; i++) {
            try {
                return Boolean.TRUE.equals(transactions.execute(s -> record(executionId, outcome) == RunStatus.RUNNING));
            } catch (RuntimeException e) {
                if (i == RECORD_TRIES) {
                    throw e; // the claim stays open; the recovery settles it as UNKNOWN
                }
                log.warn("The outcome of action {} could not be recorded (try {})", executionId, i, e);
            }
        }
    }

    private RunStatus record(UUID executionId, Outcome outcome) {
        UUID runId = ledger.runOf(executionId); // always the run first, then the ledger row: one lock order everywhere
        PlaybookRun run = runs.lockById(runId).orElseThrow();
        Execution e = ledger.lock(executionId).orElseThrow();
        PlaybookRunStep state = runSteps.findById(e.stepId()).orElseThrow();
        Step step = executor.steps(run.stepsSnapshot()).get(state.getStepIndex());
        Instant now = clock.instant();
        boolean first = e.status().equals("CLAIMED");
        Map<String, Object> details = details(run, e.action(), state.getAttempts(), e.key(), outcome.message());
        if (!first) {
            late(run, state, step, e, outcome, details, now);
            return run.getStatus();
        }
        String message = outcome.kind() == Kind.UNKNOWN ? "Outcome unknown: " + outcome.message() : outcome.message();
        ledger.finish(executionId, outcome.kind(), message, now);
        queries.recordAttempt(run.getTenantId(), state.getId(), e.attemptNo(), outcome.kind() == Kind.SUCCEEDED,
                outcome.kind() == Kind.FAILED && outcome.retryable(), ExecutionLedger.limit(message), e.claimedAt(), now);
        gateway.auditOutcome(run.getTenantId(), e.integrationId(), e.actor().userId(), e.actor().email(), outcome.kind(), details);
        metrics.counter("cybersoc.playbooks.actions", "safety", e.safety().name(), "outcome", outcome.kind().name()).increment();
        ledger.progressed(runId, now);
        if (run.getStatus().finished()) {
            // Cancelled meanwhile: the outcome is kept, the run stays as it is.
            ledger.resolveAll(runId, "CANCELLED", null, now);
        } else {
            apply(run, state, step, e, outcome, now);
        }
        return run.getStatus();
    }

    private void apply(PlaybookRun run, PlaybookRunStep state, Step step, Execution e, Outcome outcome, Instant now) {
        Actor actor = e.actor();
        switch (outcome.kind()) {
            case SUCCEEDED -> {
                Map<String, Object> output = new HashMap<>(outcome.output());
                output.put("message", outcome.message());
                output.put("simulated", true);
                state.succeed(output, now);
                executor.setStatus(run, RunStatus.RUNNING);
            }
            case FAILED -> {
                if (outcome.retryable() && state.canRetry()) {
                    retryLater(run, state, step, outcome.message(), now);
                } else {
                    String reason = outcome.retryable() ? outcome.message() + " (no attempts left)" : outcome.message();
                    if (executor.handleFailure(run, state, step, reason, actor)) {
                        executor.setStatus(run, RunStatus.RUNNING);
                    }
                }
            }
            case UNKNOWN -> {
                if (state.canRetry() && mayRepeat(e, now)) {
                    retryLater(run, state, step, "Outcome unknown: " + outcome.message(), now);
                } else if (e.safety() == ActionSafety.READ_ONLY) {
                    ledger.resolve(e.id(), "FAILED", null, null, now);
                    if (executor.handleFailure(run, state, step, outcome.message(), actor)) {
                        executor.setStatus(run, RunStatus.RUNNING);
                    }
                } else {
                    awaitDecision(run, state, step, actor, outcome.message());
                }
            }
        }
    }

    private void retryLater(PlaybookRun run, PlaybookRunStep state, Step step, String reason, Instant now) {
        Instant next = now.plusSeconds((long) step.backoff() * (1L << Math.min(10, Math.max(0, state.getAttempts() - 1))));
        state.retryAt(next, reason);
        executor.setStatus(run, RunStatus.RETRY_WAIT);
        ledger.dueAt(run.getId(), next);
    }

    /** The answer of a call that was already settled as unknown. Helps only while nobody has decided. */
    private void late(PlaybookRun run, PlaybookRunStep state, Step step, Execution e, Outcome outcome, Map<String, Object> details,
                      Instant now) {
        boolean usable = e.unresolvedUnknown() && outcome.kind() != Kind.UNKNOWN && !run.getStatus().finished()
                && (state.getStatus() == StepStatus.WAITING_APPROVAL || state.getStatus() == StepStatus.RETRY_WAIT)
                && ledger.last(state.getId()).map(Execution::id).filter(e.id()::equals).isPresent();
        details.put("late", true);
        details.put("used", usable);
        gateway.auditOutcome(run.getTenantId(), e.integrationId(), e.actor().userId(), e.actor().email(), outcome.kind(), details);
        if (usable) {
            ledger.resolve(e.id(), "LATE_RESULT", null, outcome.message(), now);
            ledger.progressed(run.getId(), now);
            apply(run, state, step, e, outcome, now);
        }
    }

    /** Pauses the run: the action may or may not have happened, and repeating it could do harm. */
    private void awaitDecision(PlaybookRun run, PlaybookRunStep state, Step step, Actor actor, String why) {
        state.awaitOutcomeDecision("Outcome unknown: " + why + " Check the target system first. Approve = run the action again. "
                + "Reject = end the run without repeating it.");
        executor.setStatus(run, RunStatus.WAITING_APPROVAL);
        executor.record(run, actor, "PLAYBOOK_OUTCOME_DECISION_REQUESTED", Map.of("step", step.name(), "action", step.action()));
        log.warn("Playbook run {} waits for a decision: the outcome of {} is unknown", run.getReference(), step.action());
    }

    // ---- decisions on unknown outcomes -----------------------------------------------------

    /** Approve (repeat), confirm as executed, or reject. The initiator of the run can never decide. */
    void decideOutcome(PlaybookRun run, PlaybookRunStep state, boolean approve, DecisionOutcome outcome, String note, Actor actor) {
        if (state.getStatus() != StepStatus.WAITING_APPROVAL) {
            throw Conflicts.invalidTransition("a run step", state.getStatus(), approve ? "approve" : "reject");
        }
        if (Objects.equals(run.getStartedBy(), actor.userId()) || Objects.equals(initiator(run.getId()), actor.userId())) {
            throw new BusinessException(HttpStatus.CONFLICT, "SELF_APPROVAL",
                    "You started or retried this run, so someone else must decide about the unknown outcome (four-eyes).");
        }
        Execution last = ledger.last(state.getId()).filter(Execution::unresolvedUnknown)
                .orElseThrow(() -> Conflicts.invalidTransition("a run step", state.getStatus(), "decide"));
        Instant now = clock.instant();
        Map<String, Object> details = new HashMap<>(Map.of("step", state.getName(), "action", last.action(), "idempotencyKey", last.key()));
        if (note != null && !note.isBlank()) {
            details.put("note", note.trim());
        }
        if (!approve) {
            ledger.resolve(last.id(), "REJECTED", actor.userId(), note, now);
            executor.reject(run, state, note, now);
            executor.record(run, actor, "PLAYBOOK_OUTCOME_RETRY_REJECTED", details);
            return;
        }
        if (outcome == DecisionOutcome.EXECUTED) {
            if (note == null || note.isBlank()) {
                throw new BusinessException(HttpStatus.BAD_REQUEST, "NOTE_REQUIRED",
                        "Say how you verified that the action was executed.");
            }
            ledger.resolve(last.id(), "CONFIRMED_EXECUTED", actor.userId(), note, now);
            state.succeed(Map.of("message", "Confirmed by a person after an unknown outcome: " + note.trim(), "simulated", true), now);
            executor.record(run, actor, "PLAYBOOK_OUTCOME_CONFIRMED", details);
        } else {
            ledger.resolve(last.id(), "RETRY_APPROVED", actor.userId(), note, now);
            state.approveRepetition();
            executor.record(run, actor, "PLAYBOOK_OUTCOME_RETRY_APPROVED", details);
        }
        executor.setStatus(run, RunStatus.RUNNING);
        enqueue(run, null, actor);
    }

    void cancelled(PlaybookRun run, Actor actor) {
        ledger.resolveAll(run.getId(), "CANCELLED", actor.userId(), clock.instant());
    }

    // ---- helpers ---------------------------------------------------------------------------

    private void internalError(UUID runId, RuntimeException e) {
        log.error("Playbook run {} could not be moved on", runId, e);
        try {
            transactions.executeWithoutResult(s -> {
                int failures = ledger.failed(runId, clock.instant().plus(properties.pausePoll()));
                if (failures >= properties.maxFailures()) {
                    PlaybookRun run = runs.lockById(runId).orElseThrow();
                    if (!run.getStatus().finished()) {
                        executor.giveUp(run, "Internal error; the run was stopped after " + failures + " tries.");
                    }
                }
            });
        } catch (RuntimeException ex) {
            log.warn("The failure of playbook run {} could not be recorded", runId, ex);
        }
    }

    private static Map<String, Object> details(PlaybookRun run, String action, int attempt, String key, String message) {
        Map<String, Object> details = new HashMap<>();
        details.put("action", action);
        details.put("attempt", attempt);
        details.put("origin", "playbook " + run.getReference());
        if (key != null) {
            details.put("idempotencyKey", key);
        }
        if (message != null) {
            details.put("message", ExecutionLedger.limit(message));
        }
        return details;
    }

    private static String hash(Map<String, String> params) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(new TreeMap<>(params).toString().getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}

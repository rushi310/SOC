package com.cybersoc.playbook;

import com.cybersoc.alert.AlertDtos.AlertDetail;
import com.cybersoc.alert.AlertService;
import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.integration.IntegrationService;
import com.cybersoc.integration.connector.Connector.ActionDefinition;
import com.cybersoc.playbook.PlaybookDefinition.Conditions;
import com.cybersoc.playbook.PlaybookDefinition.Step;
import com.cybersoc.playbook.PlaybookDtos.Capabilities;
import com.cybersoc.playbook.PlaybookDtos.CreatePlaybookRequest;
import com.cybersoc.playbook.PlaybookDtos.PlaybookDetail;
import com.cybersoc.playbook.PlaybookDtos.PlaybookSummary;
import com.cybersoc.playbook.PlaybookDtos.RunCapabilities;
import com.cybersoc.playbook.PlaybookDtos.RunDetail;
import com.cybersoc.playbook.PlaybookDtos.RunStepView;
import com.cybersoc.playbook.PlaybookDtos.RunSummary;
import com.cybersoc.playbook.PlaybookDtos.StartRunRequest;
import com.cybersoc.playbook.PlaybookDtos.StepView;
import com.cybersoc.playbook.PlaybookDtos.UpdatePlaybookRequest;
import com.cybersoc.playbook.PlaybookEnums.PlaybookStatus;
import com.cybersoc.playbook.PlaybookEnums.RunStatus;
import com.cybersoc.playbook.PlaybookEnums.StepStatus;
import com.cybersoc.playbook.PlaybookEnums.TriggerType;
import com.cybersoc.playbook.PlaybookExecutor.Actor;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Playbooks: definitions (validated against the tenant's integrations), the DRAFT → ACTIVE ⇄ DISABLED lifecycle, runs
 * (manual or triggered by alerts), approval decisions, cancel and retry. Execution is in {@link PlaybookExecutor}.
 * Every lookup is tenant-scoped; every change is audited.
 */
@Service
public class PlaybookService {

    private static final Logger log = LoggerFactory.getLogger(PlaybookService.class);
    static final String AUDIT_TARGET = "playbook";

    private final PlaybookRepository playbooks;
    private final PlaybookRunRepository runs;
    private final PlaybookRunStepRepository runSteps;
    private final PlaybookQueryRepository queries;
    private final PlaybookExecutor executor;
    private final IntegrationService integrations;
    private final AlertService alerts;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final ObjectMapper json;
    private final EntityManager entityManager;
    private final TransactionTemplate transactions;
    private final Clock clock;

    @SuppressWarnings("java:S107")
    public PlaybookService(PlaybookRepository playbooks, PlaybookRunRepository runs, PlaybookRunStepRepository runSteps,
                           PlaybookQueryRepository queries, PlaybookExecutor executor, IntegrationService integrations,
                           AlertService alerts, AuditService audit, CurrentUserProvider currentUser, ObjectMapper json,
                           EntityManager entityManager, PlatformTransactionManager transactionManager, Clock clock) {
        this.playbooks = playbooks;
        this.runs = runs;
        this.runSteps = runSteps;
        this.queries = queries;
        this.executor = executor;
        this.integrations = integrations;
        this.alerts = alerts;
        this.audit = audit;
        this.currentUser = currentUser;
        this.json = json;
        this.entityManager = entityManager;
        this.transactions = new TransactionTemplate(transactionManager);
        this.transactions.setPropagationBehavior(TransactionTemplate.PROPAGATION_REQUIRES_NEW);
        this.clock = clock;
    }

    // ---- playbooks -----------------------------------------------------------------

    @Transactional(readOnly = true)
    public List<PlaybookSummary> list() {
        return queries.playbooks(currentUser.require().tenantId(), weekAgo());
    }

    @Transactional(readOnly = true)
    public PlaybookDetail detail(UUID id) {
        UUID tenantId = currentUser.require().tenantId();
        Playbook playbook = load(tenantId, id);
        PlaybookSummary summary = queries.playbook(tenantId, id, weekAgo()).orElseThrow();
        List<StepView> steps = executor.steps(playbook.getSteps()).stream()
                .map(s -> new StepView(s, s.integrationId() == null ? null : integrationName(tenantId, s.integrationId())))
                .toList();
        boolean manage = currentUser.hasPermission(Permissions.PLAYBOOKS_MANAGE);
        return new PlaybookDetail(summary, playbook.getDescription(), conditions(playbook), steps, playbook.getMaxRunsPerHour(),
                queries.userName(playbook.getCreatedBy()), playbook.getCreatedAt(), playbook.getVersion(),
                new Capabilities(manage, currentUser.hasPermission(Permissions.PLAYBOOKS_RUN)));
    }

    @Transactional
    public PlaybookDetail create(CreatePlaybookRequest request) {
        CurrentUser user = currentUser.require();
        String name = request.name().trim();
        if (playbooks.existsByTenantIdAndNameIgnoreCase(user.tenantId(), name)) {
            throw nameTaken();
        }
        List<Step> steps = PlaybookDefinition.validate(request.steps(), lookup(user.tenantId()));
        Playbook playbook = playbooks.saveAndFlush(new Playbook(user.tenantId(), name, blankToNull(request.description()),
                request.triggerType(), conditionsJson(request.conditions()), stepsJson(steps),
                request.maxRunsPerHour() == null ? 10 : request.maxRunsPerHour(), user.userId(), clock.instant()));
        entityManager.refresh(playbook); // loads the database-generated reference (PBK-000123)
        record(user, "PLAYBOOK_CREATED", playbook, Map.of("steps", steps.size(), "trigger", request.triggerType().name()));
        return detail(playbook.getId());
    }

    @Transactional
    public PlaybookDetail update(UUID id, UpdatePlaybookRequest request) {
        CurrentUser user = currentUser.require();
        Playbook playbook = loadForUpdate(user.tenantId(), id, request.version());
        String name = request.name() == null ? null : request.name().trim();
        if (name != null && !name.equals(playbook.getName())
                && playbooks.existsByTenantIdAndNameIgnoreCaseAndIdNot(user.tenantId(), name, id)) {
            throw nameTaken();
        }
        List<Map<String, Object>> steps = request.steps() == null ? null
                : stepsJson(PlaybookDefinition.validate(request.steps(), lookup(user.tenantId())));
        playbook.update(name, request.description(), request.triggerType(),
                request.conditions() == null ? null : conditionsJson(request.conditions()), steps, request.maxRunsPerHour(),
                clock.instant());
        record(user, "PLAYBOOK_UPDATED", playbook, steps == null ? Map.of() : Map.of("steps", steps.size()));
        playbooks.flush();
        return detail(id);
    }

    @Transactional
    public PlaybookDetail activate(UUID id, Long version) {
        CurrentUser user = currentUser.require();
        Playbook playbook = loadForUpdate(user.tenantId(), id, version);
        // Re-validate: an integration or action used by a step may have changed since the playbook was saved.
        PlaybookDefinition.validate(executor.steps(playbook.getSteps()), lookup(user.tenantId()));
        playbook.activate(clock.instant());
        record(user, "PLAYBOOK_ACTIVATED", playbook, Map.of());
        playbooks.flush();
        return detail(id);
    }

    @Transactional
    public PlaybookDetail disable(UUID id, Long version) {
        CurrentUser user = currentUser.require();
        Playbook playbook = loadForUpdate(user.tenantId(), id, version);
        playbook.disable(clock.instant());
        record(user, "PLAYBOOK_DISABLED", playbook, Map.of());
        playbooks.flush();
        return detail(id);
    }

    // ---- runs ----------------------------------------------------------------------

    @Transactional(readOnly = true)
    public List<RunSummary> runs(UUID playbookId, UUID alertId, List<RunStatus> statuses) {
        return queries.runs(currentUser.require().tenantId(), playbookId, alertId, statuses, 100);
    }

    @Transactional(readOnly = true)
    public RunDetail run(UUID runId) {
        CurrentUser user = currentUser.require();
        PlaybookRun run = loadRun(user.tenantId(), runId);
        RunSummary summary = queries.run(user.tenantId(), runId).orElseThrow();
        List<Step> definitions = executor.steps(run.stepsSnapshot());
        var attempts = queries.attempts(runId);
        List<RunStepView> steps = new ArrayList<>();
        for (PlaybookRunStep s : runSteps.findByRunIdOrderByStepIndex(runId)) {
            steps.add(view(s, definitions.get(s.getStepIndex()), attempts.getOrDefault(s.getId(), List.of())));
        }
        boolean approve = currentUser.hasPermission(Permissions.PLAYBOOKS_APPROVE)
                && !Objects.equals(run.getStartedBy(), user.userId());
        return new RunDetail(summary, run.getContext(), steps,
                new RunCapabilities(currentUser.hasPermission(Permissions.PLAYBOOKS_RUN), approve));
    }

    /** Starts a manual run of an ACTIVE playbook, optionally for an alert, with named inputs ({{input.x}}). */
    @Transactional
    public RunDetail start(UUID playbookId, StartRunRequest request) {
        CurrentUser user = currentUser.require();
        Playbook playbook = load(user.tenantId(), playbookId);
        if (playbook.getStatus() != PlaybookStatus.ACTIVE) {
            throw new BusinessException(HttpStatus.CONFLICT, "PLAYBOOK_NOT_ACTIVE", "Only active playbooks can run.");
        }
        Map<String, String> context = new LinkedHashMap<>();
        UUID alertId = request == null ? null : request.alertId();
        if (alertId != null) {
            AlertDetail alert = alerts.detail(alertId); // tenant-scoped; 404 for another tenant
            context.putAll(alertContext(alert.reference(), alert.title(), alert.severity().name(), alert.source(),
                    alert.sourceIp(), alert.destinationIp()));
        }
        if (request != null && request.inputs() != null) {
            request.inputs().forEach((k, v) -> {
                if (!k.matches("^[a-zA-Z][a-zA-Z0-9_]{0,29}$")) {
                    throw PlaybookDefinition.invalid("Input names use letters, digits and underscores: '" + k + "'.");
                }
                if (v != null && !v.isBlank()) {
                    context.put("input." + k, v.trim());
                }
            });
        }
        PlaybookRun run = executor.start(playbook, TriggerType.MANUAL, alertId, context, new Actor(user.userId(), user.email()));
        runs.flush();
        return run(run.getId());
    }

    @Transactional
    public RunDetail approve(UUID runId, UUID stepId, String note) {
        return decide(runId, stepId, true, note);
    }

    @Transactional
    public RunDetail reject(UUID runId, UUID stepId, String note) {
        return decide(runId, stepId, false, note);
    }

    private RunDetail decide(UUID runId, UUID stepId, boolean approve, String note) {
        CurrentUser user = currentUser.require();
        PlaybookRun run = loadRun(user.tenantId(), runId);
        executor.decide(run, stepId, approve, note, new Actor(user.userId(), user.email()));
        runs.flush();
        return run(runId);
    }

    @Transactional
    public RunDetail cancel(UUID runId) {
        CurrentUser user = currentUser.require();
        PlaybookRun run = loadRun(user.tenantId(), runId);
        executor.cancel(run, new Actor(user.userId(), user.email()));
        runs.flush();
        return run(runId);
    }

    @Transactional
    public RunDetail retry(UUID runId) {
        CurrentUser user = currentUser.require();
        PlaybookRun run = loadRun(user.tenantId(), runId);
        executor.retry(run, new Actor(user.userId(), user.email()));
        runs.flush();
        return run(runId);
    }

    // ---- automation ------------------------------------------------------------------

    /**
     * Starts the matching ACTIVE alert-triggered playbooks of the tenant for a new alert, each in its own
     * transaction, within each playbook's hourly limit. Called after the alert's transaction committed.
     */
    public int onAlert(UUID tenantId, UUID alertId, String reference, String title, String severity, String source,
                       String sourceIp, String destinationIp) {
        return startMatching(tenantId, alertId, reference, title, severity, source, sourceIp, destinationIp, false);
    }

    /**
     * {@link #onAlert} for at-least-once delivery: skips playbooks that already ran for this alert, and reports a
     * failure (after trying the others) so the event is delivered again.
     */
    public int onAlertOnce(UUID tenantId, UUID alertId, String reference, String title, String severity, String source,
                           String sourceIp, String destinationIp) {
        return startMatching(tenantId, alertId, reference, title, severity, source, sourceIp, destinationIp, true);
    }

    @SuppressWarnings("java:S107")
    private int startMatching(UUID tenantId, UUID alertId, String reference, String title, String severity, String source,
                              String sourceIp, String destinationIp, boolean redeliverable) {
        int started = 0;
        RuntimeException failure = null;
        List<Playbook> candidates = transactions.execute(status ->
                playbooks.findByTenantIdAndStatusAndTriggerType(tenantId, PlaybookStatus.ACTIVE, TriggerType.ALERT));
        for (Playbook candidate : candidates == null ? List.<Playbook>of() : candidates) {
            Conditions conditions = conditions(candidate);
            if (!conditions.matches(com.cybersoc.common.domain.Severity.valueOf(severity), source, title)) {
                continue;
            }
            try {
                Boolean ran = transactions.execute(status -> {
                    Playbook playbook = playbooks.findById(candidate.getId()).orElseThrow();
                    if (redeliverable && runs.existsByPlaybookIdAndAlertIdAndTriggerType(playbook.getId(), alertId,
                            TriggerType.ALERT)) {
                        return false;
                    }
                    long recent = runs.countByPlaybookIdAndTriggerTypeAndStartedAtAfter(playbook.getId(), TriggerType.ALERT,
                            clock.instant().minus(Duration.ofHours(1)));
                    if (playbook.getStatus() != PlaybookStatus.ACTIVE || recent >= playbook.getMaxRunsPerHour()) {
                        log.info("Playbook {} not started for {}: hourly limit reached or not active", playbook.getReference(), reference);
                        return false;
                    }
                    executor.start(playbook, TriggerType.ALERT, alertId,
                            alertContext(reference, title, severity, source, sourceIp, destinationIp), Actor.SYSTEM);
                    return true;
                });
                started += Boolean.TRUE.equals(ran) ? 1 : 0;
            } catch (RuntimeException e) {
                log.warn("Playbook {} could not start for alert {}: {}", candidate.getReference(), reference, e.getMessage());
                failure = e;
            }
        }
        if (redeliverable && failure != null) {
            throw failure;
        }
        return started;
    }

    /** Resumes runs whose retry delay has passed (scheduler; tests call it directly). */
    public int processDue() {
        List<UUID> runIds = transactions.execute(status -> runSteps
                .findByStatusAndNextAttemptAtLessThanEqual(StepStatus.RETRY_WAIT, clock.instant()).stream()
                .map(PlaybookRunStep::getRunId).distinct().toList());
        int resumed = 0;
        for (UUID runId : runIds == null ? List.<UUID>of() : runIds) {
            try {
                transactions.executeWithoutResult(status -> {
                    PlaybookRun run = runs.findById(runId).orElseThrow();
                    if (!run.getStatus().finished()) {
                        executor.advance(run, Actor.SYSTEM);
                    }
                });
                resumed++;
            } catch (RuntimeException e) {
                log.warn("Playbook run {} could not be resumed: {}", runId, e.getMessage());
            }
        }
        return resumed;
    }

    // ---- helpers -------------------------------------------------------------------

    static Map<String, String> alertContext(String reference, String title, String severity, String source, String sourceIp,
                                            String destinationIp) {
        Map<String, String> context = new LinkedHashMap<>();
        put(context, "alert.reference", reference);
        put(context, "alert.title", title);
        put(context, "alert.severity", severity);
        put(context, "alert.source", source);
        put(context, "alert.sourceIp", sourceIp);
        put(context, "alert.destinationIp", destinationIp);
        return context;
    }

    private static void put(Map<String, String> map, String key, String value) {
        if (value != null && !value.isBlank()) {
            map.put(key, value);
        }
    }

    private PlaybookDefinition.ActionLookup lookup(UUID tenantId) {
        Map<UUID, Map.Entry<String, List<ActionDefinition>>> cache = new HashMap<>();
        return (integrationId, action) -> {
            Map.Entry<String, List<ActionDefinition>> actions = cache.computeIfAbsent(integrationId, id -> {
                try {
                    return integrations.actionsOf(tenantId, id);
                } catch (ResourceNotFoundException e) {
                    return Map.entry("", List.of());
                }
            });
            return actions.getValue().stream().filter(a -> a.key().equals(action)).findFirst()
                    .map(a -> a.params().stream().map(p -> p.key() + (p.required() ? "*" : "")).toList())
                    .orElse(null);
        };
    }

    private String integrationName(UUID tenantId, UUID integrationId) {
        try {
            return integrations.actionsOf(tenantId, integrationId).getKey();
        } catch (ResourceNotFoundException e) {
            return "(integration removed)";
        }
    }

    private RunStepView view(PlaybookRunStep s, Step definition, List<PlaybookDtos.Attempt> history) {
        return new RunStepView(s.getId(), s.getStepIndex(), definition.key(), s.getName(), s.getType(), s.getStatus(),
                s.getAttempts(), s.getMaxAttempts(), s.getNextAttemptAt(), s.getOutput(), s.getError(),
                queries.userName(s.getDecidedBy()), s.getDecisionNote(), s.getStartedAt(), s.getFinishedAt(), definition,
                history);
    }

    private Conditions conditions(Playbook playbook) {
        return json.convertValue(playbook.getTriggerConditions(), Conditions.class);
    }

    private Map<String, Object> conditionsJson(Conditions conditions) {
        if (conditions == null) {
            return Map.of();
        }
        Set<String> sources = new LinkedHashSet<>();
        if (conditions.sources() != null) {
            for (String s : conditions.sources()) {
                if (s != null && !s.isBlank()) {
                    if (s.length() > 100) {
                        throw PlaybookDefinition.invalid("A trigger source is longer than 100 characters.");
                    }
                    sources.add(s.trim());
                }
            }
        }
        if (sources.size() > 10) {
            throw PlaybookDefinition.invalid("A trigger can list at most 10 sources.");
        }
        String title = blankToNull(conditions.titleContains());
        if (title != null && title.length() > 100) {
            throw PlaybookDefinition.invalid("The title filter is longer than 100 characters.");
        }
        return json.convertValue(new Conditions(conditions.minSeverity(), List.copyOf(sources), title),
                new TypeReference<Map<String, Object>>() {});
    }

    private List<Map<String, Object>> stepsJson(List<Step> steps) {
        return json.convertValue(steps, new TypeReference<List<Map<String, Object>>>() {});
    }


    private void record(CurrentUser user, String action, Playbook playbook, Map<String, Object> details) {
        Map<String, Object> all = new HashMap<>(details);
        all.put("reference", playbook.getReference());
        all.put("name", playbook.getName());
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), action, AuditLog.Outcome.SUCCESS,
                AUDIT_TARGET, playbook.getId().toString(), ClientInfo.current(), all));
    }

    Playbook load(UUID tenantId, UUID id) {
        return playbooks.findByIdAndTenantId(id, tenantId).orElseThrow(() -> new ResourceNotFoundException("Playbook", id));
    }

    private Playbook loadForUpdate(UUID tenantId, UUID id, Long version) {
        Playbook playbook = load(tenantId, id);
        Conflicts.requireVersion(playbook.getVersion(), version);
        return playbook;
    }

    private PlaybookRun loadRun(UUID tenantId, UUID runId) {
        return runs.findByIdAndTenantId(runId, tenantId).orElseThrow(() -> new ResourceNotFoundException("Playbook run", runId));
    }

    private Instant weekAgo() {
        return clock.instant().minus(Duration.ofDays(7));
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }

    private static BusinessException nameTaken() {
        return new BusinessException(HttpStatus.CONFLICT, "PLAYBOOK_NAME_TAKEN", "A playbook with this name already exists.");
    }
}

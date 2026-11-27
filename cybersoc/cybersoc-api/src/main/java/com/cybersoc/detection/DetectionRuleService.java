package com.cybersoc.detection;

import static com.cybersoc.detection.DetectionJournal.details;

import com.cybersoc.attack.AttackCatalog;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.detection.DetectionDtos.CaseResult;
import com.cybersoc.detection.DetectionDtos.Capabilities;
import com.cybersoc.detection.DetectionDtos.CreateRuleRequest;
import com.cybersoc.detection.DetectionDtos.Definition;
import com.cybersoc.detection.DetectionDtos.RuleAlert;
import com.cybersoc.detection.DetectionDtos.RuleDetail;
import com.cybersoc.detection.DetectionDtos.RuleQuery;
import com.cybersoc.detection.DetectionDtos.RuleSummary;
import com.cybersoc.detection.DetectionDtos.TechniqueRef;
import com.cybersoc.detection.DetectionDtos.TestCaseRequest;
import com.cybersoc.detection.DetectionDtos.TestCaseResponse;
import com.cybersoc.detection.DetectionDtos.TestRunResponse;
import com.cybersoc.detection.DetectionDtos.TimelineEntry;
import com.cybersoc.detection.DetectionDtos.UpdateRuleRequest;
import com.cybersoc.detection.DetectionDtos.VersionResponse;
import com.cybersoc.detection.DetectionEnums.EventType;
import com.cybersoc.detection.DetectionEnums.RuleAction;
import com.cybersoc.detection.DetectionEnums.RuleStatus;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import com.cybersoc.telemetry.TelemetryDtos.AlertGroup;
import com.cybersoc.telemetry.TelemetryService;
import com.cybersoc.telemetry.TimeWindow;
import com.cybersoc.telemetry.query.EventMatcher;
import com.cybersoc.telemetry.query.TelemetryField;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Detection rules: authoring, immutable versions, ATT&CK mapping, test cases, test runs (cases + backtest over
 * synthetic telemetry) and the lifecycle. A version can only be deployed after a passing test run of that exact
 * version. Every lookup is tenant-scoped; every change is journaled (timeline + audit) in the same transaction.
 */
@Service
public class DetectionRuleService {

    static final int BACKTEST_DEFAULT_DAYS = 7;
    static final int MAX_BACKTEST_ALERTS = 1000;
    static final int MAX_TEST_CASES = 50;

    private final DetectionRuleRepository rules;
    private final DetectionRuleVersionRepository versions;
    private final DetectionTestCaseRepository testCases;
    private final DetectionTestRunRepository testRuns;
    private final DetectionQueryRepository queries;
    private final DetectionJournal journal;
    private final AttackCatalog attack;
    private final TelemetryService telemetry;
    private final CurrentUserProvider currentUser;
    private final ObjectMapper json;
    private final EntityManager entityManager;
    private final Clock clock;

    @SuppressWarnings("java:S107")
    public DetectionRuleService(DetectionRuleRepository rules, DetectionRuleVersionRepository versions,
                                DetectionTestCaseRepository testCases, DetectionTestRunRepository testRuns,
                                DetectionQueryRepository queries, DetectionJournal journal, AttackCatalog attack,
                                TelemetryService telemetry, CurrentUserProvider currentUser, ObjectMapper json,
                                EntityManager entityManager,
                                Clock clock) {
        this.rules = rules;
        this.versions = versions;
        this.testCases = testCases;
        this.testRuns = testRuns;
        this.queries = queries;
        this.journal = journal;
        this.attack = attack;
        this.telemetry = telemetry;
        this.currentUser = currentUser;
        this.json = json;
        this.entityManager = entityManager;
        this.clock = clock;
    }

    // ---- reads ---------------------------------------------------------------------

    @Transactional(readOnly = true)
    public PageResponse<RuleSummary> search(RuleQuery query) {
        return queries.search(currentUser.require().tenantId(), query, weekAgo());
    }

    @Transactional(readOnly = true)
    public RuleDetail detail(UUID ruleId) {
        UUID tenantId = currentUser.require().tenantId();
        DetectionQueryRepository.RuleRow row = queries.detail(tenantId, ruleId, weekAgo())
                .orElseThrow(() -> new ResourceNotFoundException("Detection rule", ruleId));
        RuleSummary s = row.summary();
        Definition latest = queries.definition(ruleId, s.latestVersion()).orElseThrow();
        Definition deployed = s.deployedVersion() == null ? null
                : queries.definition(ruleId, s.deployedVersion()).orElseThrow();
        boolean manage = currentUser.hasPermission(Permissions.DETECTIONS_MANAGE);
        boolean deploy = currentUser.hasPermission(Permissions.DETECTIONS_DEPLOY);
        String blocked = deployBlockedReason(s);
        List<RuleAction> actions = s.status().actions().stream()
                .filter(a -> a.needsDeployPermission() ? deploy : manage)
                .filter(a -> a != RuleAction.DEPLOY || blocked == null)
                .filter(a -> a != RuleAction.DEPLOY || s.status() == RuleStatus.DRAFT || s.pendingChanges())
                .toList();
        return new RuleDetail(s.id(), s.reference(), s.name(), row.description(), s.status(), s.latestVersion(),
                s.deployedVersion(), s.pendingChanges(), latest, deployed, queries.techniques(ruleId), s.ownerName(),
                row.createdByName(), row.deployedByName(), row.deployedAt(), row.lastEvaluatedAt(),
                testCases.countByRuleId(ruleId), s.latestVersionPassed(), blocked, s.alertsLast7Days(),
                row.createdAt(), s.updatedAt(), row.version(), actions,
                new Capabilities(manage && s.status() != RuleStatus.DEPRECATED, deploy));
    }

    @Transactional(readOnly = true)
    public List<VersionResponse> versions(UUID ruleId) {
        DetectionRule rule = load(currentUser.require().tenantId(), ruleId);
        return queries.versions(ruleId, rule.getDeployedVersion());
    }

    @Transactional(readOnly = true)
    public List<TestCaseResponse> testCases(UUID ruleId) {
        load(currentUser.require().tenantId(), ruleId);
        return queries.testCases(ruleId);
    }

    @Transactional(readOnly = true)
    public List<TestRunResponse> testRuns(UUID ruleId) {
        load(currentUser.require().tenantId(), ruleId);
        return queries.testRuns(ruleId, null, 50);
    }

    @Transactional(readOnly = true)
    public List<RuleAlert> alerts(UUID ruleId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, ruleId);
        return queries.alerts(tenantId, ruleId, 200);
    }

    @Transactional(readOnly = true)
    public List<TimelineEntry> timeline(UUID ruleId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, ruleId);
        return queries.timeline(tenantId, ruleId);
    }

    // ---- authoring -----------------------------------------------------------------

    @Transactional
    public RuleDetail create(CreateRuleRequest request) {
        return create(request, null);
    }

    /**
     * Creates a DRAFT rule with version 1.
     *
     * @param origin optional note on where the rule came from (e.g. "Promoted from hunt HNT-000002"), kept on the
     *               timeline and the first version's change note
     */
    @Transactional
    public RuleDetail create(CreateRuleRequest request, String origin) {
        CurrentUser user = currentUser.require();
        String name = request.name().trim();
        requireUniqueName(user.tenantId(), name, null);
        RuleDefinition definition = request.definition().toDefinition();
        List<String> techniques = techniqueIds(request.techniqueIds());
        Instant now = clock.instant();
        DetectionRule rule = rules.saveAndFlush(new DetectionRule(user.tenantId(), name, blankToNull(request.description()),
                user.userId(), now));
        entityManager.refresh(rule); // loads the database-generated reference (DET-000123)
        versions.save(new DetectionRuleVersion(rule, 1, definition, origin == null ? "Initial version" : origin,
                user.userId(), now));
        queries.replaceTechniques(user.tenantId(), rule.getId(), techniques);
        journal.record(rule, user, EventType.CREATED, "DETECTION_RULE_CREATED",
                "Rule created: " + name + (origin == null ? "" : " (" + origin + ")"),
                details("severity", definition.severity(), "techniques", techniques, "origin", origin));
        return refreshed(rule.getId());
    }

    @Transactional
    public RuleDetail update(UUID ruleId, UpdateRuleRequest request) {
        CurrentUser user = currentUser.require();
        DetectionRule rule = loadForUpdate(user.tenantId(), ruleId, request.version());
        rule.requireEditable("update");
        Map<String, Object> changes = new TreeMap<>();
        String name = request.name() == null ? null : request.name().trim();
        if (name != null && !name.equals(rule.getName())) {
            requireUniqueName(user.tenantId(), name, ruleId);
            changes.put("name", name);
        }
        if (request.description() != null) {
            changes.put("description", "updated");
        }
        if (request.techniqueIds() != null) {
            List<String> before = queries.techniques(ruleId).stream().map(TechniqueRef::id).toList();
            List<String> after = techniqueIds(request.techniqueIds());
            if (!before.equals(after)) {
                queries.replaceTechniques(user.tenantId(), ruleId, after);
                journal.record(rule, user, EventType.TECHNIQUES_CHANGED, "DETECTION_RULE_TECHNIQUES_CHANGED",
                        after.isEmpty() ? "ATT&CK mapping removed" : "ATT&CK mapping: " + String.join(", ", after),
                        details("before", before, "after", after));
            }
        }
        if (!changes.isEmpty()) {
            rule.updateDetails(name, request.description(), clock.instant());
            journal.record(rule, user, EventType.UPDATED, "DETECTION_RULE_UPDATED",
                    "Updated " + String.join(", ", changes.keySet()), changes);
        }
        return refreshed(ruleId);
    }

    /** Saves a new immutable version; a deployed version keeps running until this one is deployed. */
    @Transactional
    public RuleDetail newVersion(UUID ruleId, DetectionDtos.NewVersionRequest request) {
        CurrentUser user = currentUser.require();
        DetectionRule rule = loadForUpdate(user.tenantId(), ruleId, request.version());
        RuleDefinition definition = request.definition().toDefinition();
        RuleDefinition current = latestVersion(rule).definition();
        if (definition.equals(current)) {
            throw new BusinessException(HttpStatus.CONFLICT, "NO_CHANGES",
                    "The definition is the same as version " + rule.getLatestVersion() + ".");
        }
        saveVersion(rule, user, definition, blankToNull(request.changeNote()));
        return refreshed(ruleId);
    }

    /** Copies an earlier version into a new version (rollback without rewriting history). */
    @Transactional
    public RuleDetail restore(UUID ruleId, int versionNo, Long expectedVersion) {
        CurrentUser user = currentUser.require();
        DetectionRule rule = loadForUpdate(user.tenantId(), ruleId, expectedVersion);
        if (versionNo == rule.getLatestVersion()) {
            throw new BusinessException(HttpStatus.CONFLICT, "NO_CHANGES", "Version " + versionNo + " is already the latest.");
        }
        DetectionRuleVersion source = version(rule, versionNo);
        saveVersion(rule, user, source.definition(), "Restored from version " + versionNo);
        return refreshed(ruleId);
    }

    private void saveVersion(DetectionRule rule, CurrentUser user, RuleDefinition definition, String note) {
        int number = rule.nextVersion(clock.instant());
        versions.save(new DetectionRuleVersion(rule, number, definition, note, user.userId(), clock.instant()));
        journal.record(rule, user, EventType.VERSION_CREATED, "DETECTION_RULE_VERSION_CREATED",
                "Version " + number + " saved" + (note == null ? "" : ": " + note),
                details("versionNo", number, "note", note));
    }

    // ---- tests ---------------------------------------------------------------------

    @Transactional
    public TestCaseResponse addTestCase(UUID ruleId, TestCaseRequest request) {
        CurrentUser user = currentUser.require();
        DetectionRule rule = load(user.tenantId(), ruleId);
        rule.requireEditable("add test cases to");
        EventMatcher.event(request.event()); // validates field names and value types
        if (testCases.countByRuleId(ruleId) >= MAX_TEST_CASES) {
            throw new BusinessException(HttpStatus.CONFLICT, "TOO_MANY_TEST_CASES",
                    "A rule can have at most " + MAX_TEST_CASES + " test cases.");
        }
        Map<String, Object> event = new LinkedHashMap<>();
        request.event().forEach((k, v) -> {
            if (v != null && !v.toString().isBlank()) {
                event.put(TelemetryField.byName(k).orElseThrow().fieldName(), v.toString().trim());
            }
        });
        DetectionTestCase testCase = testCases.save(new DetectionTestCase(rule, request.name().trim(), event,
                request.expectMatch(), user.userId(), clock.instant()));
        journal.record(rule, user, EventType.TEST_CASE_ADDED, "DETECTION_TEST_CASE_ADDED",
                "Test case added: " + testCase.getName() + (request.expectMatch() ? " (should match)" : " (should not match)"),
                details("testCaseId", testCase.getId()));
        rules.flush();
        return queries.testCases(ruleId).stream().filter(c -> c.id().equals(testCase.getId())).findFirst().orElseThrow();
    }

    @Transactional
    public void removeTestCase(UUID ruleId, UUID testCaseId) {
        CurrentUser user = currentUser.require();
        DetectionRule rule = load(user.tenantId(), ruleId);
        rule.requireEditable("remove test cases from");
        DetectionTestCase testCase = testCases.findByIdAndRuleId(testCaseId, ruleId)
                .orElseThrow(() -> new ResourceNotFoundException("Test case", testCaseId));
        testCases.delete(testCase);
        journal.record(rule, user, EventType.TEST_CASE_REMOVED, "DETECTION_TEST_CASE_REMOVED",
                "Test case removed: " + testCase.getName(), details("testCaseId", testCaseId));
    }

    /**
     * Tests one version (default: the latest): every test case against the filter in memory, then a backtest over
     * the synthetic telemetry of the last {@code backtestDays} days with the version's grouping, threshold and window.
     * The run passes when there is at least one case and every case passes; backtest numbers are informational.
     */
    @Transactional
    public TestRunResponse runTest(UUID ruleId, Integer versionNo, Integer backtestDays) {
        CurrentUser user = currentUser.require();
        DetectionRule rule = load(user.tenantId(), ruleId);
        rule.requireEditable("test");
        DetectionRuleVersion version = version(rule, versionNo == null ? rule.getLatestVersion() : versionNo);
        RuleDefinition definition = version.definition();
        RuleDefinition.Compiled compiled = definition.compile();

        List<Map<String, Object>> caseResults = new ArrayList<>();
        int passed = 0;
        for (DetectionTestCase testCase : testCases.findByRuleIdOrderByCreatedAt(ruleId)) {
            boolean matched = EventMatcher.matches(compiled.query().filter(), EventMatcher.event(testCase.getEvent()));
            boolean ok = matched == testCase.isExpectMatch();
            passed += ok ? 1 : 0;
            caseResults.add(json.convertValue(new CaseResult(testCase.getId(), testCase.getName(),
                    testCase.isExpectMatch(), matched, ok), new TypeReference<Map<String, Object>>() {}));
        }

        Instant now = clock.instant();
        int days = backtestDays == null ? BACKTEST_DEFAULT_DAYS : backtestDays;
        TimeWindow window = new TimeWindow(now.minus(Duration.ofDays(days)), now);
        long matches = telemetry.count(rule.getTenantId(), compiled.query().filter(), window);
        List<AlertGroup> groups = telemetry.alertGroups(rule.getTenantId(), compiled.query().filter(), compiled.groupBy(),
                window, definition.windowMinutes(), definition.threshold(), MAX_BACKTEST_ALERTS);
        List<Map<String, Object>> samples = groups.stream().limit(10)
                .map(g -> json.convertValue(g, new TypeReference<Map<String, Object>>() {})).toList();

        DetectionTestRun run = testRuns.save(new DetectionTestRun(rule, version.getVersionNo(), caseResults.size(),
                passed, caseResults, window.from(), window.to(), matches, groups.size(), samples, user.userId(), now));
        journal.record(rule, user, EventType.TESTED, "DETECTION_RULE_TESTED",
                "Version " + version.getVersionNo() + (run.isPassed() ? " passed" : " failed") + ": " + passed + "/"
                        + caseResults.size() + " test case(s); backtest " + groups.size() + " alert(s) in " + days + " day(s)",
                details("versionNo", version.getVersionNo(), "passed", run.isPassed(), "backtestAlerts", groups.size()));
        rules.flush();
        return queries.testRuns(ruleId, run.getId(), 1).get(0);
    }

    // ---- lifecycle -----------------------------------------------------------------

    @Transactional
    public RuleDetail deploy(UUID ruleId, Long expectedVersion, String note) {
        CurrentUser user = currentUser.require();
        DetectionRule rule = loadForUpdate(user.tenantId(), ruleId, expectedVersion);
        if (rule.getStatus() != RuleStatus.DRAFT && !rule.hasPendingChanges()) {
            throw new BusinessException(HttpStatus.CONFLICT, "ALREADY_DEPLOYED",
                    "Version " + rule.getLatestVersion() + " is already deployed.");
        }
        boolean tested = testRuns.findFirstByRuleIdAndVersionNoOrderByCreatedAtDesc(ruleId, rule.getLatestVersion())
                .map(DetectionTestRun::isPassed).orElse(false);
        if (!tested) {
            throw new BusinessException(HttpStatus.CONFLICT, "TEST_REQUIRED",
                    "Version " + rule.getLatestVersion() + " needs a passing test run before it can be deployed.");
        }
        Integer previous = rule.getDeployedVersion();
        rule.deploy(user.userId(), clock.instant());
        String text = blankToNull(note);
        journal.record(rule, user, EventType.DEPLOYED, "DETECTION_RULE_DEPLOYED",
                "Version " + rule.getLatestVersion() + " deployed"
                        + (previous == null ? "" : " (replaces version " + previous + ")") + (text == null ? "" : ": " + text),
                details("versionNo", rule.getLatestVersion(), "previousVersion", previous, "note", text));
        return refreshed(ruleId);
    }

    @Transactional
    public RuleDetail disable(UUID ruleId, Long expectedVersion, String note) {
        return lifecycle(ruleId, expectedVersion, note, RuleAction.DISABLE);
    }

    @Transactional
    public RuleDetail enable(UUID ruleId, Long expectedVersion, String note) {
        return lifecycle(ruleId, expectedVersion, note, RuleAction.ENABLE);
    }

    @Transactional
    public RuleDetail deprecate(UUID ruleId, Long expectedVersion, String note) {
        return lifecycle(ruleId, expectedVersion, note, RuleAction.DEPRECATE);
    }

    private RuleDetail lifecycle(UUID ruleId, Long expectedVersion, String note, RuleAction action) {
        CurrentUser user = currentUser.require();
        DetectionRule rule = loadForUpdate(user.tenantId(), ruleId, expectedVersion);
        RuleStatus from = rule.getStatus();
        Instant now = clock.instant();
        EventType type = switch (action) {
            case DISABLE -> {
                rule.disable(now);
                yield EventType.DISABLED;
            }
            case ENABLE -> {
                rule.enable(now);
                yield EventType.ENABLED;
            }
            case DEPRECATE -> {
                rule.deprecate(now);
                yield EventType.DEPRECATED;
            }
            case DEPLOY -> throw new IllegalArgumentException("use deploy()");
        };
        String text = blankToNull(note);
        journal.record(rule, user, type, "DETECTION_RULE_" + type.name(),
                from + " → " + rule.getStatus() + (text == null ? "" : ": " + text),
                details("from", from, "to", rule.getStatus(), "note", text));
        return refreshed(ruleId);
    }

    // ---- helpers -------------------------------------------------------------------

    /** Why the latest version cannot be deployed now, or null if it can. */
    private static String deployBlockedReason(RuleSummary s) {
        if (s.status() == RuleStatus.DEPRECATED) {
            return "Deprecated rules cannot be deployed.";
        }
        if (s.status() != RuleStatus.DRAFT && !s.pendingChanges()) {
            return null;
        }
        if (s.latestVersionPassed() == null) {
            return "Version " + s.latestVersion() + " has not been tested yet.";
        }
        return s.latestVersionPassed() ? null : "The last test of version " + s.latestVersion() + " failed.";
    }

    DetectionRule load(UUID tenantId, UUID ruleId) {
        return rules.findByIdAndTenantId(ruleId, tenantId)
                .orElseThrow(() -> new ResourceNotFoundException("Detection rule", ruleId));
    }

    private DetectionRule loadForUpdate(UUID tenantId, UUID ruleId, Long expected) {
        DetectionRule rule = load(tenantId, ruleId);
        Conflicts.requireVersion(rule.getVersion(), expected);
        return rule;
    }

    private DetectionRuleVersion latestVersion(DetectionRule rule) {
        return version(rule, rule.getLatestVersion());
    }

    private DetectionRuleVersion version(DetectionRule rule, int versionNo) {
        return versions.findByRuleIdAndVersionNo(rule.getId(), versionNo)
                .orElseThrow(() -> new ResourceNotFoundException("Rule version", rule.getReference() + " v" + versionNo));
    }

    private void requireUniqueName(UUID tenantId, String name, UUID exceptId) {
        boolean taken = exceptId == null ? rules.existsByTenantIdAndNameIgnoreCase(tenantId, name)
                : rules.existsByTenantIdAndNameIgnoreCaseAndIdNot(tenantId, name, exceptId);
        if (taken) {
            throw new BusinessException(HttpStatus.CONFLICT, "RULE_NAME_TAKEN", "A rule with this name already exists.");
        }
    }

    private List<String> techniqueIds(List<String> ids) {
        return ids == null ? List.of() : List.copyOf(attack.requireTechniques(ids).keySet());
    }

    /** JDBC reads do not trigger Hibernate auto-flush, so pending changes are written first. */
    private RuleDetail refreshed(UUID ruleId) {
        rules.flush();
        return detail(ruleId);
    }

    private Instant weekAgo() {
        return clock.instant().minus(Duration.ofDays(7));
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }
}

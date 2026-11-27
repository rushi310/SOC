package com.cybersoc.hunting;

import static com.cybersoc.hunting.HuntJournal.details;

import com.cybersoc.alert.AlertService;
import com.cybersoc.alert.AlertService.NewAlert;
import com.cybersoc.alert.AlertService.RaisedAlert;
import com.cybersoc.attack.AttackCatalog;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.detection.DetectionDtos.CreateRuleRequest;
import com.cybersoc.detection.DetectionDtos.DefinitionRequest;
import com.cybersoc.detection.DetectionDtos.RuleDetail;
import com.cybersoc.detection.DetectionRuleService;
import com.cybersoc.hunting.HuntDtos.Capabilities;
import com.cybersoc.hunting.HuntDtos.CreateHuntRequest;
import com.cybersoc.hunting.HuntDtos.Created;
import com.cybersoc.hunting.HuntDtos.HuntAlert;
import com.cybersoc.hunting.HuntDtos.HuntDetail;
import com.cybersoc.hunting.HuntDtos.HuntInvestigation;
import com.cybersoc.hunting.HuntDtos.HuntQuery;
import com.cybersoc.hunting.HuntDtos.HuntRule;
import com.cybersoc.hunting.HuntDtos.HuntSummary;
import com.cybersoc.hunting.HuntDtos.OpenInvestigationRequest;
import com.cybersoc.hunting.HuntDtos.PromoteRequest;
import com.cybersoc.hunting.HuntDtos.RaiseAlertRequest;
import com.cybersoc.hunting.HuntDtos.RunDetail;
import com.cybersoc.hunting.HuntDtos.RunSummary;
import com.cybersoc.hunting.HuntDtos.TechniqueRef;
import com.cybersoc.hunting.HuntDtos.TimelineEntry;
import com.cybersoc.hunting.HuntDtos.UpdateHuntRequest;
import com.cybersoc.hunting.HuntEnums.AlertOrigin;
import com.cybersoc.hunting.HuntEnums.EventType;
import com.cybersoc.hunting.HuntEnums.Outcome;
import com.cybersoc.investigation.InvestigationDtos.CreateInvestigationRequest;
import com.cybersoc.investigation.InvestigationDtos.InvestigationDetail;
import com.cybersoc.investigation.InvestigationService;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import com.cybersoc.telemetry.TelemetryDtos.EventRow;
import com.cybersoc.telemetry.TelemetryDtos.GroupRow;
import com.cybersoc.telemetry.TelemetryDtos.QueryResult;
import com.cybersoc.telemetry.TelemetryService;
import com.cybersoc.telemetry.TimeWindow;
import com.cybersoc.telemetry.query.ParsedQuery;
import com.cybersoc.telemetry.query.TelemetryField;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.stream.Stream;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Threat hunts: saved hypotheses with a telemetry query, runs with result snapshots, ATT&CK mapping, and acting on
 * findings: raise an alert from an event, link alerts, open or link investigations, promote the hunt to a detection
 * rule. Other modules are used through their services ({@link AlertService}, {@link InvestigationService},
 * {@link DetectionRuleService}); hunting never writes their tables. Every lookup is tenant-scoped; every change is
 * journaled (timeline + audit) in the same transaction; a concluded hunt is read-only.
 */
@Service
public class HuntService {

    static final String ALERT_SOURCE = "Threat hunt";

    private final HuntRepository hunts;
    private final HuntRunRepository runs;
    private final HuntQueryRepository queries;
    private final HuntJournal journal;
    private final TelemetryService telemetry;
    private final AttackCatalog attack;
    private final AlertService alertService;
    private final InvestigationService investigationService;
    private final DetectionRuleService ruleService;
    private final CurrentUserProvider currentUser;
    private final EntityManager entityManager;
    private final ObjectMapper json;
    private final Clock clock;

    @SuppressWarnings("java:S107")
    public HuntService(HuntRepository hunts, HuntRunRepository runs, HuntQueryRepository queries, HuntJournal journal,
                       TelemetryService telemetry, AttackCatalog attack, AlertService alertService,
                       InvestigationService investigationService, DetectionRuleService ruleService,
                       CurrentUserProvider currentUser, EntityManager entityManager, ObjectMapper json, Clock clock) {
        this.hunts = hunts;
        this.runs = runs;
        this.queries = queries;
        this.journal = journal;
        this.telemetry = telemetry;
        this.attack = attack;
        this.alertService = alertService;
        this.investigationService = investigationService;
        this.ruleService = ruleService;
        this.currentUser = currentUser;
        this.entityManager = entityManager;
        this.json = json;
        this.clock = clock;
    }

    // ---- reads ---------------------------------------------------------------------

    @Transactional(readOnly = true)
    public PageResponse<HuntSummary> search(HuntQuery query) {
        return queries.search(currentUser.require().tenantId(), query);
    }

    @Transactional(readOnly = true)
    public HuntDetail detail(UUID huntId) {
        UUID tenantId = currentUser.require().tenantId();
        HuntQueryRepository.HuntRow row = queries.detail(tenantId, huntId)
                .orElseThrow(() -> new ResourceNotFoundException("Hunt", huntId));
        HuntSummary s = row.summary();
        boolean manage = currentUser.hasPermission(Permissions.HUNTS_MANAGE);
        Capabilities capabilities = new Capabilities(manage,
                manage && currentUser.hasPermission(Permissions.INVESTIGATIONS_MANAGE),
                manage && currentUser.hasPermission(Permissions.DETECTIONS_MANAGE));
        return new HuntDetail(s.id(), s.reference(), s.title(), row.hypothesis(), row.query(), s.status(), s.outcome(),
                row.conclusion(), s.ownerName(), row.createdByName(), queries.techniques(huntId), s.runCount(),
                s.lastRunAt(), s.lastMatchCount(), s.alertCount(), s.investigationCount(), s.ruleCount(),
                row.concludedAt(), row.createdAt(), s.updatedAt(), row.version(), capabilities);
    }

    @Transactional(readOnly = true)
    public List<RunSummary> runs(UUID huntId) {
        UUID tenantId = readable(huntId);
        return queries.runs(tenantId, huntId, 50);
    }

    /** A stored run with its result snapshot (the telemetry itself may have been purged since). */
    @Transactional(readOnly = true)
    public RunDetail run(UUID huntId, UUID runId) {
        UUID tenantId = readable(huntId);
        HuntQueryRepository.RunRow row = queries.run(tenantId, huntId, runId)
                .orElseThrow(() -> new ResourceNotFoundException("Hunt run", runId));
        List<String> groupBy = groupBy(row.summary().query());
        if (row.summary().aggregated()) {
            return new RunDetail(row.summary(), groupBy, List.of(),
                    queries.read(row.results(), new TypeReference<List<GroupRow>>() {}), true);
        }
        return new RunDetail(row.summary(), groupBy, queries.read(row.results(), new TypeReference<List<EventRow>>() {}),
                List.of(), true);
    }

    @Transactional(readOnly = true)
    public List<HuntAlert> alerts(UUID huntId) {
        UUID tenantId = readable(huntId);
        return queries.alerts(tenantId, huntId);
    }

    @Transactional(readOnly = true)
    public List<HuntInvestigation> investigations(UUID huntId) {
        UUID tenantId = readable(huntId);
        return queries.investigations(tenantId, huntId);
    }

    @Transactional(readOnly = true)
    public List<HuntRule> rules(UUID huntId) {
        UUID tenantId = readable(huntId);
        return queries.rules(tenantId, huntId);
    }

    @Transactional(readOnly = true)
    public List<TimelineEntry> timeline(UUID huntId) {
        UUID tenantId = readable(huntId);
        return queries.timeline(tenantId, huntId);
    }

    // ---- authoring and lifecycle -----------------------------------------------------

    @Transactional
    public HuntDetail create(CreateHuntRequest request) {
        CurrentUser user = currentUser.require();
        String query = request.query().trim();
        TelemetryService.parse(query, true);
        List<String> techniques = techniqueIds(request.techniqueIds());
        Hunt hunt = hunts.saveAndFlush(new Hunt(user.tenantId(), request.title().trim(),
                blankToNull(request.hypothesis()), query, user.userId(), clock.instant()));
        entityManager.refresh(hunt); // loads the database-generated reference (HNT-000123)
        queries.replaceTechniques(user.tenantId(), hunt.getId(), techniques);
        journal.record(hunt, user, EventType.CREATED, "HUNT_CREATED", "Hunt created: " + hunt.getTitle(),
                details("techniques", techniques));
        return refreshed(hunt.getId());
    }

    @Transactional
    public HuntDetail update(UUID huntId, UpdateHuntRequest request) {
        CurrentUser user = currentUser.require();
        Hunt hunt = loadForUpdate(user.tenantId(), huntId, request.version());
        hunt.requireActive("update");
        Map<String, Object> changes = new TreeMap<>();
        String title = request.title() == null ? null : request.title().trim();
        if (title != null && !title.equals(hunt.getTitle())) {
            changes.put("title", title);
        }
        if (request.hypothesis() != null) {
            changes.put("hypothesis", "updated");
        }
        String query = request.query() == null ? null : request.query().trim();
        String before = hunt.getQuery();
        if (query != null && !query.equals(before)) {
            TelemetryService.parse(query, true);
        } else {
            query = null;
        }
        if (request.techniqueIds() != null) {
            List<String> previous = queries.techniques(huntId).stream().map(TechniqueRef::id).toList();
            List<String> next = techniqueIds(request.techniqueIds());
            if (!previous.equals(next)) {
                queries.replaceTechniques(user.tenantId(), huntId, next);
                journal.record(hunt, user, EventType.TECHNIQUES_CHANGED, "HUNT_TECHNIQUES_CHANGED",
                        next.isEmpty() ? "ATT&CK mapping removed" : "ATT&CK mapping: " + String.join(", ", next),
                        details("before", previous, "after", next));
            }
        }
        if (!changes.isEmpty() || query != null) {
            hunt.update(title, request.hypothesis(), query, clock.instant());
        }
        if (query != null) {
            journal.record(hunt, user, EventType.QUERY_CHANGED, "HUNT_QUERY_CHANGED", "Query changed",
                    details("before", before, "after", query));
        }
        if (!changes.isEmpty()) {
            journal.record(hunt, user, EventType.UPDATED, "HUNT_UPDATED",
                    "Updated " + String.join(", ", changes.keySet()), changes);
        }
        return refreshed(huntId);
    }

    @Transactional
    public HuntDetail conclude(UUID huntId, Outcome outcome, String conclusion, Long version) {
        CurrentUser user = currentUser.require();
        Hunt hunt = loadForUpdate(user.tenantId(), huntId, version);
        hunt.conclude(outcome, conclusion, clock.instant());
        journal.record(hunt, user, EventType.CONCLUDED, "HUNT_CONCLUDED",
                "Concluded: " + label(outcome), details("outcome", outcome));
        return refreshed(huntId);
    }

    @Transactional
    public HuntDetail reopen(UUID huntId, Long version, String note) {
        CurrentUser user = currentUser.require();
        Hunt hunt = loadForUpdate(user.tenantId(), huntId, version);
        Outcome previous = hunt.getOutcome();
        hunt.reopen(clock.instant());
        String text = blankToNull(note);
        journal.record(hunt, user, EventType.REOPENED, "HUNT_REOPENED",
                "Reopened (was: " + label(previous) + ")" + (text == null ? "" : ": " + text),
                details("previousOutcome", previous, "note", text));
        return refreshed(huntId);
    }

    // ---- runs ------------------------------------------------------------------------

    /** Runs the hunt's current query over a window (default: last 7 days) and stores the run with a snapshot. */
    @Transactional
    public RunDetail runHunt(UUID huntId, Instant from, Instant to) {
        CurrentUser user = currentUser.require();
        Hunt hunt = load(user.tenantId(), huntId);
        hunt.requireActive("run");
        ParsedQuery parsed = TelemetryService.parse(hunt.getQuery(), true);
        QueryResult result = telemetry.run(user.tenantId(), parsed, TimeWindow.resolve(from, to, clock),
                HuntRun.SNAPSHOT_ROWS);
        List<Map<String, Object>> snapshot = (result.aggregated()
                ? result.groups().stream().map(g -> (Object) g) : result.events().stream().map(e -> (Object) e))
                .map(row -> json.convertValue(row, new TypeReference<Map<String, Object>>() {})).toList();
        Instant now = clock.instant();
        HuntRun run = runs.save(new HuntRun(hunt, result.query(), result.from(), result.to(), result.matchCount(),
                result.aggregated(), result.truncated(), result.durationMs(), snapshot, user.userId(), now));
        hunt.ran(now);
        journal.record(hunt, user, EventType.RUN, "HUNT_RUN",
                "Run: " + result.matchCount() + " matching event(s)"
                        + (result.aggregated() ? " in " + result.groups().size() + " group(s)" : ""),
                details("runId", run.getId(), "matchCount", result.matchCount(), "from", result.from().toString(),
                        "to", result.to().toString()));
        hunts.flush();
        return run(huntId, run.getId());
    }

    // ---- alerts ----------------------------------------------------------------------

    /** Raises a NEW alert from one telemetry event found by the hunt and links it to the hunt. */
    @Transactional
    public HuntAlert raiseAlert(UUID huntId, RaiseAlertRequest request) {
        CurrentUser user = currentUser.require();
        Hunt hunt = load(user.tenantId(), huntId);
        hunt.requireActive("raise alerts from");
        EventRow event = telemetry.event(user.tenantId(), request.eventId());
        String title = request.title() == null || request.title().isBlank()
                ? "Hunt finding: " + hunt.getTitle() : request.title().trim();
        String note = blankToNull(request.note());
        RaisedAlert alert = alertService.raise(new NewAlert(user.tenantId(), title,
                "Raised from threat hunt " + hunt.getReference() + " (" + hunt.getTitle() + ") by " + user.email()
                        + ". Event: " + describe(event) + "." + (note == null ? "" : " Note: " + note)
                        + " Telemetry is SIMULATED (synthetic data).",
                request.severity(), ALERT_SOURCE, event.sourceIp(), event.destinationIp(), event.occurredAt(),
                user.userId(), user.email(), "hunt", hunt.getReference()));
        queries.linkAlert(user.tenantId(), huntId, alert.id(), AlertOrigin.RAISED, event.id(), user.userId(),
                clock.instant());
        journal.record(hunt, user, EventType.ALERT_RAISED, "HUNT_ALERT_RAISED",
                "Alert " + alert.reference() + " raised from a finding (" + label(request.severity()) + ")",
                details("alertId", alert.id(), "eventId", event.id(), "severity", request.severity()));
        return queries.alerts(user.tenantId(), huntId).stream().filter(a -> a.alertId().equals(alert.id()))
                .findFirst().orElseThrow();
    }

    @Transactional
    public List<HuntAlert> linkAlerts(UUID huntId, List<UUID> alertIds) {
        CurrentUser user = currentUser.require();
        Hunt hunt = load(user.tenantId(), huntId);
        hunt.requireActive("link alerts to");
        Set<UUID> requested = new LinkedHashSet<>(alertIds);
        Map<UUID, String> references = alertService.references(user.tenantId(), requested);
        requireAll(requested, references, "Alert");
        List<String> linked = new ArrayList<>();
        for (UUID id : requested) {
            if (queries.linkAlert(user.tenantId(), huntId, id, AlertOrigin.LINKED, null, user.userId(), clock.instant())) {
                linked.add(references.get(id));
            }
        }
        if (!linked.isEmpty()) {
            journal.record(hunt, user, EventType.ALERTS_LINKED, "HUNT_ALERTS_LINKED",
                    linked.size() + " alert(s) linked: " + String.join(", ", linked), details("alerts", linked));
        }
        return queries.alerts(user.tenantId(), huntId);
    }

    @Transactional
    public void unlinkAlert(UUID huntId, UUID alertId) {
        CurrentUser user = currentUser.require();
        Hunt hunt = load(user.tenantId(), huntId);
        hunt.requireActive("change the links of");
        if (!queries.unlinkAlert(user.tenantId(), huntId, alertId)) {
            throw new ResourceNotFoundException("Linked alert", alertId);
        }
        String reference = alertService.references(user.tenantId(), Set.of(alertId)).getOrDefault(alertId, alertId.toString());
        journal.record(hunt, user, EventType.ALERT_UNLINKED, "HUNT_ALERT_UNLINKED", "Alert " + reference + " removed",
                details("alert", reference));
    }

    // ---- investigations --------------------------------------------------------------

    /**
     * Opens an investigation from the hunt: hypothesis copied, the hunt's alerts linked. Needs hunts.manage and
     * investigations.manage (checked by the controller).
     */
    @Transactional
    public Created openInvestigation(UUID huntId, OpenInvestigationRequest request) {
        CurrentUser user = currentUser.require();
        Hunt hunt = load(user.tenantId(), huntId);
        hunt.requireActive("open investigations from");
        String title = request.title() == null || request.title().isBlank()
                ? hunt.getTitle() : request.title().trim();
        InvestigationDetail investigation = investigationService.create(new CreateInvestigationRequest(title,
                "From threat hunt " + hunt.getReference() + ". "
                        + (hunt.getHypothesis() == null ? "" : hunt.getHypothesis()),
                request.priority(), null, queries.alertIds(huntId), List.of()));
        queries.linkInvestigation(user.tenantId(), huntId, investigation.id(), user.userId(), clock.instant());
        journal.record(hunt, user, EventType.INVESTIGATION_OPENED, "HUNT_INVESTIGATION_OPENED",
                "Investigation " + investigation.reference() + " opened from the hunt",
                details("investigationId", investigation.id()));
        return new Created(investigation.id(), investigation.reference());
    }

    @Transactional
    public List<HuntInvestigation> linkInvestigations(UUID huntId, List<UUID> investigationIds) {
        CurrentUser user = currentUser.require();
        Hunt hunt = load(user.tenantId(), huntId);
        hunt.requireActive("link investigations to");
        Set<UUID> requested = new LinkedHashSet<>(investigationIds);
        Map<UUID, String> references = investigationService.references(user.tenantId(), requested);
        requireAll(requested, references, "Investigation");
        List<String> linked = new ArrayList<>();
        for (UUID id : requested) {
            if (queries.linkInvestigation(user.tenantId(), huntId, id, user.userId(), clock.instant())) {
                linked.add(references.get(id));
            }
        }
        if (!linked.isEmpty()) {
            journal.record(hunt, user, EventType.INVESTIGATIONS_LINKED, "HUNT_INVESTIGATIONS_LINKED",
                    linked.size() + " investigation(s) linked: " + String.join(", ", linked),
                    details("investigations", linked));
        }
        return queries.investigations(user.tenantId(), huntId);
    }

    @Transactional
    public void unlinkInvestigation(UUID huntId, UUID investigationId) {
        CurrentUser user = currentUser.require();
        Hunt hunt = load(user.tenantId(), huntId);
        hunt.requireActive("change the links of");
        if (!queries.unlinkInvestigation(user.tenantId(), huntId, investigationId)) {
            throw new ResourceNotFoundException("Linked investigation", investigationId);
        }
        String reference = investigationService.references(user.tenantId(), Set.of(investigationId))
                .getOrDefault(investigationId, investigationId.toString());
        journal.record(hunt, user, EventType.INVESTIGATION_UNLINKED, "HUNT_INVESTIGATION_UNLINKED",
                "Investigation " + reference + " removed", details("investigation", reference));
    }

    // ---- promotion to a detection rule -----------------------------------------------

    /**
     * Turns the hunt into a DRAFT detection rule: the filter becomes the rule query, a {@code | count by} becomes the
     * rule's grouping, the ATT&CK mapping is copied. The rule still needs test cases, a passing test and a deployment.
     * Needs hunts.manage and detections.manage (checked by the controller). Works on concluded hunts too.
     */
    @Transactional
    public Created promote(UUID huntId, PromoteRequest request) {
        CurrentUser user = currentUser.require();
        Hunt hunt = load(user.tenantId(), huntId);
        ParsedQuery parsed = TelemetryService.parse(hunt.getQuery(), true);
        String name = request.name() == null || request.name().isBlank() ? hunt.getTitle() : request.name().trim();
        List<String> techniques = queries.techniques(huntId).stream().map(TechniqueRef::id).toList();
        RuleDetail rule = ruleService.create(new CreateRuleRequest(name,
                (hunt.getHypothesis() == null ? "" : hunt.getHypothesis() + "\n\n") + "Promoted from threat hunt "
                        + hunt.getReference() + ".",
                new DefinitionRequest(parsed.filterText(),
                        parsed.groupBy().stream().map(TelemetryField::fieldName).toList(),
                        request.threshold() == null ? 1 : request.threshold(),
                        request.windowMinutes() == null ? 60 : request.windowMinutes(), request.severity()),
                techniques), "Promoted from hunt " + hunt.getReference());
        queries.linkRule(user.tenantId(), huntId, rule.id(), user.userId(), clock.instant());
        journal.record(hunt, user, EventType.PROMOTED_TO_RULE, "HUNT_PROMOTED_TO_RULE",
                "Promoted to detection rule " + rule.reference() + " (draft)", details("ruleId", rule.id()));
        return new Created(rule.id(), rule.reference());
    }

    // ---- helpers -------------------------------------------------------------------

    Hunt load(UUID tenantId, UUID huntId) {
        return hunts.findByIdAndTenantId(huntId, tenantId).orElseThrow(() -> new ResourceNotFoundException("Hunt", huntId));
    }

    private UUID readable(UUID huntId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, huntId);
        return tenantId;
    }

    private Hunt loadForUpdate(UUID tenantId, UUID huntId, Long version) {
        Hunt hunt = load(tenantId, huntId);
        Conflicts.requireVersion(hunt.getVersion(), version);
        return hunt;
    }

    private static void requireAll(Set<UUID> requested, Map<UUID, String> found, String noun) {
        for (UUID id : requested) {
            if (!found.containsKey(id)) {
                throw new ResourceNotFoundException(noun, id);
            }
        }
    }

    private List<String> techniqueIds(List<String> ids) {
        return ids == null ? List.of() : List.copyOf(attack.requireTechniques(ids).keySet());
    }

    private static List<String> groupBy(String query) {
        try {
            return TelemetryService.parse(query, true).groupBy().stream().map(TelemetryField::fieldName).toList();
        } catch (RuntimeException e) {
            return List.of(); // a stored run of a query the language no longer accepts
        }
    }

    /** One-line description of an event for an alert. */
    static String describe(EventRow e) {
        List<String> parts = new ArrayList<>();
        Stream.of(
                e.eventType() == null ? null : e.eventType().toLowerCase(),
                e.hostName() == null ? null : "host " + e.hostName(),
                e.userName() == null ? null : "user " + e.userName(),
                e.processName() == null ? null : "process " + e.processName(),
                e.commandLine() == null ? null : "command line \"" + truncate(e.commandLine(), 200) + "\"",
                e.dnsQuery() == null ? null : "query " + e.dnsQuery(),
                e.sourceIp() == null ? null : "from " + e.sourceIp(),
                e.destinationIp() == null ? null : "to " + e.destinationIp()
                        + (e.destinationPort() == null ? "" : ":" + e.destinationPort()),
                e.authOutcome() == null ? null : "sign-in " + e.authOutcome().toLowerCase(),
                "at " + e.occurredAt())
                .filter(p -> p != null).forEach(parts::add);
        return String.join(", ", parts);
    }

    private static String truncate(String text, int max) {
        return text.length() > max ? text.substring(0, max - 3) + "..." : text;
    }

    /** JDBC reads do not trigger Hibernate auto-flush, so pending changes are written first. */
    private HuntDetail refreshed(UUID huntId) {
        hunts.flush();
        return detail(huntId);
    }

    private static String label(Enum<?> value) {
        return value == null ? "none" : value.name().toLowerCase().replace('_', ' ');
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }
}

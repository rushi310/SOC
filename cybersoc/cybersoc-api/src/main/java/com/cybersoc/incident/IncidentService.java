package com.cybersoc.incident;

import com.cybersoc.alert.AlertDtos.AlertSummary;
import com.cybersoc.alert.AlertService;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.incident.IncidentDtos.Capabilities;
import com.cybersoc.incident.IncidentDtos.CreateIncidentRequest;
import com.cybersoc.incident.IncidentDtos.CreateTaskRequest;
import com.cybersoc.incident.IncidentDtos.EvidenceRequest;
import com.cybersoc.incident.IncidentDtos.EvidenceResponse;
import com.cybersoc.incident.IncidentDtos.IncidentDetail;
import com.cybersoc.incident.IncidentDtos.IncidentQuery;
import com.cybersoc.incident.IncidentDtos.IncidentSummary;
import com.cybersoc.incident.IncidentDtos.TaskResponse;
import com.cybersoc.incident.IncidentDtos.TimelineEntry;
import com.cybersoc.incident.IncidentDtos.TransitionRequest;
import com.cybersoc.incident.IncidentDtos.UpdateIncidentRequest;
import com.cybersoc.incident.IncidentDtos.UpdateTaskRequest;
import com.cybersoc.incident.IncidentEnums.ContainmentStatus;
import com.cybersoc.incident.IncidentEnums.EventType;
import com.cybersoc.incident.IncidentEnums.TaskStatus;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import com.cybersoc.user.UserDirectoryService;
import jakarta.persistence.EntityManager;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Incident lifecycle and workspace (alerts, tasks, evidence, notes). Containment lives in {@link ContainmentService}.
 * Every change is journaled (timeline + audit) in the same transaction; every lookup is tenant-scoped.
 */
@Service
public class IncidentService {

    private static final EnumSet<TaskStatus> OPEN_TASKS = EnumSet.of(TaskStatus.OPEN, TaskStatus.IN_PROGRESS);
    private static final EnumSet<ContainmentStatus> OUTSTANDING =
            EnumSet.of(ContainmentStatus.PENDING_APPROVAL, ContainmentStatus.APPROVED);

    private final IncidentRepository incidents;
    private final IncidentTaskRepository tasks;
    private final IncidentEvidenceRepository evidence;
    private final ContainmentActionRepository containment;
    private final IncidentQueryRepository queries;
    private final IncidentJournal journal;
    private final AlertService alertService;
    private final UserDirectoryService directory;
    private final CurrentUserProvider currentUser;
    private final EntityManager entityManager;
    private final Clock clock;

    public IncidentService(IncidentRepository incidents, IncidentTaskRepository tasks,
                           IncidentEvidenceRepository evidence, ContainmentActionRepository containment,
                           IncidentQueryRepository queries, IncidentJournal journal, AlertService alertService,
                           UserDirectoryService directory, CurrentUserProvider currentUser, EntityManager entityManager,
                           Clock clock) {
        this.incidents = incidents;
        this.tasks = tasks;
        this.evidence = evidence;
        this.containment = containment;
        this.queries = queries;
        this.journal = journal;
        this.alertService = alertService;
        this.directory = directory;
        this.currentUser = currentUser;
        this.entityManager = entityManager;
        this.clock = clock;
    }

    // ---- reads ---------------------------------------------------------------------

    @Transactional(readOnly = true)
    public PageResponse<IncidentSummary> search(IncidentQuery query) {
        CurrentUser user = currentUser.require();
        return queries.search(user.tenantId(), user.userId(), query);
    }

    @Transactional(readOnly = true)
    public IncidentDetail detail(UUID incidentId) {
        UUID tenantId = currentUser.require().tenantId();
        IncidentQueryRepository.IncidentRow row = queries.detail(tenantId, incidentId)
                .orElseThrow(() -> new ResourceNotFoundException("Incident", incidentId));
        IncidentSummary s = row.summary();
        Capabilities capabilities = new Capabilities(
                currentUser.hasPermission(Permissions.INCIDENTS_UPDATE),
                currentUser.hasPermission(Permissions.INCIDENTS_CONTAIN),
                currentUser.hasPermission(Permissions.CONTAINMENT_APPROVE));
        List<IncidentStatus> transitions = capabilities.update() ? List.copyOf(s.status().next()) : List.of();
        return new IncidentDetail(s.id(), s.reference(), s.title(), row.description(), s.severity(), s.status(),
                s.category(), s.assigneeId(), s.assigneeName(), row.createdById(), row.createdByName(), s.slaDueAt(),
                s.slaBreached(), row.resolutionSummary(), row.resolvedAt(), row.closedAt(), s.createdAt(), s.updatedAt(),
                row.version(), s.alertCount(), row.openTaskCount(), row.evidenceCount(),
                row.outstandingContainmentCount(), transitions, capabilities);
    }

    /**
     * References (INC-000123) of those given incidents that exist in the tenant, for modules that link to incidents
     * (investigations) without reading the incident tables. Missing ids are simply absent.
     */
    @Transactional(readOnly = true)
    public Map<UUID, String> references(UUID tenantId, Collection<UUID> incidentIds) {
        Map<UUID, String> references = new HashMap<>();
        if (!incidentIds.isEmpty()) {
            incidents.findByTenantIdAndIdIn(tenantId, incidentIds)
                    .forEach(i -> references.put(i.getId(), i.getReference()));
        }
        return references;
    }

    @Transactional(readOnly = true)
    public List<AlertSummary> linkedAlerts(UUID incidentId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, incidentId);
        return alertService.forIncident(tenantId, incidentId);
    }

    @Transactional(readOnly = true)
    public List<TaskResponse> tasks(UUID incidentId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, incidentId);
        return queries.tasks(tenantId, incidentId);
    }

    @Transactional(readOnly = true)
    public List<EvidenceResponse> evidence(UUID incidentId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, incidentId);
        return queries.evidence(tenantId, incidentId);
    }

    @Transactional(readOnly = true)
    public List<TimelineEntry> timeline(UUID incidentId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, incidentId);
        return queries.timeline(tenantId, incidentId);
    }

    // ---- lifecycle -----------------------------------------------------------------

    @Transactional
    public IncidentDetail create(CreateIncidentRequest request) {
        CurrentUser user = currentUser.require();
        if (request.assigneeId() != null) {
            directory.requireEligible(user.tenantId(), request.assigneeId(), Permissions.INCIDENTS_UPDATE);
        }
        Incident incident = new Incident(user.tenantId(), request.title().trim(), blankToNull(request.description()),
                request.severity(), request.category(), request.assigneeId(), user.userId(), clock.instant());
        incidents.saveAndFlush(incident);
        entityManager.refresh(incident); // loads the database-generated reference (INC-000123)
        journal.record(incident, user, EventType.CREATED, "INCIDENT_CREATED",
                "Incident opened: " + incident.getTitle(),
                details("severity", incident.getSeverity(), "category", incident.getCategory()));
        List<UUID> alertIds = request.alertIds() == null ? List.of() : request.alertIds();
        if (!alertIds.isEmpty()) {
            linkAlerts(incident, user, alertIds);
        }
        return refreshed(incident.getId());
    }

    @Transactional
    public IncidentDetail update(UUID incidentId, UpdateIncidentRequest request) {
        CurrentUser user = currentUser.require();
        Incident incident = loadForUpdate(user.tenantId(), incidentId, request.version());
        Map<String, Object> changes = new HashMap<>();
        if (request.title() != null && !request.title().trim().equals(incident.getTitle())) {
            changes.put("title", request.title().trim());
        }
        if (request.severity() != null && request.severity() != incident.getSeverity()) {
            changes.put("severity", request.severity().name());
        }
        if (request.category() != null && request.category() != incident.getCategory()) {
            changes.put("category", request.category().name());
        }
        if (request.description() != null) {
            changes.put("description", "updated");
        }
        if (changes.isEmpty()) {
            return detail(incidentId);
        }
        incident.classify(request.title() == null ? null : request.title().trim(), request.description(),
                request.severity(), request.category(), clock.instant());
        journal.record(incident, user, EventType.UPDATED, "INCIDENT_UPDATED",
                "Updated " + String.join(", ", changes.keySet().stream().sorted().toList()), changes);
        return refreshed(incidentId);
    }

    @Transactional
    public IncidentDetail assign(UUID incidentId, UUID assigneeId, Long version) {
        CurrentUser user = currentUser.require();
        Incident incident = loadForUpdate(user.tenantId(), incidentId, version);
        if (Objects.equals(incident.getAssigneeId(), assigneeId)) {
            return detail(incidentId);
        }
        String name = null;
        if (assigneeId != null) {
            name = directory.requireEligible(user.tenantId(), assigneeId, Permissions.INCIDENTS_UPDATE).displayName();
        }
        incident.assign(assigneeId, clock.instant());
        journal.record(incident, user, EventType.ASSIGNED, "INCIDENT_ASSIGNED",
                name == null ? "Owner removed" : "Owner set to " + name, details("assigneeId", assigneeId));
        return refreshed(incidentId);
    }

    @Transactional
    public IncidentDetail transition(UUID incidentId, TransitionRequest request) {
        CurrentUser user = currentUser.require();
        Incident incident = loadForUpdate(user.tenantId(), incidentId, request.version());
        IncidentStatus from = incident.getStatus();
        if (request.status() == IncidentStatus.CLOSED && from.canMoveTo(IncidentStatus.CLOSED)) {
            long openTasks = tasks.countByIncidentIdAndStatusIn(incidentId, OPEN_TASKS);
            long outstanding = containment.countByIncidentIdAndStatusIn(incidentId, OUTSTANDING);
            if (openTasks > 0 || outstanding > 0) {
                throw new BusinessException(HttpStatus.CONFLICT, "INCIDENT_CLOSE_BLOCKED",
                        "Cannot close: " + openTasks + " open task(s) and " + outstanding
                                + " containment action(s) still pending. Finish or cancel them first.");
            }
        }
        incident.transitionTo(request.status(), request.resolutionSummary(), clock.instant());
        String summary = from + " → " + request.status()
                + (request.note() == null || request.note().isBlank() ? "" : ": " + request.note().trim());
        journal.record(incident, user, EventType.STATUS_CHANGED, "INCIDENT_STATUS_CHANGED", summary,
                details("from", from, "to", request.status(), "note", blankToNull(request.note())));
        return refreshed(incidentId);
    }

    // ---- linked alerts -------------------------------------------------------------

    @Transactional
    public List<AlertSummary> linkAlerts(UUID incidentId, List<UUID> alertIds) {
        CurrentUser user = currentUser.require();
        Incident incident = load(user.tenantId(), incidentId);
        linkAlerts(incident, user, alertIds);
        incidents.flush();
        return alertService.forIncident(user.tenantId(), incidentId);
    }

    @Transactional
    public void unlinkAlert(UUID incidentId, UUID alertId) {
        CurrentUser user = currentUser.require();
        Incident incident = load(user.tenantId(), incidentId);
        incident.requireOpen("change the alerts of");
        String reference = alertService.unlinkFromIncident(alertId, incidentId, incident.getReference());
        journal.record(incident, user, EventType.ALERT_UNLINKED, "INCIDENT_ALERT_UNLINKED",
                "Alert " + reference + " removed", details("alert", reference));
    }

    private void linkAlerts(Incident incident, CurrentUser user, List<UUID> alertIds) {
        incident.requireOpen("link alerts to");
        List<String> references = alertService.linkToIncident(alertIds, incident.getId(), incident.getReference());
        journal.record(incident, user, EventType.ALERTS_LINKED, "INCIDENT_ALERTS_LINKED",
                references.size() + " alert(s) linked: " + String.join(", ", references),
                details("alerts", references));
    }

    // ---- tasks, evidence, notes ----------------------------------------------------

    @Transactional
    public TaskResponse createTask(UUID incidentId, CreateTaskRequest request) {
        CurrentUser user = currentUser.require();
        Incident incident = load(user.tenantId(), incidentId);
        incident.requireOpen("add tasks to");
        if (request.assigneeId() != null) {
            directory.requireEligible(user.tenantId(), request.assigneeId(), Permissions.INCIDENTS_UPDATE);
        }
        IncidentTask task = tasks.save(new IncidentTask(incident, request.title().trim(),
                blankToNull(request.description()), request.assigneeId(), request.dueAt(), user.userId(), clock.instant()));
        journal.record(incident, user, EventType.TASK_CREATED, "INCIDENT_TASK_CREATED", "Task added: " + task.getTitle(),
                details("taskId", task.getId()));
        return task(user.tenantId(), incidentId, task.getId());
    }

    @Transactional
    public TaskResponse updateTask(UUID incidentId, UUID taskId, UpdateTaskRequest request) {
        CurrentUser user = currentUser.require();
        Incident incident = load(user.tenantId(), incidentId);
        incident.requireOpen("update tasks of");
        IncidentTask task = tasks.findByIdAndIncidentIdAndTenantId(taskId, incidentId, user.tenantId())
                .orElseThrow(() -> new ResourceNotFoundException("Task", taskId));
        Conflicts.requireVersion(task.getVersion(), request.version());
        Instant now = clock.instant();
        Map<String, Object> changes = new HashMap<>();
        if (request.status() != null && request.status() != task.getStatus()) {
            changes.put("status", request.status().name());
            task.changeStatus(request.status(), now);
        }
        if (request.unassign() && task.getAssigneeId() != null) {
            changes.put("assignee", "none");
            task.assign(null, now);
        } else if (request.assigneeId() != null && !request.assigneeId().equals(task.getAssigneeId())) {
            String name = directory.requireEligible(user.tenantId(), request.assigneeId(), Permissions.INCIDENTS_UPDATE)
                    .displayName();
            changes.put("assignee", name);
            task.assign(request.assigneeId(), now);
        }
        if (!changes.isEmpty()) {
            journal.record(incident, user, EventType.TASK_UPDATED, "INCIDENT_TASK_UPDATED",
                    "Task \"" + task.getTitle() + "\": " + describe(changes), withTask(changes, taskId));
        }
        return task(user.tenantId(), incidentId, taskId);
    }

    @Transactional
    public EvidenceResponse addEvidence(UUID incidentId, EvidenceRequest request) {
        CurrentUser user = currentUser.require();
        Incident incident = load(user.tenantId(), incidentId);
        incident.requireOpen("add evidence to");
        IncidentEvidence item = evidence.save(new IncidentEvidence(incident, request.kind(), request.label().trim(),
                request.value().trim(), request.sha256() == null ? null : request.sha256().toLowerCase(), user.userId(),
                clock.instant()));
        journal.record(incident, user, EventType.EVIDENCE_ADDED, "INCIDENT_EVIDENCE_ADDED",
                "Evidence added: " + item.getLabel() + " (" + item.getKind() + ")", details("evidenceId", item.getId()));
        incidents.flush();
        return queries.evidence(user.tenantId(), incidentId).stream()
                .filter(e -> e.id().equals(item.getId())).findFirst().orElseThrow();
    }

    @Transactional
    public TimelineEntry addNote(UUID incidentId, String text) {
        CurrentUser user = currentUser.require();
        Incident incident = load(user.tenantId(), incidentId);
        journal.record(incident, user, EventType.NOTE, "INCIDENT_NOTE_ADDED", text.trim(), Map.of());
        incidents.flush();
        return queries.timeline(user.tenantId(), incidentId).get(0);
    }

    // ---- helpers -------------------------------------------------------------------

    Incident load(UUID tenantId, UUID incidentId) {
        return incidents.findByIdAndTenantId(incidentId, tenantId)
                .orElseThrow(() -> new ResourceNotFoundException("Incident", incidentId));
    }

    private Incident loadForUpdate(UUID tenantId, UUID incidentId, Long version) {
        Incident incident = load(tenantId, incidentId);
        Conflicts.requireVersion(incident.getVersion(), version);
        return incident;
    }

    /** JDBC reads do not trigger Hibernate auto-flush, so pending changes are written first. */
    private IncidentDetail refreshed(UUID incidentId) {
        incidents.flush();
        return detail(incidentId);
    }

    private TaskResponse task(UUID tenantId, UUID incidentId, UUID taskId) {
        incidents.flush();
        return queries.tasks(tenantId, incidentId).stream()
                .filter(t -> t.id().equals(taskId)).findFirst().orElseThrow();
    }

    private static Map<String, Object> withTask(Map<String, Object> changes, UUID taskId) {
        Map<String, Object> all = new HashMap<>(changes);
        all.put("taskId", taskId);
        return all;
    }

    private static String describe(Map<String, Object> changes) {
        return changes.entrySet().stream().sorted(Map.Entry.comparingByKey())
                .map(e -> e.getKey() + " → " + e.getValue()).reduce((a, b) -> a + ", " + b).orElse("");
    }

    static Map<String, Object> details(Object... keyValues) {
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            Object value = keyValues[i + 1];
            if (value != null) {
                map.put(String.valueOf(keyValues[i]), value instanceof Enum<?> e ? e.name()
                        : value instanceof UUID u ? u.toString() : value);
            }
        }
        return map;
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }
}

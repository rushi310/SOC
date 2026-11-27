package com.cybersoc.incident;

import com.cybersoc.alert.AlertDtos.AlertSummary;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.incident.IncidentDtos.ApproveRequest;
import com.cybersoc.incident.IncidentDtos.AssignRequest;
import com.cybersoc.incident.IncidentDtos.ContainmentRequest;
import com.cybersoc.incident.IncidentDtos.ContainmentResponse;
import com.cybersoc.incident.IncidentDtos.CreateIncidentRequest;
import com.cybersoc.incident.IncidentDtos.CreateTaskRequest;
import com.cybersoc.incident.IncidentDtos.EvidenceRequest;
import com.cybersoc.incident.IncidentDtos.EvidenceResponse;
import com.cybersoc.incident.IncidentDtos.IncidentDetail;
import com.cybersoc.incident.IncidentDtos.IncidentQuery;
import com.cybersoc.incident.IncidentDtos.IncidentSummary;
import com.cybersoc.incident.IncidentDtos.LinkAlertsRequest;
import com.cybersoc.incident.IncidentDtos.NoteRequest;
import com.cybersoc.incident.IncidentDtos.RejectRequest;
import com.cybersoc.incident.IncidentDtos.TaskResponse;
import com.cybersoc.incident.IncidentDtos.TimelineEntry;
import com.cybersoc.incident.IncidentDtos.TransitionRequest;
import com.cybersoc.incident.IncidentDtos.UpdateIncidentRequest;
import com.cybersoc.incident.IncidentDtos.UpdateTaskRequest;
import com.cybersoc.incident.IncidentEnums.Category;
import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Incident management and response workspace. Rules live in the services; this class maps HTTP. */
@RestController
@RequestMapping("/api/v1/incidents")
@Tag(name = "Incidents")
public class IncidentController {

    private static final String READ = "hasAuthority('" + Permissions.INCIDENTS_READ + "')";
    private static final String UPDATE = "hasAuthority('" + Permissions.INCIDENTS_UPDATE + "')";
    private static final String CONTAIN = "hasAuthority('" + Permissions.INCIDENTS_CONTAIN + "')";
    private static final String APPROVE = "hasAuthority('" + Permissions.CONTAINMENT_APPROVE + "')";

    private final IncidentService incidents;
    private final ContainmentService containment;

    public IncidentController(IncidentService incidents, ContainmentService containment) {
        this.incidents = incidents;
        this.containment = containment;
    }

    // ---- incidents -----------------------------------------------------------------

    @GetMapping
    @PreAuthorize(READ)
    @Operation(summary = "Search incidents (server-side filtering, sorting and paging)")
    public PageResponse<IncidentSummary> search(
            @RequestParam(required = false) @Size(max = 100) String q,
            @RequestParam(required = false) List<IncidentStatus> status,
            @RequestParam(required = false) List<Severity> severity,
            @RequestParam(required = false) List<Category> category,
            @RequestParam(required = false) @Size(max = 36) String assignee,
            @RequestParam(required = false) @Size(max = 40) String sort,
            @RequestParam(defaultValue = "0") @Min(0) @Max(100_000) int page,
            @RequestParam(defaultValue = "25") @Min(1) @Max(100) int size) {
        return incidents.search(new IncidentQuery(q, status, severity, category, assignee, sort, page, size));
    }

    @PostMapping
    @PreAuthorize(UPDATE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Open an incident, optionally from one or more alerts")
    public IncidentDetail create(@Valid @RequestBody CreateIncidentRequest request) {
        return incidents.create(request);
    }

    @GetMapping("/{id}")
    @PreAuthorize(READ)
    public IncidentDetail detail(@PathVariable UUID id) {
        return incidents.detail(id);
    }

    @PatchMapping("/{id}")
    @PreAuthorize(UPDATE)
    @Operation(summary = "Update title, description, severity or category")
    public IncidentDetail update(@PathVariable UUID id, @Valid @RequestBody UpdateIncidentRequest request) {
        return incidents.update(id, request);
    }

    @PostMapping("/{id}/assign")
    @PreAuthorize(UPDATE)
    @Operation(summary = "Set or clear the incident owner")
    public IncidentDetail assign(@PathVariable UUID id, @Valid @RequestBody AssignRequest request) {
        return incidents.assign(id, request.assigneeId(), request.version());
    }

    @PostMapping("/{id}/transition")
    @PreAuthorize(UPDATE)
    @Operation(summary = "Move along the lifecycle (allowed targets are listed in allowedTransitions)")
    public IncidentDetail transition(@PathVariable UUID id, @Valid @RequestBody TransitionRequest request) {
        return incidents.transition(id, request);
    }

    // ---- alerts --------------------------------------------------------------------

    @GetMapping("/{id}/alerts")
    @PreAuthorize(READ)
    public List<AlertSummary> alerts(@PathVariable UUID id) {
        return incidents.linkedAlerts(id);
    }

    @PostMapping("/{id}/alerts")
    @PreAuthorize(UPDATE)
    @Operation(summary = "Link alerts (they become ESCALATED)")
    public List<AlertSummary> linkAlerts(@PathVariable UUID id, @Valid @RequestBody LinkAlertsRequest request) {
        return incidents.linkAlerts(id, request.alertIds());
    }

    @DeleteMapping("/{id}/alerts/{alertId}")
    @PreAuthorize(UPDATE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unlinkAlert(@PathVariable UUID id, @PathVariable UUID alertId) {
        incidents.unlinkAlert(id, alertId);
    }

    // ---- tasks, evidence, timeline -------------------------------------------------

    @GetMapping("/{id}/tasks")
    @PreAuthorize(READ)
    public List<TaskResponse> tasks(@PathVariable UUID id) {
        return incidents.tasks(id);
    }

    @PostMapping("/{id}/tasks")
    @PreAuthorize(UPDATE)
    @ResponseStatus(HttpStatus.CREATED)
    public TaskResponse createTask(@PathVariable UUID id, @Valid @RequestBody CreateTaskRequest request) {
        return incidents.createTask(id, request);
    }

    @PatchMapping("/{id}/tasks/{taskId}")
    @PreAuthorize(UPDATE)
    public TaskResponse updateTask(@PathVariable UUID id, @PathVariable UUID taskId,
                                   @Valid @RequestBody UpdateTaskRequest request) {
        return incidents.updateTask(id, taskId, request);
    }

    @GetMapping("/{id}/evidence")
    @PreAuthorize(READ)
    public List<EvidenceResponse> evidence(@PathVariable UUID id) {
        return incidents.evidence(id);
    }

    @PostMapping("/{id}/evidence")
    @PreAuthorize(UPDATE)
    @ResponseStatus(HttpStatus.CREATED)
    public EvidenceResponse addEvidence(@PathVariable UUID id, @Valid @RequestBody EvidenceRequest request) {
        return incidents.addEvidence(id, request);
    }

    @GetMapping("/{id}/timeline")
    @PreAuthorize(READ)
    @Operation(summary = "Every change, note and containment step, newest first")
    public List<TimelineEntry> timeline(@PathVariable UUID id) {
        return incidents.timeline(id);
    }

    @PostMapping("/{id}/notes")
    @PreAuthorize(UPDATE)
    @ResponseStatus(HttpStatus.CREATED)
    public TimelineEntry addNote(@PathVariable UUID id, @Valid @RequestBody NoteRequest request) {
        return incidents.addNote(id, request.text());
    }

    // ---- containment ---------------------------------------------------------------

    @GetMapping("/{id}/containment-actions")
    @PreAuthorize(READ)
    public List<ContainmentResponse> containmentActions(@PathVariable UUID id) {
        return containment.list(id);
    }

    @PostMapping("/{id}/containment-actions")
    @PreAuthorize(CONTAIN)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Request a containment action (needs approval by someone else)")
    public ContainmentResponse requestContainment(@PathVariable UUID id, @Valid @RequestBody ContainmentRequest request) {
        return containment.request(id, request);
    }

    @PostMapping("/{id}/containment-actions/{actionId}/approve")
    @PreAuthorize(APPROVE)
    public ContainmentResponse approve(@PathVariable UUID id, @PathVariable UUID actionId,
                                       @Valid @RequestBody(required = false) ApproveRequest request) {
        return containment.approve(id, actionId, request == null ? null : request.note());
    }

    @PostMapping("/{id}/containment-actions/{actionId}/reject")
    @PreAuthorize(APPROVE)
    public ContainmentResponse reject(@PathVariable UUID id, @PathVariable UUID actionId,
                                      @Valid @RequestBody RejectRequest request) {
        return containment.reject(id, actionId, request.note());
    }

    @PostMapping("/{id}/containment-actions/{actionId}/execute")
    @PreAuthorize(CONTAIN)
    @Operation(summary = "Execute an approved action (SIMULATED: no external system is changed)")
    public ContainmentResponse execute(@PathVariable UUID id, @PathVariable UUID actionId) {
        return containment.execute(id, actionId);
    }

    @PostMapping("/{id}/containment-actions/{actionId}/cancel")
    @PreAuthorize(CONTAIN)
    public ContainmentResponse cancel(@PathVariable UUID id, @PathVariable UUID actionId) {
        return containment.cancel(id, actionId);
    }
}

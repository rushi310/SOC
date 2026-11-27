package com.cybersoc.investigation;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.investigation.InvestigationDtos.AssignRequest;
import com.cybersoc.investigation.InvestigationDtos.CreateInvestigationRequest;
import com.cybersoc.investigation.InvestigationDtos.EvidenceRequest;
import com.cybersoc.investigation.InvestigationDtos.EvidenceResponse;
import com.cybersoc.investigation.InvestigationDtos.InvestigationDetail;
import com.cybersoc.investigation.InvestigationDtos.InvestigationQuery;
import com.cybersoc.investigation.InvestigationDtos.InvestigationSummary;
import com.cybersoc.investigation.InvestigationDtos.LinkRequest;
import com.cybersoc.investigation.InvestigationDtos.LinkedAlert;
import com.cybersoc.investigation.InvestigationDtos.LinkedIncident;
import com.cybersoc.investigation.InvestigationDtos.LinkedIndicator;
import com.cybersoc.investigation.InvestigationDtos.NoteRequest;
import com.cybersoc.investigation.InvestigationDtos.NoteResponse;
import com.cybersoc.investigation.InvestigationDtos.ObservableRequest;
import com.cybersoc.investigation.InvestigationDtos.ObservableResponse;
import com.cybersoc.investigation.InvestigationDtos.PromotionResponse;
import com.cybersoc.investigation.InvestigationDtos.RelationshipRequest;
import com.cybersoc.investigation.InvestigationDtos.RelationshipResponse;
import com.cybersoc.investigation.InvestigationDtos.TimelineEntry;
import com.cybersoc.investigation.InvestigationDtos.TransitionRequest;
import com.cybersoc.investigation.InvestigationDtos.UpdateInvestigationRequest;
import com.cybersoc.investigation.InvestigationEnums.Verdict;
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

/** Investigation workspace. Rules live in {@link InvestigationService}; this class maps HTTP. */
@RestController
@RequestMapping("/api/v1/investigations")
@Tag(name = "Investigations")
public class InvestigationController {

    private static final String READ = "hasAuthority('" + Permissions.INVESTIGATIONS_READ + "')";
    private static final String MANAGE = "hasAuthority('" + Permissions.INVESTIGATIONS_MANAGE + "')";
    private static final String INTEL_MANAGE = "hasAuthority('" + Permissions.INTEL_MANAGE + "')";

    private final InvestigationService investigations;

    public InvestigationController(InvestigationService investigations) {
        this.investigations = investigations;
    }

    // ---- investigations ------------------------------------------------------------

    @GetMapping
    @PreAuthorize(READ)
    @Operation(summary = "Search investigations (server-side filtering, sorting and paging)")
    public PageResponse<InvestigationSummary> search(
            @RequestParam(required = false) @Size(max = 100) String q,
            @RequestParam(required = false) List<InvestigationStatus> status,
            @RequestParam(required = false) List<Severity> priority,
            @RequestParam(required = false) List<Verdict> verdict,
            @RequestParam(required = false) @Size(max = 36) String owner,
            @RequestParam(required = false) @Size(max = 40) String sort,
            @RequestParam(defaultValue = "0") @Min(0) @Max(100_000) int page,
            @RequestParam(defaultValue = "25") @Min(1) @Max(100) int size) {
        return investigations.search(new InvestigationQuery(q, status, priority, verdict, owner, sort, page, size));
    }

    @PostMapping
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Open an investigation, optionally linked to alerts and incidents")
    public InvestigationDetail create(@Valid @RequestBody CreateInvestigationRequest request) {
        return investigations.create(request);
    }

    @GetMapping("/{id}")
    @PreAuthorize(READ)
    public InvestigationDetail detail(@PathVariable UUID id) {
        return investigations.detail(id);
    }

    @PatchMapping("/{id}")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Update title, hypothesis or priority")
    public InvestigationDetail update(@PathVariable UUID id, @Valid @RequestBody UpdateInvestigationRequest request) {
        return investigations.update(id, request);
    }

    @PostMapping("/{id}/assign")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Set or clear the owner")
    public InvestigationDetail assign(@PathVariable UUID id, @Valid @RequestBody AssignRequest request) {
        return investigations.assign(id, request.ownerId(), request.version());
    }

    @PostMapping("/{id}/transition")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Move along the lifecycle; concluding requires a verdict and a conclusion")
    public InvestigationDetail transition(@PathVariable UUID id, @Valid @RequestBody TransitionRequest request) {
        return investigations.transition(id, request);
    }

    // ---- linked alerts and incidents -----------------------------------------------

    @GetMapping("/{id}/alerts")
    @PreAuthorize(READ)
    public List<LinkedAlert> alerts(@PathVariable UUID id) {
        return investigations.alerts(id);
    }

    @PostMapping("/{id}/alerts")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Link alerts (the alerts themselves are not changed)")
    public List<LinkedAlert> linkAlerts(@PathVariable UUID id, @Valid @RequestBody LinkRequest request) {
        return investigations.linkAlerts(id, request.ids());
    }

    @DeleteMapping("/{id}/alerts/{alertId}")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unlinkAlert(@PathVariable UUID id, @PathVariable UUID alertId) {
        investigations.unlinkAlert(id, alertId);
    }

    @GetMapping("/{id}/incidents")
    @PreAuthorize(READ)
    public List<LinkedIncident> incidents(@PathVariable UUID id) {
        return investigations.incidents(id);
    }

    @PostMapping("/{id}/incidents")
    @PreAuthorize(MANAGE)
    public List<LinkedIncident> linkIncidents(@PathVariable UUID id, @Valid @RequestBody LinkRequest request) {
        return investigations.linkIncidents(id, request.ids());
    }

    @DeleteMapping("/{id}/incidents/{incidentId}")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unlinkIncident(@PathVariable UUID id, @PathVariable UUID incidentId) {
        investigations.unlinkIncident(id, incidentId);
    }

    // ---- observables and relationships ---------------------------------------------

    @GetMapping("/{id}/observables")
    @PreAuthorize(READ)
    public List<ObservableResponse> observables(@PathVariable UUID id) {
        return investigations.observables(id);
    }

    @PostMapping("/{id}/observables")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Record an observable; the value is validated, refanged and normalised")
    public ObservableResponse addObservable(@PathVariable UUID id, @Valid @RequestBody ObservableRequest request) {
        return investigations.addObservable(id, request);
    }

    @DeleteMapping("/{id}/observables/{observableId}")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Operation(summary = "Remove an observable and its relationships")
    public void removeObservable(@PathVariable UUID id, @PathVariable UUID observableId) {
        investigations.removeObservable(id, observableId);
    }

    @PostMapping("/{id}/observables/{observableId}/promote")
    @PreAuthorize(MANAGE + " and " + INTEL_MANAGE)
    @Operation(summary = "Turn an observable into a threat-intel indicator (or reuse the existing one) and link it")
    public PromotionResponse promoteObservable(@PathVariable UUID id, @PathVariable UUID observableId) {
        return investigations.promoteObservable(id, observableId);
    }

    // ---- linked indicators (threat intelligence) -----------------------------------

    @GetMapping("/{id}/indicators")
    @PreAuthorize(READ)
    public List<LinkedIndicator> indicators(@PathVariable UUID id) {
        return investigations.indicators(id);
    }

    @PostMapping("/{id}/indicators")
    @PreAuthorize(MANAGE)
    public List<LinkedIndicator> linkIndicators(@PathVariable UUID id, @Valid @RequestBody LinkRequest request) {
        return investigations.linkIndicators(id, request.ids());
    }

    @DeleteMapping("/{id}/indicators/{indicatorId}")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unlinkIndicator(@PathVariable UUID id, @PathVariable UUID indicatorId) {
        investigations.unlinkIndicator(id, indicatorId);
    }

    @GetMapping("/{id}/relationships")
    @PreAuthorize(READ)
    public List<RelationshipResponse> relationships(@PathVariable UUID id) {
        return investigations.relationships(id);
    }

    @PostMapping("/{id}/relationships")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public RelationshipResponse addRelationship(@PathVariable UUID id, @Valid @RequestBody RelationshipRequest request) {
        return investigations.addRelationship(id, request);
    }

    @DeleteMapping("/{id}/relationships/{relationshipId}")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void removeRelationship(@PathVariable UUID id, @PathVariable UUID relationshipId) {
        investigations.removeRelationship(id, relationshipId);
    }

    // ---- evidence, notes, timeline -------------------------------------------------

    @GetMapping("/{id}/evidence")
    @PreAuthorize(READ)
    public List<EvidenceResponse> evidence(@PathVariable UUID id) {
        return investigations.evidence(id);
    }

    @PostMapping("/{id}/evidence")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public EvidenceResponse addEvidence(@PathVariable UUID id, @Valid @RequestBody EvidenceRequest request) {
        return investigations.addEvidence(id, request);
    }

    @GetMapping("/{id}/notes")
    @PreAuthorize(READ)
    public List<NoteResponse> notes(@PathVariable UUID id) {
        return investigations.notes(id);
    }

    @PostMapping("/{id}/notes")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public NoteResponse addNote(@PathVariable UUID id, @Valid @RequestBody NoteRequest request) {
        return investigations.addNote(id, request.text());
    }

    @GetMapping("/{id}/timeline")
    @PreAuthorize(READ)
    @Operation(summary = "Every change, link, finding and note, newest first")
    public List<TimelineEntry> timeline(@PathVariable UUID id) {
        return investigations.timeline(id);
    }
}

package com.cybersoc.hunting;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.hunting.HuntDtos.ConcludeRequest;
import com.cybersoc.hunting.HuntDtos.CreateHuntRequest;
import com.cybersoc.hunting.HuntDtos.Created;
import com.cybersoc.hunting.HuntDtos.Dashboard;
import com.cybersoc.hunting.HuntDtos.HuntAlert;
import com.cybersoc.hunting.HuntDtos.HuntDetail;
import com.cybersoc.hunting.HuntDtos.HuntInvestigation;
import com.cybersoc.hunting.HuntDtos.HuntQuery;
import com.cybersoc.hunting.HuntDtos.HuntRule;
import com.cybersoc.hunting.HuntDtos.HuntSummary;
import com.cybersoc.hunting.HuntDtos.LinkRequest;
import com.cybersoc.hunting.HuntDtos.OpenInvestigationRequest;
import com.cybersoc.hunting.HuntDtos.PromoteRequest;
import com.cybersoc.hunting.HuntDtos.RaiseAlertRequest;
import com.cybersoc.hunting.HuntDtos.ReopenRequest;
import com.cybersoc.hunting.HuntDtos.RunDetail;
import com.cybersoc.hunting.HuntDtos.RunRequest;
import com.cybersoc.hunting.HuntDtos.RunSummary;
import com.cybersoc.hunting.HuntDtos.TimelineEntry;
import com.cybersoc.hunting.HuntDtos.UpdateHuntRequest;
import com.cybersoc.hunting.HuntEnums.HuntStatus;
import com.cybersoc.hunting.HuntEnums.Outcome;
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

/** Threat hunting. Rules live in {@link HuntService}; this class maps HTTP. */
@RestController
@RequestMapping("/api/v1/hunting")
@Tag(name = "Threat hunting")
public class HuntController {

    private static final String READ = "hasAuthority('" + Permissions.HUNTS_READ + "')";
    private static final String MANAGE = "hasAuthority('" + Permissions.HUNTS_MANAGE + "')";
    private static final String INVESTIGATE = MANAGE + " and hasAuthority('" + Permissions.INVESTIGATIONS_MANAGE + "')";
    private static final String PROMOTE = MANAGE + " and hasAuthority('" + Permissions.DETECTIONS_MANAGE + "')";

    private final HuntService hunts;
    private final HuntingDashboardService dashboard;

    public HuntController(HuntService hunts, HuntingDashboardService dashboard) {
        this.hunts = hunts;
        this.dashboard = dashboard;
    }

    @GetMapping("/dashboard")
    @PreAuthorize(READ)
    @Operation(summary = "Hunting activity, telemetry volume (SIMULATED) and hunted ATT&CK techniques")
    public Dashboard dashboard() {
        return dashboard.dashboard();
    }

    @GetMapping("/hunts")
    @PreAuthorize(READ)
    @Operation(summary = "Search saved hunts (server-side filtering, sorting and paging)")
    public PageResponse<HuntSummary> search(
            @RequestParam(required = false) @Size(max = 100) String q,
            @RequestParam(required = false) List<HuntStatus> status,
            @RequestParam(required = false) List<Outcome> outcome,
            @RequestParam(required = false) @Size(max = 9) String technique,
            @RequestParam(required = false) @Size(max = 40) String sort,
            @RequestParam(defaultValue = "0") @Min(0) @Max(100_000) int page,
            @RequestParam(defaultValue = "25") @Min(1) @Max(100) int size) {
        return hunts.search(new HuntQuery(q, status, outcome, technique, sort, page, size));
    }

    @PostMapping("/hunts")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Save a hunt: a hypothesis with a telemetry query (validated)")
    public HuntDetail create(@Valid @RequestBody CreateHuntRequest request) {
        return hunts.create(request);
    }

    @GetMapping("/hunts/{id}")
    @PreAuthorize(READ)
    public HuntDetail detail(@PathVariable UUID id) {
        return hunts.detail(id);
    }

    @PatchMapping("/hunts/{id}")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Update title, hypothesis, query or ATT&CK mapping")
    public HuntDetail update(@PathVariable UUID id, @Valid @RequestBody UpdateHuntRequest request) {
        return hunts.update(id, request);
    }

    @PostMapping("/hunts/{id}/conclude")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Record the outcome; a concluded hunt is read-only until reopened")
    public HuntDetail conclude(@PathVariable UUID id, @Valid @RequestBody ConcludeRequest request) {
        return hunts.conclude(id, request.outcome(), request.conclusion(), request.version());
    }

    @PostMapping("/hunts/{id}/reopen")
    @PreAuthorize(MANAGE)
    public HuntDetail reopen(@PathVariable UUID id, @Valid @RequestBody ReopenRequest request) {
        return hunts.reopen(id, request.version(), request.note());
    }

    // ---- runs ------------------------------------------------------------------------

    @GetMapping("/hunts/{id}/runs")
    @PreAuthorize(READ)
    public List<RunSummary> runs(@PathVariable UUID id) {
        return hunts.runs(id);
    }

    @PostMapping("/hunts/{id}/runs")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Run the hunt over a window (default: last 7 days) and keep a result snapshot")
    public RunDetail run(@PathVariable UUID id, @Valid @RequestBody(required = false) RunRequest request) {
        return hunts.runHunt(id, request == null ? null : request.from(), request == null ? null : request.to());
    }

    @GetMapping("/hunts/{id}/runs/{runId}")
    @PreAuthorize(READ)
    public RunDetail runDetail(@PathVariable UUID id, @PathVariable UUID runId) {
        return hunts.run(id, runId);
    }

    // ---- findings: alerts, investigations, rules -----------------------------------------

    @GetMapping("/hunts/{id}/alerts")
    @PreAuthorize(READ)
    public List<HuntAlert> alerts(@PathVariable UUID id) {
        return hunts.alerts(id);
    }

    @PostMapping("/hunts/{id}/alerts")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Raise a NEW alert from a telemetry event found by the hunt")
    public HuntAlert raiseAlert(@PathVariable UUID id, @Valid @RequestBody RaiseAlertRequest request) {
        return hunts.raiseAlert(id, request);
    }

    @PostMapping("/hunts/{id}/alerts/link")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Link existing alerts (the alerts themselves are not changed)")
    public List<HuntAlert> linkAlerts(@PathVariable UUID id, @Valid @RequestBody LinkRequest request) {
        return hunts.linkAlerts(id, request.ids());
    }

    @DeleteMapping("/hunts/{id}/alerts/{alertId}")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unlinkAlert(@PathVariable UUID id, @PathVariable UUID alertId) {
        hunts.unlinkAlert(id, alertId);
    }

    @GetMapping("/hunts/{id}/investigations")
    @PreAuthorize(READ)
    public List<HuntInvestigation> investigations(@PathVariable UUID id) {
        return hunts.investigations(id);
    }

    @PostMapping("/hunts/{id}/investigations")
    @PreAuthorize(INVESTIGATE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Open an investigation from the hunt (hypothesis copied, the hunt's alerts linked)")
    public Created openInvestigation(@PathVariable UUID id, @Valid @RequestBody OpenInvestigationRequest request) {
        return hunts.openInvestigation(id, request);
    }

    @PostMapping("/hunts/{id}/investigations/link")
    @PreAuthorize(INVESTIGATE)
    public List<HuntInvestigation> linkInvestigations(@PathVariable UUID id, @Valid @RequestBody LinkRequest request) {
        return hunts.linkInvestigations(id, request.ids());
    }

    @DeleteMapping("/hunts/{id}/investigations/{investigationId}")
    @PreAuthorize(INVESTIGATE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unlinkInvestigation(@PathVariable UUID id, @PathVariable UUID investigationId) {
        hunts.unlinkInvestigation(id, investigationId);
    }

    @GetMapping("/hunts/{id}/rules")
    @PreAuthorize(READ)
    public List<HuntRule> rules(@PathVariable UUID id) {
        return hunts.rules(id);
    }

    @PostMapping("/hunts/{id}/promote")
    @PreAuthorize(PROMOTE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Turn the hunt into a DRAFT detection rule (grouping and ATT&CK mapping carried over)")
    public Created promote(@PathVariable UUID id, @Valid @RequestBody PromoteRequest request) {
        return hunts.promote(id, request);
    }

    @GetMapping("/hunts/{id}/timeline")
    @PreAuthorize(READ)
    public List<TimelineEntry> timeline(@PathVariable UUID id) {
        return hunts.timeline(id);
    }
}

package com.cybersoc.playbook;

import com.cybersoc.playbook.PlaybookDtos.CreatePlaybookRequest;
import com.cybersoc.playbook.PlaybookDtos.DecisionRequest;
import com.cybersoc.playbook.PlaybookDtos.PlaybookDetail;
import com.cybersoc.playbook.PlaybookDtos.PlaybookSummary;
import com.cybersoc.playbook.PlaybookDtos.RunDetail;
import com.cybersoc.playbook.PlaybookDtos.RunSummary;
import com.cybersoc.playbook.PlaybookDtos.StartRunRequest;
import com.cybersoc.playbook.PlaybookDtos.UpdatePlaybookRequest;
import com.cybersoc.playbook.PlaybookDtos.VersionRequest;
import com.cybersoc.playbook.PlaybookEnums.RunStatus;
import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Response playbooks and their runs. Rules live in {@link PlaybookService}; this class maps HTTP. */
@RestController
@RequestMapping("/api/v1")
@Tag(name = "Playbooks")
public class PlaybookController {

    private static final String READ = "hasAuthority('" + Permissions.PLAYBOOKS_READ + "')";
    private static final String MANAGE = "hasAuthority('" + Permissions.PLAYBOOKS_MANAGE + "')";
    private static final String RUN = "hasAuthority('" + Permissions.PLAYBOOKS_RUN + "')";
    private static final String APPROVE = "hasAuthority('" + Permissions.PLAYBOOKS_APPROVE + "')";

    private final PlaybookService playbooks;

    public PlaybookController(PlaybookService playbooks) {
        this.playbooks = playbooks;
    }

    @GetMapping("/playbooks")
    @PreAuthorize(READ)
    public List<PlaybookSummary> list() {
        return playbooks.list();
    }

    @PostMapping("/playbooks")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Create a DRAFT playbook; steps are validated against the tenant's integrations")
    public PlaybookDetail create(@Valid @RequestBody CreatePlaybookRequest request) {
        return playbooks.create(request);
    }

    @GetMapping("/playbooks/{id}")
    @PreAuthorize(READ)
    public PlaybookDetail detail(@PathVariable UUID id) {
        return playbooks.detail(id);
    }

    @PatchMapping("/playbooks/{id}")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Edit a DRAFT or DISABLED playbook")
    public PlaybookDetail update(@PathVariable UUID id, @Valid @RequestBody UpdatePlaybookRequest request) {
        return playbooks.update(id, request);
    }

    @PostMapping("/playbooks/{id}/activate")
    @PreAuthorize(MANAGE)
    public PlaybookDetail activate(@PathVariable UUID id, @Valid @RequestBody VersionRequest request) {
        return playbooks.activate(id, request.version());
    }

    @PostMapping("/playbooks/{id}/disable")
    @PreAuthorize(MANAGE)
    public PlaybookDetail disable(@PathVariable UUID id, @Valid @RequestBody VersionRequest request) {
        return playbooks.disable(id, request.version());
    }

    @PostMapping("/playbooks/{id}/runs")
    @PreAuthorize(RUN)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Start a run of an ACTIVE playbook, optionally for an alert and with inputs")
    public RunDetail start(@PathVariable UUID id, @Valid @RequestBody(required = false) StartRunRequest request) {
        return playbooks.start(id, request);
    }

    @GetMapping("/playbook-runs")
    @PreAuthorize(READ)
    @Operation(summary = "Runs, newest first; filter by playbook, alert or status")
    public List<RunSummary> runs(@RequestParam(required = false) UUID playbookId,
                                 @RequestParam(required = false) UUID alertId,
                                 @RequestParam(required = false) List<RunStatus> status) {
        return playbooks.runs(playbookId, alertId, status);
    }

    @GetMapping("/playbook-runs/{runId}")
    @PreAuthorize(READ)
    @Operation(summary = "A run with every step and every attempt")
    public RunDetail run(@PathVariable UUID runId) {
        return playbooks.run(runId);
    }

    @PostMapping("/playbook-runs/{runId}/steps/{stepId}/approve")
    @PreAuthorize(APPROVE)
    @Operation(summary = "Approve a waiting step (not by the person who started the run); for an unknown outcome: repeat or confirm the action")
    public RunDetail approve(@PathVariable UUID runId, @PathVariable UUID stepId,
                             @Valid @RequestBody(required = false) DecisionRequest request) {
        return playbooks.approve(runId, stepId, request == null ? null : request.note(),
                request == null ? null : request.outcome());
    }

    @PostMapping("/playbook-runs/{runId}/steps/{stepId}/reject")
    @PreAuthorize(APPROVE)
    public RunDetail reject(@PathVariable UUID runId, @PathVariable UUID stepId,
                            @Valid @RequestBody(required = false) DecisionRequest request) {
        return playbooks.reject(runId, stepId, request == null ? null : request.note());
    }

    @PostMapping("/playbook-runs/{runId}/cancel")
    @PreAuthorize(RUN)
    public RunDetail cancel(@PathVariable UUID runId) {
        return playbooks.cancel(runId);
    }

    @PostMapping("/playbook-runs/{runId}/retry")
    @PreAuthorize(RUN)
    @Operation(summary = "Resume a FAILED run from the step that stopped it")
    public RunDetail retry(@PathVariable UUID runId) {
        return playbooks.retry(runId);
    }
}

package com.cybersoc.alert;

import com.cybersoc.alert.AlertDtos.AlertDetail;
import com.cybersoc.alert.AlertDtos.AlertEventResponse;
import com.cybersoc.alert.AlertDtos.AlertQuery;
import com.cybersoc.alert.AlertDtos.AlertSummary;
import com.cybersoc.alert.AlertDtos.AssignRequest;
import com.cybersoc.alert.AlertDtos.CloseRequest;
import com.cybersoc.alert.AlertDtos.CommentRequest;
import com.cybersoc.alert.AlertDtos.EscalateRequest;
import com.cybersoc.alert.AlertDtos.ReopenRequest;
import com.cybersoc.alert.AlertDtos.VersionRequest;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Alert queue and triage actions. Thin: validation and permissions here, rules in {@link AlertService}. */
@RestController
@RequestMapping("/api/v1/alerts")
@Tag(name = "Alerts")
public class AlertController {

    private static final String READ = "hasAuthority('" + Permissions.ALERTS_READ + "')";
    private static final String WORK = "hasAuthority('" + Permissions.ALERTS_ASSIGN + "')";
    private static final String CLOSE = "hasAuthority('" + Permissions.ALERTS_CLOSE + "')";

    private final AlertService service;

    public AlertController(AlertService service) {
        this.service = service;
    }

    @GetMapping
    @PreAuthorize(READ)
    @Operation(summary = "Search the alert queue (server-side filtering, sorting and paging)")
    public PageResponse<AlertSummary> search(
            @RequestParam(required = false) @Size(max = 100) String q,
            @RequestParam(required = false) List<Severity> severity,
            @RequestParam(required = false) List<AlertStatus> status,
            @RequestParam(required = false) @Size(max = 36) String assignee,
            @RequestParam(required = false) @Size(max = 50) String source,
            @RequestParam(required = false) UUID incidentId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @RequestParam(required = false) @Size(max = 40) String sort,
            @RequestParam(defaultValue = "0") @Min(0) @Max(100_000) int page,
            @RequestParam(defaultValue = "25") @Min(1) @Max(100) int size) {
        return service.search(new AlertQuery(q, severity, status, assignee, source, incidentId, from, to, sort, page, size));
    }

    @GetMapping("/{id}")
    @PreAuthorize(READ)
    public AlertDetail detail(@PathVariable UUID id) {
        return service.detail(id);
    }

    @GetMapping("/{id}/events")
    @PreAuthorize(READ)
    @Operation(summary = "Alert history, newest first")
    public List<AlertEventResponse> events(@PathVariable UUID id) {
        return service.history(id);
    }

    @PostMapping("/{id}/assign")
    @PreAuthorize(WORK)
    @Operation(summary = "Assign, reassign (assigneeId) or unassign (assigneeId = null)")
    public AlertDetail assign(@PathVariable UUID id, @Valid @RequestBody AssignRequest request) {
        return service.assign(id, request.assigneeId(), request.version());
    }

    @PostMapping("/{id}/start")
    @PreAuthorize(WORK)
    public AlertDetail start(@PathVariable UUID id, @Valid @RequestBody VersionRequest request) {
        return service.start(id, request.version());
    }

    @PostMapping("/{id}/escalate")
    @PreAuthorize(WORK)
    public AlertDetail escalate(@PathVariable UUID id, @Valid @RequestBody EscalateRequest request) {
        return service.escalate(id, request.note(), request.version());
    }

    @PostMapping("/{id}/close")
    @PreAuthorize(CLOSE)
    @Operation(summary = "Close with a disposition")
    public AlertDetail close(@PathVariable UUID id, @Valid @RequestBody CloseRequest request) {
        return service.close(id, request.disposition(), request.note(), request.version());
    }

    @PostMapping("/{id}/reopen")
    @PreAuthorize(CLOSE)
    public AlertDetail reopen(@PathVariable UUID id, @Valid @RequestBody ReopenRequest request) {
        return service.reopen(id, request.reason(), request.version());
    }

    @PostMapping("/{id}/comments")
    @PreAuthorize(WORK)
    @ResponseStatus(HttpStatus.CREATED)
    public AlertEventResponse comment(@PathVariable UUID id, @Valid @RequestBody CommentRequest request) {
        return service.comment(id, request.text());
    }
}

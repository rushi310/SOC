package com.cybersoc.exposure;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.exposure.ExposureDtos.AcceptRequest;
import com.cybersoc.exposure.ExposureDtos.AssetRisk;
import com.cybersoc.exposure.ExposureDtos.AssignRequest;
import com.cybersoc.exposure.ExposureDtos.CommentRequest;
import com.cybersoc.exposure.ExposureDtos.CreateExposureRequest;
import com.cybersoc.exposure.ExposureDtos.Dashboard;
import com.cybersoc.exposure.ExposureDtos.ExposureDetail;
import com.cybersoc.exposure.ExposureDtos.ExposureEventView;
import com.cybersoc.exposure.ExposureDtos.ExposureQuery;
import com.cybersoc.exposure.ExposureDtos.ExposureSummary;
import com.cybersoc.exposure.ExposureDtos.NoteRequest;
import com.cybersoc.exposure.ExposureDtos.ScanRequest;
import com.cybersoc.exposure.ExposureDtos.ScanSummary;
import com.cybersoc.exposure.ExposureDtos.StartRequest;
import com.cybersoc.exposure.ExposureDtos.VulnerabilityRequest;
import com.cybersoc.exposure.ExposureDtos.VulnerabilityView;
import com.cybersoc.exposure.ExposureEnums.ExposureKind;
import com.cybersoc.exposure.ExposureEnums.ExposureStatus;
import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Pattern;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Vulnerabilities, exposures, remediation, risk and SIMULATED scans. Rules live in {@link ExposureService}. */
@RestController
@RequestMapping("/api/v1")
@Validated
@Tag(name = "Exposure management")
public class ExposureController {

    private static final String READ = "hasAuthority('" + Permissions.EXPOSURES_READ + "')";
    private static final String MANAGE = "hasAuthority('" + Permissions.EXPOSURES_MANAGE + "')";

    private final ExposureService service;

    public ExposureController(ExposureService service) {
        this.service = service;
    }

    @GetMapping("/exposures")
    @PreAuthorize(READ)
    @Operation(summary = "Search exposures; assignee is me, unassigned or a user id")
    @SuppressWarnings("java:S107")
    public PageResponse<ExposureSummary> search(
            @RequestParam(required = false) String q,
            @RequestParam(required = false) List<ExposureStatus> status,
            @RequestParam(required = false) List<Severity> severity,
            @RequestParam(required = false) ExposureKind kind,
            @RequestParam(required = false) UUID assetId,
            @RequestParam(required = false) UUID vulnerabilityId,
            @RequestParam(required = false) @Pattern(regexp = "^(me|unassigned|[0-9a-fA-F-]{36})$") String assignee,
            @RequestParam(required = false) Boolean overdue,
            @RequestParam(required = false) String sort,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "25") @Min(1) @Max(100) int size) {
        return service.search(new ExposureQuery(q, status, severity, kind, assetId, vulnerabilityId, assignee, overdue, sort,
                page, size));
    }

    @GetMapping("/exposures/dashboard")
    @PreAuthorize(READ)
    public Dashboard dashboard() {
        return service.dashboard();
    }

    @PostMapping("/exposures")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public ExposureDetail create(@Valid @RequestBody CreateExposureRequest request) {
        return service.create(request);
    }

    @GetMapping("/exposures/{id}")
    @PreAuthorize(READ)
    public ExposureDetail detail(@PathVariable UUID id) {
        return service.detail(id);
    }

    @GetMapping("/exposures/{id}/history")
    @PreAuthorize(READ)
    public List<ExposureEventView> history(@PathVariable UUID id) {
        return service.history(id);
    }

    @PostMapping("/exposures/{id}/start-remediation")
    @PreAuthorize(MANAGE)
    public ExposureDetail start(@PathVariable UUID id, @Valid @RequestBody StartRequest request) {
        return service.startRemediation(id, request);
    }

    @PostMapping("/exposures/{id}/remediate")
    @PreAuthorize(MANAGE)
    public ExposureDetail remediate(@PathVariable UUID id, @Valid @RequestBody NoteRequest request) {
        return service.remediate(id, request);
    }

    @PostMapping("/exposures/{id}/false-positive")
    @PreAuthorize(MANAGE)
    public ExposureDetail falsePositive(@PathVariable UUID id, @Valid @RequestBody NoteRequest request) {
        return service.markFalsePositive(id, request);
    }

    @PostMapping("/exposures/{id}/accept-risk")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Accept the risk until a date (at most 90 days for critical exposures, one year otherwise)")
    public ExposureDetail acceptRisk(@PathVariable UUID id, @Valid @RequestBody AcceptRequest request) {
        return service.acceptRisk(id, request);
    }

    @PostMapping("/exposures/{id}/reopen")
    @PreAuthorize(MANAGE)
    public ExposureDetail reopen(@PathVariable UUID id, @Valid @RequestBody NoteRequest request) {
        return service.reopen(id, request);
    }

    @PostMapping("/exposures/{id}/assign")
    @PreAuthorize(MANAGE)
    public ExposureDetail assign(@PathVariable UUID id, @Valid @RequestBody AssignRequest request) {
        return service.assign(id, request);
    }

    @PostMapping("/exposures/{id}/comments")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public List<ExposureEventView> comment(@PathVariable UUID id, @Valid @RequestBody CommentRequest request) {
        return service.comment(id, request);
    }

    @GetMapping("/exposures/assets/{assetId}/risk")
    @PreAuthorize(READ)
    @Operation(summary = "An asset's risk score, the factors behind it and its live exposures")
    public AssetRisk assetRisk(@PathVariable UUID assetId) {
        return service.assetRisk(assetId);
    }

    @GetMapping("/vulnerabilities")
    @PreAuthorize(READ)
    public List<VulnerabilityView> vulnerabilities(@RequestParam(required = false) String q,
                                                   @RequestParam(required = false) List<Severity> severity) {
        return service.vulnerabilities(q, severity);
    }

    @GetMapping("/vulnerabilities/{id}")
    @PreAuthorize(READ)
    public VulnerabilityView vulnerability(@PathVariable UUID id) {
        return service.vulnerability(id);
    }

    @PostMapping("/vulnerabilities")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public VulnerabilityView createVulnerability(@Valid @RequestBody VulnerabilityRequest request) {
        return service.createVulnerability(request);
    }

    @PutMapping("/vulnerabilities/{id}")
    @PreAuthorize(MANAGE)
    public VulnerabilityView updateVulnerability(@PathVariable UUID id, @Valid @RequestBody VulnerabilityRequest request) {
        return service.updateVulnerability(id, request);
    }

    @GetMapping("/exposure-scans")
    @PreAuthorize(READ)
    public List<ScanSummary> scans() {
        return service.scans();
    }

    @PostMapping("/exposure-scans")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Run a SIMULATED scan of one asset or every active asset (nothing is probed)")
    public ScanSummary scan(@Valid @RequestBody(required = false) ScanRequest request) {
        return service.scan(request);
    }
}

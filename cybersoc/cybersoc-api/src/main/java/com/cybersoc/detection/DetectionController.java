package com.cybersoc.detection;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.detection.DetectionDtos.Coverage;
import com.cybersoc.detection.DetectionDtos.CreateRuleRequest;
import com.cybersoc.detection.DetectionDtos.LifecycleRequest;
import com.cybersoc.detection.DetectionDtos.NewVersionRequest;
import com.cybersoc.detection.DetectionDtos.RestoreRequest;
import com.cybersoc.detection.DetectionDtos.RuleAlert;
import com.cybersoc.detection.DetectionDtos.RuleDetail;
import com.cybersoc.detection.DetectionDtos.RuleQuery;
import com.cybersoc.detection.DetectionDtos.RuleSummary;
import com.cybersoc.detection.DetectionDtos.TestCaseRequest;
import com.cybersoc.detection.DetectionDtos.TestCaseResponse;
import com.cybersoc.detection.DetectionDtos.TestRunRequest;
import com.cybersoc.detection.DetectionDtos.TestRunResponse;
import com.cybersoc.detection.DetectionDtos.TimelineEntry;
import com.cybersoc.detection.DetectionDtos.UpdateRuleRequest;
import com.cybersoc.detection.DetectionDtos.VersionResponse;
import com.cybersoc.detection.DetectionEnums.RuleStatus;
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

/** Detection engineering. Rules live in {@link DetectionRuleService}; this class maps HTTP. */
@RestController
@RequestMapping("/api/v1/detections")
@Tag(name = "Detection engineering")
public class DetectionController {

    private static final String READ = "hasAuthority('" + Permissions.DETECTIONS_READ + "')";
    private static final String MANAGE = "hasAuthority('" + Permissions.DETECTIONS_MANAGE + "')";
    private static final String DEPLOY = "hasAuthority('" + Permissions.DETECTIONS_DEPLOY + "')";

    private final DetectionRuleService rules;
    private final CoverageService coverage;

    public DetectionController(DetectionRuleService rules, CoverageService coverage) {
        this.rules = rules;
        this.coverage = coverage;
    }

    @GetMapping("/rules")
    @PreAuthorize(READ)
    @Operation(summary = "Search detection rules (server-side filtering, sorting and paging)")
    public PageResponse<RuleSummary> search(
            @RequestParam(required = false) @Size(max = 100) String q,
            @RequestParam(required = false) List<RuleStatus> status,
            @RequestParam(required = false) List<Severity> severity,
            @RequestParam(required = false) @Size(max = 9) String technique,
            @RequestParam(required = false) @Size(max = 40) String sort,
            @RequestParam(defaultValue = "0") @Min(0) @Max(100_000) int page,
            @RequestParam(defaultValue = "25") @Min(1) @Max(100) int size) {
        return rules.search(new RuleQuery(q, status, severity, technique, sort, page, size));
    }

    @PostMapping("/rules")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Create a DRAFT rule (version 1); the query is validated")
    public RuleDetail create(@Valid @RequestBody CreateRuleRequest request) {
        return rules.create(request);
    }

    @GetMapping("/rules/{id}")
    @PreAuthorize(READ)
    public RuleDetail detail(@PathVariable UUID id) {
        return rules.detail(id);
    }

    @PatchMapping("/rules/{id}")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Update name, description or ATT&CK mapping (does not create a version)")
    public RuleDetail update(@PathVariable UUID id, @Valid @RequestBody UpdateRuleRequest request) {
        return rules.update(id, request);
    }

    // ---- versions --------------------------------------------------------------------

    @GetMapping("/rules/{id}/versions")
    @PreAuthorize(READ)
    public List<VersionResponse> versions(@PathVariable UUID id) {
        return rules.versions(id);
    }

    @PostMapping("/rules/{id}/versions")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Save a new immutable version of the definition")
    public RuleDetail newVersion(@PathVariable UUID id, @Valid @RequestBody NewVersionRequest request) {
        return rules.newVersion(id, request);
    }

    @PostMapping("/rules/{id}/restore")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Copy an earlier version into a new version")
    public RuleDetail restore(@PathVariable UUID id, @Valid @RequestBody RestoreRequest request) {
        return rules.restore(id, request.versionNo(), request.version());
    }

    // ---- tests -----------------------------------------------------------------------

    @GetMapping("/rules/{id}/test-cases")
    @PreAuthorize(READ)
    public List<TestCaseResponse> testCases(@PathVariable UUID id) {
        return rules.testCases(id);
    }

    @PostMapping("/rules/{id}/test-cases")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Add a synthetic event and whether the rule should match it")
    public TestCaseResponse addTestCase(@PathVariable UUID id, @Valid @RequestBody TestCaseRequest request) {
        return rules.addTestCase(id, request);
    }

    @DeleteMapping("/rules/{id}/test-cases/{caseId}")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void removeTestCase(@PathVariable UUID id, @PathVariable UUID caseId) {
        rules.removeTestCase(id, caseId);
    }

    @GetMapping("/rules/{id}/tests")
    @PreAuthorize(READ)
    public List<TestRunResponse> testRuns(@PathVariable UUID id) {
        return rules.testRuns(id);
    }

    @PostMapping("/rules/{id}/tests")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Test a version: test cases plus a backtest over synthetic telemetry")
    public TestRunResponse runTest(@PathVariable UUID id, @Valid @RequestBody(required = false) TestRunRequest request) {
        return rules.runTest(id, request == null ? null : request.versionNo(),
                request == null ? null : request.backtestDays());
    }

    // ---- lifecycle -------------------------------------------------------------------

    @PostMapping("/rules/{id}/deploy")
    @PreAuthorize(DEPLOY)
    @Operation(summary = "Deploy the latest version (it must have a passing test run)")
    public RuleDetail deploy(@PathVariable UUID id, @Valid @RequestBody LifecycleRequest request) {
        return rules.deploy(id, request.version(), request.note());
    }

    @PostMapping("/rules/{id}/disable")
    @PreAuthorize(DEPLOY)
    public RuleDetail disable(@PathVariable UUID id, @Valid @RequestBody LifecycleRequest request) {
        return rules.disable(id, request.version(), request.note());
    }

    @PostMapping("/rules/{id}/enable")
    @PreAuthorize(DEPLOY)
    public RuleDetail enable(@PathVariable UUID id, @Valid @RequestBody LifecycleRequest request) {
        return rules.enable(id, request.version(), request.note());
    }

    @PostMapping("/rules/{id}/deprecate")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Retire a rule; it becomes read-only")
    public RuleDetail deprecate(@PathVariable UUID id, @Valid @RequestBody LifecycleRequest request) {
        return rules.deprecate(id, request.version(), request.note());
    }

    // ---- results ---------------------------------------------------------------------

    @GetMapping("/rules/{id}/alerts")
    @PreAuthorize(READ)
    @Operation(summary = "Alerts raised by this rule, newest first")
    public List<RuleAlert> alerts(@PathVariable UUID id) {
        return rules.alerts(id);
    }

    @GetMapping("/rules/{id}/timeline")
    @PreAuthorize(READ)
    public List<TimelineEntry> timeline(@PathVariable UUID id) {
        return rules.timeline(id);
    }

    @GetMapping("/coverage")
    @PreAuthorize(READ)
    @Operation(summary = "ATT&CK coverage of the tenant's detection rules")
    public Coverage coverage() {
        return coverage.coverage();
    }
}

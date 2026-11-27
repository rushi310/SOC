package com.cybersoc.detection;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.detection.DetectionEnums.RuleAction;
import com.cybersoc.detection.DetectionEnums.RuleStatus;
import com.cybersoc.telemetry.TelemetryDtos.AlertGroup;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** API contracts of detection engineering (mirrored in the Angular detection models). */
public final class DetectionDtos {

    private DetectionDtos() {}

    // ---- requests ----------------------------------------------------------------------

    public record DefinitionRequest(
            @NotBlank @Size(max = 4000) String query,
            @Size(max = 3) List<@NotBlank @Size(max = 40) String> groupBy,
            @Min(1) @Max(10_000) Integer threshold,
            @Min(1) @Max(1440) Integer windowMinutes,
            @NotNull Severity severity) {

        RuleDefinition toDefinition() {
            return new RuleDefinition(query, groupBy == null ? List.of() : groupBy, threshold == null ? 1 : threshold,
                    windowMinutes == null ? 15 : windowMinutes, severity).normalised();
        }
    }

    public record CreateRuleRequest(
            @NotBlank @Size(max = 150) String name,
            @Size(max = 10_000) String description,
            @NotNull @Valid DefinitionRequest definition,
            @Size(max = 30) List<@Pattern(regexp = "^[Tt]\\d{4}(\\.\\d{3})?$") String> techniqueIds) {}

    public record UpdateRuleRequest(
            @Size(min = 1, max = 150) String name,
            @Size(max = 10_000) String description,
            @Size(max = 30) List<@Pattern(regexp = "^[Tt]\\d{4}(\\.\\d{3})?$") String> techniqueIds,
            @NotNull Long version) {}

    public record NewVersionRequest(@NotNull @Valid DefinitionRequest definition, @Size(max = 500) String changeNote,
                                    @NotNull Long version) {}

    public record RestoreRequest(@NotNull @Min(1) Integer versionNo, @NotNull Long version) {}

    public record LifecycleRequest(@NotNull Long version, @Size(max = 500) String note) {}

    public record TestCaseRequest(@NotBlank @Size(max = 150) String name,
                                  @NotNull @Size(min = 1, max = 20) Map<String, Object> event,
                                  @NotNull Boolean expectMatch) {}

    public record TestRunRequest(@Min(1) Integer versionNo, @Min(1) @Max(30) Integer backtestDays) {}

    public record RuleQuery(String q, List<RuleStatus> status, List<Severity> severity, String technique, String sort,
                            int page, int size) {}

    // ---- responses ---------------------------------------------------------------------

    public record RuleSummary(UUID id, String reference, String name, RuleStatus status, Severity severity,
                              int latestVersion, Integer deployedVersion, boolean pendingChanges,
                              List<String> techniqueIds, String ownerName, Boolean latestVersionPassed,
                              long alertsLast7Days, Instant lastAlertAt, Instant updatedAt) {}

    public record Definition(int versionNo, String query, List<String> groupBy, int threshold, int windowMinutes,
                             Severity severity, String changeNote, String createdByName, Instant createdAt) {}

    public record TechniqueRef(String id, String name) {}

    public record Capabilities(boolean manage, boolean deploy) {}

    public record RuleDetail(UUID id, String reference, String name, String description, RuleStatus status,
                             int latestVersion, Integer deployedVersion, boolean pendingChanges, Definition latest,
                             Definition deployed, List<TechniqueRef> techniques, String ownerName,
                             String createdByName, String deployedByName, Instant deployedAt, Instant lastEvaluatedAt,
                             long testCaseCount, Boolean latestVersionPassed, String deployBlockedReason,
                             long alertsLast7Days, Instant createdAt, Instant updatedAt, long version,
                             List<RuleAction> allowedActions, Capabilities capabilities) {}

    public record VersionResponse(Definition definition, boolean deployed, Boolean testPassed, Instant testedAt) {}

    public record TestCaseResponse(UUID id, String name, Map<String, Object> event, boolean expectMatch,
                                   String createdByName, Instant createdAt) {}

    public record CaseResult(UUID caseId, String name, boolean expectMatch, boolean matched, boolean passed) {}

    public record TestRunResponse(UUID id, int versionNo, boolean passed, int casesTotal, int casesPassed,
                                  List<CaseResult> cases, Instant backtestFrom, Instant backtestTo,
                                  long backtestMatches, int backtestAlerts, List<AlertGroup> samples,
                                  String runByName, Instant createdAt) {}

    public record RuleAlert(UUID alertId, String reference, String title, Severity severity, String status,
                            int versionNo, String groupKey, long eventCount, Instant firstEventAt, Instant lastEventAt,
                            Instant createdAt) {}

    public record TimelineEntry(UUID id, String type, UUID actorId, String actorName, String summary,
                                Map<String, Object> details, Instant createdAt) {}

    // ---- coverage ----------------------------------------------------------------------

    public record RuleRef(UUID id, String reference, String name, RuleStatus status) {}

    public record TechniqueCoverage(String id, String name, String parentId, int activeRules, int otherRules,
                                    List<RuleRef> rules) {}

    public record TacticCoverage(String id, String name, int techniques, int covered, List<TechniqueCoverage> items) {}

    public record CoverageSummary(int techniques, int covered, int coveredPercent, int planned, int activeRules,
                                  int rules) {}

    public record Coverage(List<TacticCoverage> tactics, CoverageSummary summary) {}
}

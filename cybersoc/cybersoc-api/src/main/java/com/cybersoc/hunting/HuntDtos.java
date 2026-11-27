package com.cybersoc.hunting;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.hunting.HuntEnums.AlertOrigin;
import com.cybersoc.hunting.HuntEnums.HuntStatus;
import com.cybersoc.hunting.HuntEnums.Outcome;
import com.cybersoc.telemetry.TelemetryDtos.EventRow;
import com.cybersoc.telemetry.TelemetryDtos.GroupRow;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** API contracts of threat hunting (mirrored in the Angular hunting models). */
public final class HuntDtos {

    private HuntDtos() {}

    private static final String TECHNIQUE = "^[Tt]\\d{4}(\\.\\d{3})?$";

    // ---- requests ----------------------------------------------------------------------

    public record CreateHuntRequest(@NotBlank @Size(max = 200) String title, @Size(max = 10_000) String hypothesis,
                                    @NotBlank @Size(max = 4000) String query,
                                    @Size(max = 30) List<@Pattern(regexp = TECHNIQUE) String> techniqueIds) {}

    public record UpdateHuntRequest(@Size(min = 1, max = 200) String title, @Size(max = 10_000) String hypothesis,
                                    @Size(min = 1, max = 4000) String query,
                                    @Size(max = 30) List<@Pattern(regexp = TECHNIQUE) String> techniqueIds,
                                    @NotNull Long version) {}

    public record RunRequest(Instant from, Instant to) {}

    public record ConcludeRequest(@NotNull Outcome outcome, @NotBlank @Size(max = 10_000) String conclusion,
                                  @NotNull Long version) {}

    public record ReopenRequest(@NotNull Long version, @Size(max = 500) String note) {}

    public record RaiseAlertRequest(@NotNull UUID eventId, @NotNull Severity severity, @Size(max = 200) String title,
                                    @Size(max = 2000) String note) {}

    public record LinkRequest(@NotEmpty @Size(max = 50) List<@NotNull UUID> ids) {}

    public record OpenInvestigationRequest(@Size(max = 200) String title, @NotNull Severity priority) {}

    public record PromoteRequest(@Size(max = 150) String name, @NotNull Severity severity,
                                 @Min(1) @Max(10_000) Integer threshold, @Min(1) @Max(1440) Integer windowMinutes) {}

    public record HuntQuery(String q, List<HuntStatus> status, List<Outcome> outcome, String technique, String sort,
                            int page, int size) {}

    // ---- responses ---------------------------------------------------------------------

    public record TechniqueRef(String id, String name) {}

    public record HuntSummary(UUID id, String reference, String title, HuntStatus status, Outcome outcome,
                              String ownerName, List<String> techniqueIds, long runCount, Instant lastRunAt,
                              Long lastMatchCount, long alertCount, long investigationCount, long ruleCount,
                              Instant updatedAt) {}

    /** {@code investigate}: may open/link investigations; {@code promote}: may turn the hunt into a detection rule. */
    public record Capabilities(boolean manage, boolean investigate, boolean promote) {}

    public record HuntDetail(UUID id, String reference, String title, String hypothesis, String query,
                             HuntStatus status, Outcome outcome, String conclusion, String ownerName,
                             String createdByName, List<TechniqueRef> techniques, long runCount, Instant lastRunAt,
                             Long lastMatchCount, long alertCount, long investigationCount, long ruleCount,
                             Instant concludedAt, Instant createdAt, Instant updatedAt, long version,
                             Capabilities capabilities) {}

    public record RunSummary(UUID id, String query, Instant from, Instant to, long matchCount, boolean aggregated,
                             boolean truncated, int durationMs, String runByName, Instant createdAt) {}

    /** A run with its result snapshot: events, or groups for a {@code | count by} query. All data is SIMULATED. */
    public record RunDetail(RunSummary run, List<String> groupBy, List<EventRow> events, List<GroupRow> groups,
                            boolean simulated) {}

    public record HuntAlert(UUID alertId, String reference, String title, Severity severity, String status,
                            AlertOrigin origin, UUID eventId, String linkedByName, Instant linkedAt) {}

    public record HuntInvestigation(UUID investigationId, String reference, String title, String status,
                                    String verdict, String linkedByName, Instant linkedAt) {}

    public record HuntRule(UUID ruleId, String reference, String name, String status, String createdByName,
                           Instant createdAt) {}

    public record Created(UUID id, String reference) {}

    public record TimelineEntry(UUID id, String type, UUID actorId, String actorName, String summary,
                                Map<String, Object> details, Instant createdAt) {}

    // ---- dashboard ---------------------------------------------------------------------

    public record HuntCounts(long active, long concluded, long threatFound) {}

    public record DayCount(LocalDate day, long count) {}

    public record RecentRun(UUID huntId, String reference, String title, long matchCount, String runByName,
                            Instant createdAt) {}

    /** A hunted technique and how many ACTIVE rules detect it: 0 is a detection gap worth a rule. */
    public record TechniqueFocus(String id, String name, long hunts, long activeRules) {}

    public record Dashboard(HuntCounts hunts, long runsLast7Days, long alertsRaised, long investigationsLinked,
                            List<DayCount> runsByDay, Map<String, Long> telemetryLast24h,
                            List<DayCount> telemetryByDay, List<RecentRun> recentRuns,
                            List<TechniqueFocus> techniques, boolean simulated) {}
}

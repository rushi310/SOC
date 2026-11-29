package com.cybersoc.playbook;

import com.cybersoc.playbook.PlaybookDefinition.Conditions;
import com.cybersoc.playbook.PlaybookDefinition.Step;
import com.cybersoc.playbook.PlaybookEnums.DecisionOutcome;
import com.cybersoc.playbook.PlaybookEnums.PlaybookStatus;
import com.cybersoc.playbook.PlaybookEnums.RunStatus;
import com.cybersoc.playbook.PlaybookEnums.StepStatus;
import com.cybersoc.playbook.PlaybookEnums.StepType;
import com.cybersoc.playbook.PlaybookEnums.TriggerType;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** API contracts of playbooks and runs (mirrored in the Angular playbook models). */
public final class PlaybookDtos {

    private PlaybookDtos() {}

    // ---- requests ----------------------------------------------------------------------

    public record CreatePlaybookRequest(@NotBlank @Size(max = 150) String name, @Size(max = 5000) String description,
                                        @NotNull TriggerType triggerType, Conditions conditions,
                                        @Size(max = 20) List<Step> steps, @Min(1) @Max(100) Integer maxRunsPerHour) {}

    public record UpdatePlaybookRequest(@Size(min = 1, max = 150) String name, @Size(max = 5000) String description,
                                        TriggerType triggerType, Conditions conditions, @Size(max = 20) List<Step> steps,
                                        @Min(1) @Max(100) Integer maxRunsPerHour, @NotNull Long version) {}

    public record VersionRequest(@NotNull Long version) {}

    public record StartRunRequest(UUID alertId, @Size(max = 10) Map<String, @Size(max = 500) String> inputs) {}

    /** {@code outcome} matters only for a step with an unknown outcome: repeat the action (default) or confirm that it happened. */
    public record DecisionRequest(@Size(max = 1000) String note, DecisionOutcome outcome) {}

    // ---- responses ---------------------------------------------------------------------

    public record PlaybookSummary(UUID id, String reference, String name, PlaybookStatus status, TriggerType triggerType,
                                  int stepCount, long runsLast7Days, Instant lastRunAt, RunStatus lastRunStatus,
                                  Instant updatedAt) {}

    /** A step as defined, with the integration's name for display. */
    public record StepView(Step step, String integrationName) {}

    public record Capabilities(boolean manage, boolean run) {}

    public record PlaybookDetail(PlaybookSummary summary, String description, Conditions conditions,
                                 List<StepView> steps, int maxRunsPerHour, String createdByName, Instant createdAt,
                                 long version, Capabilities capabilities) {}

    public record RunSummary(UUID id, String reference, UUID playbookId, String playbookName, TriggerType triggerType,
                             RunStatus status, UUID alertId, String alertReference, String startedByName,
                             Instant startedAt, Instant finishedAt, String error, String currentStep) {}

    public record Attempt(int attemptNo, boolean success, boolean retryable, String message, boolean simulated,
                          Instant startedAt, Instant finishedAt) {}

    public record RunStepView(UUID id, int index, String key, String name, StepType type, StepStatus status, int attempts,
                              int maxAttempts, Instant nextAttemptAt, Map<String, Object> output, String error,
                              String decidedByName, String decisionNote, Instant startedAt, Instant finishedAt,
                              Step definition, List<Attempt> history) {}

    /** {@code approve}: the caller may decide the waiting approval (has the permission and did not start the run). */
    public record RunCapabilities(boolean run, boolean approve) {}

    public record RunDetail(RunSummary summary, Map<String, String> context, List<RunStepView> steps,
                            RunCapabilities capabilities) {}
}

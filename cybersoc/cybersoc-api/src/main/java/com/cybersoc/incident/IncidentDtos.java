package com.cybersoc.incident;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.incident.IncidentEnums.Category;
import com.cybersoc.incident.IncidentEnums.ContainmentStatus;
import com.cybersoc.incident.IncidentEnums.ContainmentType;
import com.cybersoc.incident.IncidentEnums.EventType;
import com.cybersoc.incident.IncidentEnums.EvidenceKind;
import com.cybersoc.incident.IncidentEnums.TaskStatus;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Request and response contracts of /api/v1/incidents. */
public final class IncidentDtos {

    private IncidentDtos() {}

    // ---- responses -----------------------------------------------------------------

    public record IncidentSummary(
            UUID id, String reference, String title, Severity severity, IncidentStatus status, Category category,
            UUID assigneeId, String assigneeName, Instant slaDueAt, boolean slaBreached, int alertCount,
            Instant createdAt, Instant updatedAt) {}

    /** What the caller may do on this incident right now. Drives the UI; endpoints enforce it again. */
    public record Capabilities(boolean update, boolean contain, boolean approveContainment) {}

    public record IncidentDetail(
            UUID id, String reference, String title, String description, Severity severity, IncidentStatus status,
            Category category, UUID assigneeId, String assigneeName, UUID createdById, String createdByName,
            Instant slaDueAt, boolean slaBreached, String resolutionSummary, Instant resolvedAt, Instant closedAt,
            Instant createdAt, Instant updatedAt, long version, int alertCount, int openTaskCount, int evidenceCount,
            int outstandingContainmentCount, List<IncidentStatus> allowedTransitions, Capabilities capabilities) {}

    public record TaskResponse(
            UUID id, String title, String description, TaskStatus status, UUID assigneeId, String assigneeName,
            Instant dueAt, Instant completedAt, String createdByName, Instant createdAt, long version) {}

    public record EvidenceResponse(
            UUID id, EvidenceKind kind, String label, String value, String sha256, UUID collectedById,
            String collectedByName, Instant collectedAt) {}

    public record TimelineEntry(
            UUID id, EventType type, UUID actorId, String actorName, String summary, Map<String, Object> details,
            Instant createdAt) {}

    public record ContainmentResponse(
            UUID id, ContainmentType actionType, String target, String reason, ContainmentStatus status,
            UUID requestedById, String requestedByName, Instant requestedAt, UUID decidedById, String decidedByName,
            Instant decidedAt, String decisionNote, String executedByName, Instant executedAt, String executionResult,
            boolean simulated, long version) {}

    public record IncidentQuery(
            String text, List<IncidentStatus> statuses, List<Severity> severities, List<Category> categories,
            String assignee, String sort, int page, int size) {}

    // ---- requests ------------------------------------------------------------------

    public record CreateIncidentRequest(
            @NotBlank @Size(max = 200) String title,
            @Size(max = 10_000) String description,
            @NotNull Severity severity,
            @NotNull Category category,
            UUID assigneeId,
            @Size(max = 100) List<UUID> alertIds) {}

    public record UpdateIncidentRequest(
            @Size(min = 1, max = 200) String title,
            @Size(max = 10_000) String description,
            Severity severity,
            Category category,
            @NotNull Long version) {}

    public record AssignRequest(UUID assigneeId, @NotNull Long version) {}

    public record TransitionRequest(
            @NotNull IncidentStatus status,
            @Size(max = 2000) String note,
            @Size(max = 10_000) String resolutionSummary,
            @NotNull Long version) {}

    public record LinkAlertsRequest(@NotEmpty @Size(max = 100) List<@NotNull UUID> alertIds) {}

    public record CreateTaskRequest(
            @NotBlank @Size(max = 200) String title,
            @Size(max = 4000) String description,
            UUID assigneeId,
            Instant dueAt) {}

    /** Any combination of a new status and a new assignee; {@code unassign} clears the assignee. */
    public record UpdateTaskRequest(TaskStatus status, UUID assigneeId, boolean unassign, @NotNull Long version) {}

    public record EvidenceRequest(
            @NotNull EvidenceKind kind,
            @NotBlank @Size(max = 200) String label,
            @NotBlank @Size(max = 10_000) String value,
            @Pattern(regexp = "^[0-9a-fA-F]{64}$", message = "must be 64 hexadecimal characters") String sha256) {}

    public record NoteRequest(@NotBlank @Size(max = 4000) String text) {}

    public record ContainmentRequest(
            @NotNull ContainmentType actionType,
            @NotBlank @Size(max = 255) String target,
            @NotBlank @Size(max = 2000) String reason) {}

    public record ApproveRequest(@Size(max = 2000) String note) {}

    public record RejectRequest(@NotBlank @Size(max = 2000) String note) {}
}

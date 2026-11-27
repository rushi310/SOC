package com.cybersoc.alert;

import com.cybersoc.common.domain.Severity;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Request and response contracts of /api/v1/alerts. Entities never leave the service layer. */
public final class AlertDtos {

    private AlertDtos() {}

    /** Actions the caller may perform on an alert right now (status + permissions). Drives the UI. */
    public enum AlertAction { ASSIGN, START, ESCALATE, CLOSE, REOPEN, COMMENT }

    public record AlertSummary(
            UUID id, String reference, String title, Severity severity, AlertStatus status, String source,
            String sourceIp, String destinationIp, int riskScore, UUID assigneeId, String assigneeName,
            UUID incidentId, String incidentReference, Instant detectedAt) {}

    public record AlertDetail(
            UUID id, String reference, String title, String description, Severity severity, AlertStatus status,
            String source, String integrationName, String sourceIp, String destinationIp, int riskScore,
            UUID assigneeId, String assigneeName, UUID incidentId, String incidentReference,
            AlertDisposition disposition, String resolutionNote, Instant occurredAt, Instant detectedAt,
            Instant closedAt, Instant updatedAt, long version, List<AlertAction> allowedActions) {}

    public record AlertEventResponse(
            UUID id, AlertEvent.Type type, UUID actorId, String actorName, String fromValue, String toValue,
            String note, Instant createdAt) {}

    /** Server-side search over the alert queue. Every field is optional. */
    public record AlertQuery(
            String text, List<Severity> severities, List<AlertStatus> statuses, String assignee, String source,
            UUID incidentId, Instant from, Instant to, String sort, int page, int size) {}

    public record AssignRequest(UUID assigneeId, @NotNull Long version) {}

    public record VersionRequest(@NotNull Long version) {}

    public record EscalateRequest(@NotBlank @Size(max = 2000) String note, @NotNull Long version) {}

    public record CloseRequest(@NotNull AlertDisposition disposition, @Size(max = 2000) String note, @NotNull Long version) {}

    public record ReopenRequest(@NotBlank @Size(max = 2000) String reason, @NotNull Long version) {}

    public record CommentRequest(@NotBlank @Size(max = 4000) String text) {}
}

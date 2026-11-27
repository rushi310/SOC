package com.cybersoc.investigation;

import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.investigation.InvestigationEnums.EventType;
import com.cybersoc.investigation.InvestigationEnums.EvidenceKind;
import com.cybersoc.investigation.InvestigationEnums.Relation;
import com.cybersoc.investigation.InvestigationEnums.Verdict;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Request and response contracts of /api/v1/investigations. Entities never leave the service layer. */
public final class InvestigationDtos {

    private InvestigationDtos() {}

    // ---- responses -----------------------------------------------------------------

    public record InvestigationSummary(
            UUID id, String reference, String title, InvestigationStatus status, Severity priority, Verdict verdict,
            UUID ownerId, String ownerName, int alertCount, int incidentCount, int observableCount,
            Instant createdAt, Instant updatedAt) {}

    /** What the caller may do right now. Drives the UI; every endpoint enforces it again. */
    /** {@code promote}: may turn observables into threat-intel indicators (also needs intel.manage). */
    public record Capabilities(boolean manage, boolean promote) {}

    public record InvestigationDetail(
            UUID id, String reference, String title, String hypothesis, InvestigationStatus status, Severity priority,
            Verdict verdict, String conclusion, UUID ownerId, String ownerName, UUID createdById, String createdByName,
            Instant concludedAt, Instant createdAt, Instant updatedAt, long version, int alertCount, int incidentCount,
            int observableCount, int relationshipCount, int evidenceCount, int noteCount, int indicatorCount,
            List<InvestigationStatus> allowedTransitions, Capabilities capabilities) {}

    public record LinkedAlert(
            UUID id, String reference, String title, Severity severity, String status, String linkedByName,
            Instant linkedAt) {}

    public record LinkedIncident(
            UUID id, String reference, String title, Severity severity, String status, String linkedByName,
            Instant linkedAt) {}

    /** {@code indicator*} describe the matching threat-intel indicator (same type and value), if there is one. */
    public record ObservableResponse(
            UUID id, ObservableType type, String value, String note, String addedByName, Instant addedAt,
            int relationshipCount, UUID indicatorId, Integer indicatorReputation, String indicatorVerdict) {}

    public record LinkedIndicator(
            UUID id, ObservableType type, String value, int reputation, String verdict, String status, String tlp,
            String linkedByName, Instant linkedAt) {}

    /** Result of promoting an observable: the indicator, whether it was new, and that it is now linked. */
    public record PromotionResponse(UUID indicatorId, String value, boolean created) {}

    public record RelationshipResponse(
            UUID id, UUID sourceId, ObservableType sourceType, String sourceValue, Relation relation, UUID targetId,
            ObservableType targetType, String targetValue, String note, String createdByName, Instant createdAt) {}

    public record EvidenceResponse(
            UUID id, EvidenceKind kind, String label, String value, String sha256, String collectedByName,
            Instant collectedAt) {}

    public record NoteResponse(UUID id, String body, UUID authorId, String authorName, Instant createdAt) {}

    public record TimelineEntry(
            UUID id, EventType type, UUID actorId, String actorName, String summary, Map<String, Object> details,
            Instant createdAt) {}

    public record InvestigationQuery(
            String text, List<InvestigationStatus> statuses, List<Severity> priorities, List<Verdict> verdicts,
            String owner, String sort, int page, int size) {}

    // ---- requests ------------------------------------------------------------------

    public record CreateInvestigationRequest(
            @NotBlank @Size(max = 200) String title,
            @Size(max = 10_000) String hypothesis,
            @NotNull Severity priority,
            UUID ownerId,
            @Size(max = 100) List<@NotNull UUID> alertIds,
            @Size(max = 100) List<@NotNull UUID> incidentIds) {}

    public record UpdateInvestigationRequest(
            @Size(min = 1, max = 200) String title,
            @Size(max = 10_000) String hypothesis,
            Severity priority,
            @NotNull Long version) {}

    public record AssignRequest(UUID ownerId, @NotNull Long version) {}

    /** {@code verdict} and {@code conclusion} are required when the target is CONCLUDED. */
    public record TransitionRequest(
            @NotNull InvestigationStatus status,
            Verdict verdict,
            @Size(max = 10_000) String conclusion,
            @Size(max = 2000) String note,
            @NotNull Long version) {}

    public record LinkRequest(@NotEmpty @Size(max = 100) List<@NotNull UUID> ids) {}

    public record ObservableRequest(
            @NotNull ObservableType type,
            @NotBlank @Size(max = 2048) String value,
            @Size(max = 1000) String note) {}

    public record RelationshipRequest(
            @NotNull UUID sourceId,
            @NotNull UUID targetId,
            @NotNull Relation relation,
            @Size(max = 500) String note) {}

    public record EvidenceRequest(
            @NotNull EvidenceKind kind,
            @NotBlank @Size(max = 200) String label,
            @NotBlank @Size(max = 10_000) String value,
            @Pattern(regexp = "^[0-9a-fA-F]{64}$", message = "must be 64 hexadecimal characters") String sha256) {}

    public record NoteRequest(@NotBlank @Size(max = 10_000) String text) {}
}

package com.cybersoc.intel;

import com.cybersoc.common.domain.ObservableNormalizer.HashAlgorithm;
import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.intel.IntelEnums.AlertMatch;
import com.cybersoc.intel.IntelEnums.CampaignStatus;
import com.cybersoc.intel.IntelEnums.IndicatorStatus;
import com.cybersoc.intel.IntelEnums.IntelVerdict;
import com.cybersoc.intel.IntelEnums.Motivation;
import com.cybersoc.intel.IntelEnums.ReportStatus;
import com.cybersoc.intel.IntelEnums.ScoreSource;
import com.cybersoc.intel.IntelEnums.Sophistication;
import com.cybersoc.intel.IntelEnums.Tlp;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Request and response contracts of /api/v1/intel. Entities never leave the service layer. */
public final class IntelDtos {

    private IntelDtos() {}

    /** What the caller may do. Drives the UI; every endpoint enforces it again. */
    public record Capabilities(boolean manage) {}

    // ---- indicators ----------------------------------------------------------------

    public record IndicatorSummary(
            UUID id, ObservableType type, String value, HashAlgorithm hashAlgorithm, int reputation, int confidence,
            ScoreSource scoreSource, IntelVerdict verdict, IndicatorStatus status, boolean expired, Tlp tlp,
            String source, List<String> tags, UUID actorId, String actorName, UUID campaignId, String campaignName,
            int alertCount, int investigationCount, Instant lastEnrichedAt, Instant updatedAt) {}

    public record IndicatorDetail(
            UUID id, ObservableType type, String value, HashAlgorithm hashAlgorithm, int reputation, int confidence,
            ScoreSource scoreSource, IntelVerdict verdict, IndicatorStatus status, boolean expired, Tlp tlp,
            String source, List<String> tags, UUID actorId, String actorName, UUID campaignId, String campaignName,
            int alertCount, int investigationCount, Instant lastEnrichedAt, Instant updatedAt, String description,
            Instant firstSeen, Instant lastSeen, Instant expiresAt, String createdByName, Instant createdAt,
            long version, Capabilities capabilities) {}

    public record EnrichmentResponse(
            UUID id, String provider, IntelVerdict verdict, Integer score, String summary, Map<String, Object> details,
            boolean simulated, String requestedByName, Instant createdAt) {}

    /** Result of one enrichment run: the indicator after scoring, and whether the new score was applied. */
    public record EnrichmentRun(IndicatorDetail indicator, List<EnrichmentResponse> results, boolean scoreApplied) {}

    public record ProviderInfo(String name, List<ObservableType> types, int weight, boolean simulated) {}

    /** An alert linked to an indicator, or matched on one of its IPs ({@code match} says which). */
    public record IndicatorAlert(
            UUID id, String reference, String title, Severity severity, String status, String sourceIp,
            String destinationIp, Instant detectedAt, AlertMatch match, String linkedByName, Instant linkedAt) {}

    public record IndicatorInvestigation(
            UUID id, String reference, String title, String status, String verdict, Instant linkedAt) {}

    public record IndicatorReport(UUID id, String reference, String title, ReportStatus status, Instant publishedAt) {}

    /** An indicator relevant to an alert, for the alert page. */
    public record AlertIndicator(
            UUID id, ObservableType type, String value, int reputation, IntelVerdict verdict, IndicatorStatus status,
            Tlp tlp, AlertMatch match) {}

    public record IndicatorQuery(
            String text, List<ObservableType> types, List<IndicatorStatus> statuses, List<IntelVerdict> verdicts,
            List<Tlp> tlps, UUID actorId, UUID campaignId, String sort, int page, int size) {}

    public record CreateIndicatorRequest(
            @NotNull ObservableType type,
            @NotBlank @Size(max = 2048) String value,
            Tlp tlp,
            @Size(max = 10_000) String description,
            @Size(max = 20) List<@NotBlank @Size(max = 40) String> tags,
            @Size(max = 200) String source,
            UUID actorId,
            UUID campaignId,
            @Min(0) @Max(100) Integer reputation,
            @Min(0) @Max(100) Integer confidence,
            Instant expiresAt) {}

    /** Replaces the editable fields (null actor/campaign = no attribution). */
    public record UpdateIndicatorRequest(
            @NotNull Tlp tlp,
            @Size(max = 10_000) String description,
            @Size(max = 20) List<@NotBlank @Size(max = 40) String> tags,
            UUID actorId,
            UUID campaignId,
            Instant expiresAt,
            @NotNull Long version) {}

    /** Either an analyst score (pinned), or {@code useEnrichment = true} to unpin it. */
    public record ScoreRequest(
            @Min(0) @Max(100) Integer reputation,
            @Min(0) @Max(100) Integer confidence,
            boolean useEnrichment,
            @NotNull Long version) {}

    public record StatusRequest(@NotNull IndicatorStatus status, @Size(max = 500) String reason, @NotNull Long version) {}

    public record LinkAlertsRequest(@NotEmpty @Size(max = 100) List<@NotNull UUID> alertIds) {}

    // ---- actors and campaigns ------------------------------------------------------

    public record ActorSummary(
            UUID id, String name, List<String> aliases, Motivation motivation, Sophistication sophistication,
            LocalDate firstSeen, LocalDate lastSeen, int campaignCount, int indicatorCount, Instant updatedAt) {}

    public record ActorDetail(
            UUID id, String name, List<String> aliases, Motivation motivation, Sophistication sophistication,
            LocalDate firstSeen, LocalDate lastSeen, int campaignCount, int indicatorCount, Instant updatedAt,
            String description, String createdByName, Instant createdAt, long version, Capabilities capabilities) {}

    public record CampaignSummary(
            UUID id, String name, UUID actorId, String actorName, CampaignStatus status, LocalDate firstSeen,
            LocalDate lastSeen, int indicatorCount, Instant updatedAt) {}

    public record CampaignDetail(
            UUID id, String name, UUID actorId, String actorName, CampaignStatus status, LocalDate firstSeen,
            LocalDate lastSeen, int indicatorCount, Instant updatedAt, String objective, String description,
            String createdByName, Instant createdAt, long version, Capabilities capabilities) {}

    /** {@code version} is required when editing, ignored when creating. */
    public record ActorRequest(
            @NotBlank @Size(max = 120) String name,
            @Size(max = 20) List<@NotBlank @Size(max = 120) String> aliases,
            @NotNull Motivation motivation,
            @NotNull Sophistication sophistication,
            @Size(max = 10_000) String description,
            LocalDate firstSeen,
            LocalDate lastSeen,
            Long version) {}

    public record CampaignRequest(
            @NotBlank @Size(max = 120) String name,
            UUID actorId,
            @NotNull CampaignStatus status,
            @Size(max = 500) String objective,
            @Size(max = 10_000) String description,
            LocalDate firstSeen,
            LocalDate lastSeen,
            Long version) {}

    // ---- reports -------------------------------------------------------------------

    public record ReportSummary(
            UUID id, String reference, String title, Tlp tlp, ReportStatus status, String actorName,
            String campaignName, String authorName, int indicatorCount, Instant publishedAt, Instant updatedAt) {}

    public record ReportDetail(
            UUID id, String reference, String title, Tlp tlp, ReportStatus status, String actorName,
            String campaignName, String authorName, int indicatorCount, Instant publishedAt, Instant updatedAt,
            String summary, String body, UUID actorId, UUID campaignId, Instant createdAt, long version,
            Capabilities capabilities) {}

    public record ReportRequest(
            @NotBlank @Size(max = 200) String title,
            @Size(max = 2000) String summary,
            @Size(max = 100_000) String body,
            @NotNull Tlp tlp,
            UUID actorId,
            UUID campaignId,
            Long version) {}

    public record ReportIndicatorsRequest(@NotEmpty @Size(max = 100) List<@NotNull UUID> indicatorIds) {}

    public record ReportQuery(String text, List<ReportStatus> statuses, int page, int size) {}
}

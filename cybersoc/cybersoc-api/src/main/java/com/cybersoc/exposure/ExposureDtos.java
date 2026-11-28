package com.cybersoc.exposure;

import com.cybersoc.asset.AssetDtos.AssetSummary;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.exposure.ExposureEnums.ExposureAction;
import com.cybersoc.exposure.ExposureEnums.ExposureEventType;
import com.cybersoc.exposure.ExposureEnums.ExposureKind;
import com.cybersoc.exposure.ExposureEnums.ExposureSource;
import com.cybersoc.exposure.ExposureEnums.ExposureStatus;
import com.cybersoc.exposure.RiskScoring.Factor;
import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Request and response contracts of /api/v1/exposures, /vulnerabilities and /exposure-scans. */
public final class ExposureDtos {

    private ExposureDtos() {}

    public record ExposureSummary(
            UUID id, String reference, UUID assetId, String assetReference, String hostname, String assetCriticality,
            ExposureKind kind, UUID vulnerabilityId, String externalId, String title, Severity severity, Integer port,
            ExposureStatus status, int riskScore, UUID assigneeId, String assigneeName, Instant dueAt, boolean overdue,
            Instant firstSeenAt, Instant lastSeenAt, Instant acceptedUntil) {}

    public record ExposureDetail(
            ExposureSummary summary, String details, ExposureSource source, List<Factor> riskFactors,
            String resolutionNote, Instant resolvedAt, String acceptedByName, String acceptanceReason,
            String createdByName, Instant createdAt, Instant updatedAt, long version, VulnerabilityView vulnerability,
            List<ExposureAction> allowedActions) {}

    public record ExposureEventView(UUID id, ExposureEventType type, String actorName, String fromValue, String toValue,
                                    String note, Instant createdAt) {}

    public record ExposureQuery(
            String text, List<ExposureStatus> statuses, List<Severity> severities, ExposureKind kind, UUID assetId,
            UUID vulnerabilityId, String assignee, Boolean overdue, String sort, int page, int size) {}

    public record CreateExposureRequest(
            @NotNull UUID assetId,
            @NotNull ExposureKind kind,
            UUID vulnerabilityId,
            @Size(max = 200) String title,
            @Size(max = 4000) String details,
            Severity severity,
            @Min(1) @Max(65535) Integer port) {}

    public record VersionRequest(@NotNull Long version) {}

    public record StartRequest(@NotNull Long version, UUID assigneeId) {}

    public record NoteRequest(@NotNull Long version, @NotBlank @Size(max = 2000) String note) {}

    public record AcceptRequest(@NotNull Long version, @NotBlank @Size(max = 2000) String reason, @NotNull Instant until) {}

    public record AssignRequest(@NotNull Long version, UUID assigneeId) {}

    public record CommentRequest(@NotBlank @Size(max = 4000) String text) {}

    // ---- vulnerabilities -----------------------------------------------------------------

    public record VulnerabilityView(
            UUID id, String externalId, String title, String description, BigDecimal cvssScore, Severity severity,
            boolean knownExploited, String affectedProduct, List<String> affectedTypes, String remediation,
            LocalDate publishedOn, long openExposures, long affectedAssets, long version) {}

    public record VulnerabilityRequest(
            @NotBlank @Size(max = 30) String externalId,
            @NotBlank @Size(max = 200) String title,
            @Size(max = 4000) String description,
            @DecimalMin("0.0") @DecimalMax("10.0") BigDecimal cvssScore,
            Severity severity,
            Boolean knownExploited,
            @Size(max = 150) String affectedProduct,
            @Size(max = 6) List<@NotBlank String> affectedTypes,
            @Size(max = 4000) String remediation,
            LocalDate publishedOn,
            Long version) {}

    // ---- risk, scans, dashboard ----------------------------------------------------------

    public record AssetRisk(AssetSummary asset, int score, List<Factor> factors, int openAlerts,
                            List<ExposureSummary> liveExposures) {}

    public record ScanRequest(UUID assetId) {}

    public record ScanSummary(UUID id, String reference, UUID assetId, String hostname, boolean simulated,
                              String startedByName, Instant startedAt, int assetsScanned, int newFindings, int seenAgain) {}

    public record Bucket(String label, long value) {}

    public record WeekPoint(String week, long opened, long remediated) {}

    public record Dashboard(
            Map<String, Long> openBySeverity, long open, long inRemediation, long overdue, long riskAccepted,
            long acceptancesExpiringSoon, long remediatedLast30Days, Double meanDaysToRemediate,
            List<WeekPoint> trend, List<AssetSummary> riskiestAssets, List<Bucket> topVulnerabilities,
            List<ScanSummary> recentScans) {}
}

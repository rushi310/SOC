package com.cybersoc.asset;

import com.cybersoc.asset.AssetEnums.AssetEventType;
import com.cybersoc.asset.AssetEnums.AssetSource;
import com.cybersoc.asset.AssetEnums.AssetStatus;
import com.cybersoc.asset.AssetEnums.AssetType;
import com.cybersoc.asset.AssetEnums.Criticality;
import com.cybersoc.asset.AssetEnums.DataClassification;
import com.cybersoc.asset.AssetEnums.DiscoveryOutcome;
import com.cybersoc.asset.AssetEnums.DiscoverySource;
import com.cybersoc.asset.AssetEnums.Environment;
import com.cybersoc.asset.AssetEnums.LinkOrigin;
import com.cybersoc.asset.AssetEnums.LinkTargetType;
import com.cybersoc.asset.AssetEnums.ReviewDecision;
import com.cybersoc.asset.AssetEnums.ReviewStatus;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Request and response contracts of /api/v1/assets. Entities never leave the service layer. */
public final class AssetDtos {

    private AssetDtos() {}

    public record AssetSummary(
            UUID id, String reference, String hostname, AssetType assetType, Criticality criticality,
            Environment environment, DataClassification dataClassification, String ipAddress, String operatingSystem,
            UUID ownerId, String ownerName, String ownerTeam, boolean internetFacing, List<String> tags,
            AssetStatus status, int riskScore, Instant lastSeenAt) {}

    public record Capabilities(boolean manage) {}

    public record AssetDetail(
            AssetSummary summary, String description, String businessUnit, String location, AssetSource source,
            Instant firstSeenAt, Instant retiredAt, Instant createdAt, Instant updatedAt, String createdByName,
            long version, Capabilities capabilities) {}

    /** Create (version absent) and full update (version required) share one contract. */
    public record AssetRequest(
            @NotBlank @Size(max = 253) String hostname,
            @NotNull AssetType assetType,
            @NotNull Criticality criticality,
            Environment environment,
            DataClassification dataClassification,
            @Size(max = 45) String ipAddress,
            @Size(max = 100) String operatingSystem,
            @Size(max = 4000) String description,
            @Size(max = 100) String businessUnit,
            @Size(max = 100) String location,
            UUID ownerId,
            @Size(max = 100) String ownerTeam,
            Boolean internetFacing,
            @Size(max = 20) List<@Size(max = 40) String> tags,
            Long version) {}

    public record VersionRequest(@NotNull Long version) {}

    public record AssetQuery(
            String text, List<AssetType> types, List<Criticality> criticalities, List<Environment> environments,
            List<DataClassification> classifications, AssetStatus status, UUID ownerId, Boolean internetFacing,
            String tag, String sort, int page, int size) {}

    public record Facets(Map<String, Long> byType, Map<String, Long> byCriticality, Map<String, Long> byEnvironment,
                         long active, long retired, long internetFacing, long unowned) {}

    // ---- relationships -------------------------------------------------------------

    public record AssetLink(
            UUID id, LinkTargetType type, UUID targetId, String reference, String title, String state, String severity,
            LinkOrigin origin, String note, String linkedByName, Instant linkedAt) {}

    /** A record that names the asset (by IP or host name) but is not linked yet. */
    public record Suggestion(
            LinkTargetType type, UUID targetId, String reference, String title, String state, String severity,
            String reason, Instant at) {}

    public record Relations(List<AssetLink> links, List<Suggestion> suggestions) {}

    public record LinkRequest(@NotNull LinkTargetType type, @NotBlank @Size(max = 20) String reference,
                              @Size(max = 500) String note) {}

    /** An asset related to an alert, incident or investigation, and how. */
    public record RelatedAsset(AssetSummary asset, String relation, UUID linkId) {}

    public record AssetEventView(UUID id, AssetEventType type, String actorName, Map<String, Object> details,
                                 Instant createdAt) {}

    // ---- discovery -----------------------------------------------------------------

    public record DiscoveryRequest(@NotNull DiscoverySource source, @NotBlank @Size(max = 100) String scope) {}

    public record DiscoveryRunSummary(
            UUID id, String reference, DiscoverySource source, String scope, boolean simulated, String startedByName,
            Instant startedAt, int found, int newCount, int matched, int pending) {}

    public record DiscoveryResultView(
            UUID id, String hostname, String ipAddress, AssetType assetType, String operatingSystem,
            DiscoveryOutcome outcome, ReviewStatus reviewStatus, UUID assetId, String assetReference) {}

    public record DiscoveryRunDetail(DiscoveryRunSummary summary, List<DiscoveryResultView> results, boolean canReview) {}

    public record ReviewRequest(
            @NotEmpty @Size(max = 100) List<@NotNull UUID> resultIds,
            @NotNull ReviewDecision decision,
            Criticality criticality,
            Environment environment) {}
}

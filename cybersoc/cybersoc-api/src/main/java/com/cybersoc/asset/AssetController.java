package com.cybersoc.asset;

import com.cybersoc.asset.AssetDtos.AssetDetail;
import com.cybersoc.asset.AssetDtos.AssetEventView;
import com.cybersoc.asset.AssetDtos.AssetQuery;
import com.cybersoc.asset.AssetDtos.AssetRequest;
import com.cybersoc.asset.AssetDtos.AssetSummary;
import com.cybersoc.asset.AssetDtos.DiscoveryRequest;
import com.cybersoc.asset.AssetDtos.DiscoveryRunDetail;
import com.cybersoc.asset.AssetDtos.DiscoveryRunSummary;
import com.cybersoc.asset.AssetDtos.Facets;
import com.cybersoc.asset.AssetDtos.LinkRequest;
import com.cybersoc.asset.AssetDtos.RelatedAsset;
import com.cybersoc.asset.AssetDtos.Relations;
import com.cybersoc.asset.AssetDtos.ReviewRequest;
import com.cybersoc.asset.AssetDtos.VersionRequest;
import com.cybersoc.asset.AssetEnums.AssetStatus;
import com.cybersoc.asset.AssetEnums.AssetType;
import com.cybersoc.asset.AssetEnums.Criticality;
import com.cybersoc.asset.AssetEnums.DataClassification;
import com.cybersoc.asset.AssetEnums.Environment;
import com.cybersoc.asset.AssetEnums.LinkTargetType;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Asset inventory, relationships and SIMULATED discovery. Rules live in the services; this class maps HTTP. */
@RestController
@RequestMapping("/api/v1")
@Validated
@Tag(name = "Assets")
public class AssetController {

    private static final String READ = "hasAuthority('" + Permissions.ASSETS_READ + "')";
    private static final String MANAGE = "hasAuthority('" + Permissions.ASSETS_MANAGE + "')";

    private final AssetService assets;
    private final AssetDiscoveryService discovery;

    public AssetController(AssetService assets, AssetDiscoveryService discovery) {
        this.assets = assets;
        this.discovery = discovery;
    }

    @GetMapping("/assets")
    @PreAuthorize(READ)
    @Operation(summary = "Search the inventory (text matches host name, reference, IP prefix, tag or owner team)")
    @SuppressWarnings("java:S107")
    public PageResponse<AssetSummary> search(
            @RequestParam(required = false) String q,
            @RequestParam(required = false) List<AssetType> type,
            @RequestParam(required = false) List<Criticality> criticality,
            @RequestParam(required = false) List<Environment> environment,
            @RequestParam(required = false) List<DataClassification> classification,
            @RequestParam(required = false, defaultValue = "ACTIVE") String status,
            @RequestParam(required = false) UUID ownerId,
            @RequestParam(required = false) Boolean internetFacing,
            @RequestParam(required = false) String tag,
            @RequestParam(required = false) String sort,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "25") @Min(1) @Max(100) int size) {
        AssetStatus parsedStatus = "ALL".equalsIgnoreCase(status) ? null : parseStatus(status);
        return assets.search(new AssetQuery(q, type, criticality, environment, classification, parsedStatus, ownerId,
                internetFacing, tag, sort, page, size));
    }

    @GetMapping("/assets/facets")
    @PreAuthorize(READ)
    @Operation(summary = "Inventory totals by type, criticality and environment")
    public Facets facets() {
        return assets.facets();
    }

    @PostMapping("/assets")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public AssetDetail create(@Valid @RequestBody AssetRequest request) {
        return assets.create(request);
    }

    @GetMapping("/assets/{id}")
    @PreAuthorize(READ)
    public AssetDetail detail(@PathVariable UUID id) {
        return assets.detail(id);
    }

    @PutMapping("/assets/{id}")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Replace the editable attributes (send the version you loaded)")
    public AssetDetail update(@PathVariable UUID id, @Valid @RequestBody AssetRequest request) {
        return assets.update(id, request);
    }

    @PostMapping("/assets/{id}/retire")
    @PreAuthorize(MANAGE)
    public AssetDetail retire(@PathVariable UUID id, @Valid @RequestBody VersionRequest request) {
        return assets.retire(id, request.version());
    }

    @PostMapping("/assets/{id}/reactivate")
    @PreAuthorize(MANAGE)
    public AssetDetail reactivate(@PathVariable UUID id, @Valid @RequestBody VersionRequest request) {
        return assets.reactivate(id, request.version());
    }

    @GetMapping("/assets/{id}/history")
    @PreAuthorize(READ)
    public List<AssetEventView> history(@PathVariable UUID id) {
        return assets.history(id);
    }

    @GetMapping("/assets/{id}/relations")
    @PreAuthorize(READ)
    @Operation(summary = "Linked alerts, incidents and investigations, and unlinked records that name the asset")
    public Relations relations(@PathVariable UUID id) {
        return assets.relations(id);
    }

    @PostMapping("/assets/{id}/links")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Link the asset to an alert, incident or investigation by its reference")
    public Relations link(@PathVariable UUID id, @Valid @RequestBody LinkRequest request) {
        return assets.link(id, request);
    }

    @DeleteMapping("/assets/{id}/links/{linkId}")
    @PreAuthorize(MANAGE)
    public Relations unlink(@PathVariable UUID id, @PathVariable UUID linkId) {
        return assets.unlink(id, linkId);
    }

    @GetMapping("/assets/related")
    @PreAuthorize(READ)
    @Operation(summary = "Assets related to one alert, incident or investigation (exactly one id)")
    public List<RelatedAsset> related(@RequestParam(required = false) UUID alertId,
                                      @RequestParam(required = false) UUID incidentId,
                                      @RequestParam(required = false) UUID investigationId) {
        if (Stream.of(alertId, incidentId, investigationId).filter(java.util.Objects::nonNull).count() != 1) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED",
                    "Give exactly one of alertId, incidentId or investigationId.");
        }
        if (alertId != null) {
            return assets.related(LinkTargetType.ALERT, alertId);
        }
        return incidentId != null ? assets.related(LinkTargetType.INCIDENT, incidentId)
                : assets.related(LinkTargetType.INVESTIGATION, investigationId);
    }

    // ---- discovery (SIMULATED) -----------------------------------------------------------

    @GetMapping("/asset-discovery/runs")
    @PreAuthorize(READ)
    public List<DiscoveryRunSummary> runs() {
        return discovery.runs();
    }

    @PostMapping("/asset-discovery/runs")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Run a SIMULATED discovery over a private range or cloud account (nothing is scanned)")
    public DiscoveryRunDetail start(@Valid @RequestBody DiscoveryRequest request) {
        return discovery.start(request);
    }

    @GetMapping("/asset-discovery/runs/{runId}")
    @PreAuthorize(READ)
    public DiscoveryRunDetail run(@PathVariable UUID runId) {
        return discovery.run(runId);
    }

    @PostMapping("/asset-discovery/runs/{runId}/review")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Accept (create assets) or ignore new hosts of a run")
    public DiscoveryRunDetail review(@PathVariable UUID runId, @Valid @RequestBody ReviewRequest request) {
        return discovery.review(runId, request);
    }

    private static AssetStatus parseStatus(String status) {
        try {
            return AssetStatus.valueOf(status.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED", "status must be ACTIVE, RETIRED or ALL.");
        }
    }
}

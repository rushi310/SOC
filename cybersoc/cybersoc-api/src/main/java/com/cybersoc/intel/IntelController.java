package com.cybersoc.intel;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.intel.IntelDtos.ActorDetail;
import com.cybersoc.intel.IntelDtos.ActorRequest;
import com.cybersoc.intel.IntelDtos.ActorSummary;
import com.cybersoc.intel.IntelDtos.AlertIndicator;
import com.cybersoc.intel.IntelDtos.CampaignDetail;
import com.cybersoc.intel.IntelDtos.CampaignRequest;
import com.cybersoc.intel.IntelDtos.CampaignSummary;
import com.cybersoc.intel.IntelDtos.CreateIndicatorRequest;
import com.cybersoc.intel.IntelDtos.EnrichmentResponse;
import com.cybersoc.intel.IntelDtos.EnrichmentRun;
import com.cybersoc.intel.IntelDtos.IndicatorAlert;
import com.cybersoc.intel.IntelDtos.IndicatorDetail;
import com.cybersoc.intel.IntelDtos.IndicatorInvestigation;
import com.cybersoc.intel.IntelDtos.IndicatorQuery;
import com.cybersoc.intel.IntelDtos.IndicatorReport;
import com.cybersoc.intel.IntelDtos.IndicatorSummary;
import com.cybersoc.intel.IntelDtos.LinkAlertsRequest;
import com.cybersoc.intel.IntelDtos.ProviderInfo;
import com.cybersoc.intel.IntelDtos.ReportDetail;
import com.cybersoc.intel.IntelDtos.ReportIndicatorsRequest;
import com.cybersoc.intel.IntelDtos.ReportQuery;
import com.cybersoc.intel.IntelDtos.ReportRequest;
import com.cybersoc.intel.IntelDtos.ReportSummary;
import com.cybersoc.intel.IntelDtos.ScoreRequest;
import com.cybersoc.intel.IntelDtos.StatusRequest;
import com.cybersoc.intel.IntelDtos.UpdateIndicatorRequest;
import com.cybersoc.intel.IntelEnums.IndicatorStatus;
import com.cybersoc.intel.IntelEnums.IntelVerdict;
import com.cybersoc.intel.IntelEnums.ReportStatus;
import com.cybersoc.intel.IntelEnums.Tlp;
import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Threat intelligence: indicators, enrichment, actors, campaigns and reports. Rules live in the services. */
@RestController
@RequestMapping("/api/v1/intel")
@Tag(name = "Threat Intelligence")
public class IntelController {

    private static final String READ = "hasAuthority('" + Permissions.INTEL_READ + "')";
    private static final String MANAGE = "hasAuthority('" + Permissions.INTEL_MANAGE + "')";

    public record VersionRequest(@NotNull Long version) {}

    private final IndicatorService indicators;
    private final AdversaryService adversaries;
    private final IntelReportService reports;

    public IntelController(IndicatorService indicators, AdversaryService adversaries, IntelReportService reports) {
        this.indicators = indicators;
        this.adversaries = adversaries;
        this.reports = reports;
    }

    // ---- indicators ----------------------------------------------------------------

    @GetMapping("/indicators")
    @PreAuthorize(READ)
    @Operation(summary = "Search indicators (server-side filtering, sorting and paging)")
    public PageResponse<IndicatorSummary> searchIndicators(
            @RequestParam(required = false) @Size(max = 200) String q,
            @RequestParam(required = false) List<ObservableType> type,
            @RequestParam(required = false) List<IndicatorStatus> status,
            @RequestParam(required = false) List<IntelVerdict> verdict,
            @RequestParam(required = false) List<Tlp> tlp,
            @RequestParam(required = false) UUID actorId,
            @RequestParam(required = false) UUID campaignId,
            @RequestParam(required = false) @Size(max = 40) String sort,
            @RequestParam(defaultValue = "0") @Min(0) @Max(100_000) int page,
            @RequestParam(defaultValue = "25") @Min(1) @Max(100) int size) {
        return indicators.search(new IndicatorQuery(q, type, status, verdict, tlp, actorId, campaignId, sort, page, size));
    }

    @PostMapping("/indicators")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Create an indicator; the value is validated, refanged and normalised (409 if it exists)")
    public IndicatorDetail createIndicator(@Valid @RequestBody CreateIndicatorRequest request) {
        return indicators.create(request);
    }

    @GetMapping("/indicators/lookup")
    @PreAuthorize(READ)
    @Operation(summary = "Find the indicator for a value (defanged values are accepted); 404 if none")
    public IndicatorDetail lookup(@RequestParam ObservableType type, @RequestParam @Size(max = 2048) String value) {
        return indicators.lookup(type, value);
    }

    @GetMapping("/indicators/{id}")
    @PreAuthorize(READ)
    public IndicatorDetail indicator(@PathVariable UUID id) {
        return indicators.detail(id);
    }

    @PatchMapping("/indicators/{id}")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Replace TLP, description, tags, attribution and expiry")
    public IndicatorDetail updateIndicator(@PathVariable UUID id, @Valid @RequestBody UpdateIndicatorRequest request) {
        return indicators.update(id, request);
    }

    @PostMapping("/indicators/{id}/score")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Pin an analyst score, or go back to the enrichment score")
    public IndicatorDetail score(@PathVariable UUID id, @Valid @RequestBody ScoreRequest request) {
        return indicators.score(id, request);
    }

    @PostMapping("/indicators/{id}/status")
    @PreAuthorize(MANAGE)
    public IndicatorDetail status(@PathVariable UUID id, @Valid @RequestBody StatusRequest request) {
        return indicators.changeStatus(id, request);
    }

    @PostMapping("/indicators/{id}/enrich")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Run enrichment now (all providers are SIMULATED until external integrations exist)")
    public EnrichmentRun enrich(@PathVariable UUID id) {
        return indicators.enrich(id);
    }

    @GetMapping("/indicators/{id}/enrichments")
    @PreAuthorize(READ)
    public List<EnrichmentResponse> enrichments(@PathVariable UUID id) {
        return indicators.enrichments(id);
    }

    @GetMapping("/indicators/{id}/alerts")
    @PreAuthorize(READ)
    @Operation(summary = "Linked alerts, plus alerts whose source or destination IP matches an IP indicator")
    public List<IndicatorAlert> indicatorAlerts(@PathVariable UUID id) {
        return indicators.alerts(id);
    }

    @PostMapping("/indicators/{id}/alerts")
    @PreAuthorize(MANAGE)
    public List<IndicatorAlert> linkAlerts(@PathVariable UUID id, @Valid @RequestBody LinkAlertsRequest request) {
        return indicators.linkAlerts(id, request.alertIds());
    }

    @DeleteMapping("/indicators/{id}/alerts/{alertId}")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unlinkAlert(@PathVariable UUID id, @PathVariable UUID alertId) {
        indicators.unlinkAlert(id, alertId);
    }

    @GetMapping("/indicators/{id}/investigations")
    @PreAuthorize(READ)
    public List<IndicatorInvestigation> indicatorInvestigations(@PathVariable UUID id) {
        return indicators.investigations(id);
    }

    @GetMapping("/indicators/{id}/reports")
    @PreAuthorize(READ)
    public List<IndicatorReport> indicatorReports(@PathVariable UUID id) {
        return indicators.reports(id);
    }

    @GetMapping("/alerts/{alertId}/indicators")
    @PreAuthorize(READ)
    @Operation(summary = "Indicators relevant to an alert (linked, or matching its source/destination IP)")
    public List<AlertIndicator> alertIndicators(@PathVariable UUID alertId) {
        return indicators.forAlert(alertId);
    }

    @GetMapping("/providers")
    @PreAuthorize(READ)
    @Operation(summary = "Enrichment providers and whether they are simulated")
    public List<ProviderInfo> providers() {
        return indicators.providers();
    }

    // ---- actors and campaigns ------------------------------------------------------

    @GetMapping("/actors")
    @PreAuthorize(READ)
    public List<ActorSummary> actors(@RequestParam(required = false) @Size(max = 100) String q) {
        return adversaries.actors(q);
    }

    @PostMapping("/actors")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public ActorDetail createActor(@Valid @RequestBody ActorRequest request) {
        return adversaries.createActor(request);
    }

    @GetMapping("/actors/{id}")
    @PreAuthorize(READ)
    public ActorDetail actor(@PathVariable UUID id) {
        return adversaries.actor(id);
    }

    @PatchMapping("/actors/{id}")
    @PreAuthorize(MANAGE)
    public ActorDetail updateActor(@PathVariable UUID id, @Valid @RequestBody ActorRequest request) {
        return adversaries.updateActor(id, request);
    }

    @GetMapping("/campaigns")
    @PreAuthorize(READ)
    public List<CampaignSummary> campaigns(@RequestParam(required = false) @Size(max = 100) String q,
                                           @RequestParam(required = false) UUID actorId) {
        return adversaries.campaigns(q, actorId);
    }

    @PostMapping("/campaigns")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public CampaignDetail createCampaign(@Valid @RequestBody CampaignRequest request) {
        return adversaries.createCampaign(request);
    }

    @GetMapping("/campaigns/{id}")
    @PreAuthorize(READ)
    public CampaignDetail campaign(@PathVariable UUID id) {
        return adversaries.campaign(id);
    }

    @PatchMapping("/campaigns/{id}")
    @PreAuthorize(MANAGE)
    public CampaignDetail updateCampaign(@PathVariable UUID id, @Valid @RequestBody CampaignRequest request) {
        return adversaries.updateCampaign(id, request);
    }

    // ---- reports -------------------------------------------------------------------

    @GetMapping("/reports")
    @PreAuthorize(READ)
    @Operation(summary = "Search reports (drafts only for people with intel.manage)")
    public PageResponse<ReportSummary> searchReports(
            @RequestParam(required = false) @Size(max = 100) String q,
            @RequestParam(required = false) List<ReportStatus> status,
            @RequestParam(defaultValue = "0") @Min(0) @Max(100_000) int page,
            @RequestParam(defaultValue = "25") @Min(1) @Max(100) int size) {
        return reports.search(new ReportQuery(q, status, page, size));
    }

    @PostMapping("/reports")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    public ReportDetail createReport(@Valid @RequestBody ReportRequest request) {
        return reports.create(request);
    }

    @GetMapping("/reports/{id}")
    @PreAuthorize(READ)
    public ReportDetail report(@PathVariable UUID id) {
        return reports.detail(id);
    }

    @PatchMapping("/reports/{id}")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Edit a draft (published reports are final)")
    public ReportDetail updateReport(@PathVariable UUID id, @Valid @RequestBody ReportRequest request) {
        return reports.update(id, request);
    }

    @PostMapping("/reports/{id}/publish")
    @PreAuthorize(MANAGE)
    public ReportDetail publish(@PathVariable UUID id, @Valid @RequestBody VersionRequest request) {
        return reports.publish(id, request.version());
    }

    @GetMapping("/reports/{id}/indicators")
    @PreAuthorize(READ)
    public List<IndicatorSummary> reportIndicators(@PathVariable UUID id) {
        return reports.indicators(id);
    }

    @PostMapping("/reports/{id}/indicators")
    @PreAuthorize(MANAGE)
    public List<IndicatorSummary> addReportIndicators(@PathVariable UUID id,
                                                      @Valid @RequestBody ReportIndicatorsRequest request) {
        return reports.addIndicators(id, request.indicatorIds());
    }

    @DeleteMapping("/reports/{id}/indicators/{indicatorId}")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void removeReportIndicator(@PathVariable UUID id, @PathVariable UUID indicatorId) {
        reports.removeIndicator(id, indicatorId);
    }
}

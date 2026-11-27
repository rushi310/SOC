package com.cybersoc.intel;

import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.intel.IntelDtos.Capabilities;
import com.cybersoc.intel.IntelDtos.IndicatorSummary;
import com.cybersoc.intel.IntelDtos.ReportDetail;
import com.cybersoc.intel.IntelDtos.ReportQuery;
import com.cybersoc.intel.IntelDtos.ReportRequest;
import com.cybersoc.intel.IntelDtos.ReportSummary;
import com.cybersoc.intel.IntelEnums.ReportStatus;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Intelligence reports. Drafts are visible only to people who can write reports (intel.manage); readers see
 * published reports. A published report never changes (content and indicator list are both frozen).
 */
@Service
public class IntelReportService {

    private final IntelReportRepository reports;
    private final ThreatActorRepository actors;
    private final CampaignRepository campaigns;
    private final IntelLinkRepository links;
    private final IntelQueryRepository queries;
    private final IntelAudit audit;
    private final CurrentUserProvider currentUser;
    private final Clock clock;

    public IntelReportService(IntelReportRepository reports, ThreatActorRepository actors, CampaignRepository campaigns,
                              IntelLinkRepository links, IntelQueryRepository queries, IntelAudit audit,
                              CurrentUserProvider currentUser, Clock clock) {
        this.reports = reports;
        this.actors = actors;
        this.campaigns = campaigns;
        this.links = links;
        this.queries = queries;
        this.audit = audit;
        this.currentUser = currentUser;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public PageResponse<ReportSummary> search(ReportQuery query) {
        return queries.searchReports(currentUser.require().tenantId(), query, canWrite());
    }

    @Transactional(readOnly = true)
    public ReportDetail detail(UUID reportId) {
        IntelQueryRepository.ReportRow row = queries.report(currentUser.require().tenantId(), reportId)
                .filter(r -> canWrite() || r.summary().status() == ReportStatus.PUBLISHED)
                .orElseThrow(() -> new ResourceNotFoundException("Report", reportId));
        ReportSummary s = row.summary();
        return new ReportDetail(s.id(), s.reference(), s.title(), s.tlp(), s.status(), s.actorName(), s.campaignName(),
                s.authorName(), s.indicatorCount(), s.publishedAt(), s.updatedAt(), row.reportSummary(), row.body(),
                row.actorId(), row.campaignId(), row.createdAt(), row.version(), new Capabilities(canWrite()));
    }

    @Transactional(readOnly = true)
    public List<IndicatorSummary> indicators(UUID reportId) {
        UUID tenantId = currentUser.require().tenantId();
        detail(reportId); // visibility check (drafts)
        return queries.indicatorsOfReport(tenantId, reportId);
    }

    @Transactional
    public ReportDetail create(ReportRequest request) {
        CurrentUser user = currentUser.require();
        IntelReport report = new IntelReport(user.tenantId(), user.userId(), clock.instant());
        edit(user, report, request);
        reports.saveAndFlush(report);
        audit.record(user, "INTEL_REPORT_CREATED", IntelAudit.REPORT, report.getId(), "title", report.getTitle());
        return detail(report.getId());
    }

    @Transactional
    public ReportDetail update(UUID reportId, ReportRequest request) {
        CurrentUser user = currentUser.require();
        IntelReport report = load(user.tenantId(), reportId);
        Conflicts.requireVersion(report.getVersion(), request.version());
        edit(user, report, request);
        reports.flush();
        audit.record(user, "INTEL_REPORT_UPDATED", IntelAudit.REPORT, reportId, "title", report.getTitle());
        return detail(reportId);
    }

    @Transactional
    public ReportDetail publish(UUID reportId, Long version) {
        CurrentUser user = currentUser.require();
        IntelReport report = load(user.tenantId(), reportId);
        Conflicts.requireVersion(report.getVersion(), version);
        report.publish(clock.instant());
        reports.flush();
        audit.record(user, "INTEL_REPORT_PUBLISHED", IntelAudit.REPORT, reportId, "title", report.getTitle());
        return detail(reportId);
    }

    @Transactional
    public List<IndicatorSummary> addIndicators(UUID reportId, List<UUID> indicatorIds) {
        CurrentUser user = currentUser.require();
        IntelReport report = load(user.tenantId(), reportId);
        report.requireDraft("change the indicators of");
        Set<UUID> requested = new LinkedHashSet<>(indicatorIds);
        Map<UUID, String> values = queries.indicatorValues(user.tenantId(), requested);
        for (UUID id : requested) {
            if (!values.containsKey(id)) {
                throw new ResourceNotFoundException("Indicator", id);
            }
        }
        List<String> added = new ArrayList<>();
        for (UUID id : requested) {
            if (links.addToReport(user.tenantId(), reportId, id)) {
                added.add(values.get(id));
            }
        }
        if (!added.isEmpty()) {
            audit.record(user, "INTEL_REPORT_INDICATORS_ADDED", IntelAudit.REPORT, reportId, "indicators", added);
        }
        return queries.indicatorsOfReport(user.tenantId(), reportId);
    }

    @Transactional
    public void removeIndicator(UUID reportId, UUID indicatorId) {
        CurrentUser user = currentUser.require();
        IntelReport report = load(user.tenantId(), reportId);
        report.requireDraft("change the indicators of");
        if (!links.removeFromReport(user.tenantId(), reportId, indicatorId)) {
            throw new ResourceNotFoundException("Report indicator", indicatorId);
        }
        audit.record(user, "INTEL_REPORT_INDICATOR_REMOVED", IntelAudit.REPORT, reportId, "indicatorId", indicatorId);
    }

    private void edit(CurrentUser user, IntelReport report, ReportRequest r) {
        if (r.actorId() != null && actors.findByIdAndTenantId(r.actorId(), user.tenantId()).isEmpty()) {
            throw new ResourceNotFoundException("Threat actor", r.actorId());
        }
        if (r.campaignId() != null && campaigns.findByIdAndTenantId(r.campaignId(), user.tenantId()).isEmpty()) {
            throw new ResourceNotFoundException("Campaign", r.campaignId());
        }
        report.edit(r.title().trim(), blankToNull(r.summary()), blankToNull(r.body()), r.tlp(), r.actorId(),
                r.campaignId(), clock.instant());
    }

    private IntelReport load(UUID tenantId, UUID reportId) {
        return reports.findByIdAndTenantId(reportId, tenantId)
                .orElseThrow(() -> new ResourceNotFoundException("Report", reportId));
    }

    private boolean canWrite() {
        return currentUser.hasPermission(Permissions.INTEL_MANAGE);
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }
}

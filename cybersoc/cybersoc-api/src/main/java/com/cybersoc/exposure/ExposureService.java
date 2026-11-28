package com.cybersoc.exposure;

import com.cybersoc.asset.AssetDtos.AssetSummary;
import com.cybersoc.asset.AssetEnums.AssetStatus;
import com.cybersoc.asset.AssetService;
import com.cybersoc.asset.AssetService.AssetChangedEvent;
import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.exposure.ExposureDtos.AcceptRequest;
import com.cybersoc.exposure.ExposureDtos.AssetRisk;
import com.cybersoc.exposure.ExposureDtos.AssignRequest;
import com.cybersoc.exposure.ExposureDtos.CommentRequest;
import com.cybersoc.exposure.ExposureDtos.CreateExposureRequest;
import com.cybersoc.exposure.ExposureDtos.Dashboard;
import com.cybersoc.exposure.ExposureDtos.ExposureDetail;
import com.cybersoc.exposure.ExposureDtos.ExposureEventView;
import com.cybersoc.exposure.ExposureDtos.ExposureQuery;
import com.cybersoc.exposure.ExposureDtos.ExposureSummary;
import com.cybersoc.exposure.ExposureDtos.NoteRequest;
import com.cybersoc.exposure.ExposureDtos.ScanRequest;
import com.cybersoc.exposure.ExposureDtos.ScanSummary;
import com.cybersoc.exposure.ExposureDtos.StartRequest;
import com.cybersoc.exposure.ExposureDtos.VulnerabilityRequest;
import com.cybersoc.exposure.ExposureDtos.VulnerabilityView;
import com.cybersoc.exposure.ExposureEnums.ExposureEventType;
import com.cybersoc.exposure.ExposureEnums.ExposureKind;
import com.cybersoc.exposure.ExposureEnums.ExposureStatus;
import com.cybersoc.exposure.ExposureQueryRepository.CatalogEntry;
import com.cybersoc.exposure.ExposureQueryRepository.LatestFinding;
import com.cybersoc.exposure.ExposureQueryRepository.NewFinding;
import com.cybersoc.exposure.ExposureQueryRepository.RiskInput;
import com.cybersoc.exposure.ExposureQueryRepository.ScanTarget;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import com.cybersoc.user.UserDirectoryService;
import jakarta.persistence.EntityManager;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Vulnerability and exposure management: the catalogue, exposures with their remediation workflow, SIMULATED scans,
 * risk scoring of exposures and assets ({@link RiskScoring}), and the dashboard. Every lookup is tenant-scoped; every
 * change writes history and audit rows in the same transaction and rescores the asset.
 */
@Service
public class ExposureService {

    private static final Logger log = LoggerFactory.getLogger(ExposureService.class);
    static final String AUDIT_TARGET = "exposure";
    private static final int SCAN_LIMIT = 5000;

    private final ExposureRepository exposures;
    private final VulnerabilityRepository vulnerabilities;
    private final ExposureQueryRepository queries;
    private final AssetService assets;
    private final UserDirectoryService directory;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final EntityManager entityManager;
    private final TransactionTemplate transactions;
    private final Clock clock;

    @SuppressWarnings("java:S107")
    public ExposureService(ExposureRepository exposures, VulnerabilityRepository vulnerabilities,
                           ExposureQueryRepository queries, AssetService assets, UserDirectoryService directory,
                           AuditService audit, CurrentUserProvider currentUser, EntityManager entityManager,
                           PlatformTransactionManager transactionManager, Clock clock) {
        this.exposures = exposures;
        this.vulnerabilities = vulnerabilities;
        this.queries = queries;
        this.assets = assets;
        this.directory = directory;
        this.audit = audit;
        this.currentUser = currentUser;
        this.entityManager = entityManager;
        this.transactions = new TransactionTemplate(transactionManager);
        this.transactions.setPropagationBehavior(TransactionTemplate.PROPAGATION_REQUIRES_NEW);
        this.clock = clock;
    }

    // ---- exposures -----------------------------------------------------------------------

    @Transactional(readOnly = true)
    public PageResponse<ExposureSummary> search(ExposureQuery query) {
        CurrentUser user = currentUser.require();
        return queries.search(user.tenantId(), user.userId(), query, clock.instant());
    }

    @Transactional(readOnly = true)
    public ExposureDetail detail(UUID id) {
        UUID tenantId = currentUser.require().tenantId();
        ExposureQueryRepository.DetailRow row = queries.detail(tenantId, id, clock.instant())
                .orElseThrow(() -> new ResourceNotFoundException("Exposure", id));
        VulnerabilityView vulnerability = row.summary().vulnerabilityId() == null ? null
                : queries.vulnerability(tenantId, row.summary().vulnerabilityId()).orElse(null);
        return new ExposureDetail(row.summary(), row.details(),
                ExposureEnums.ExposureSource.valueOf(row.source()), row.factors(), row.resolutionNote(), row.resolvedAt(),
                row.acceptedByName(), row.acceptanceReason(), row.createdByName(), row.createdAt(), row.updatedAt(),
                row.version(), vulnerability,
                Exposure.allowedActions(row.summary().status(), currentUser.hasPermission(Permissions.EXPOSURES_MANAGE)));
    }

    @Transactional(readOnly = true)
    public List<ExposureEventView> history(UUID id) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, id);
        return queries.events(tenantId, id);
    }

    @Transactional
    public ExposureDetail create(CreateExposureRequest r) {
        CurrentUser user = currentUser.require();
        if (!queries.assetIsActive(user.tenantId(), r.assetId())) {
            throw new BusinessException(HttpStatus.UNPROCESSABLE_ENTITY, "INVALID_ASSET",
                    "The asset must be an active asset of your organisation.");
        }
        Vulnerability vulnerability = null;
        if (r.kind() == ExposureKind.VULNERABILITY) {
            if (r.vulnerabilityId() == null) {
                throw invalid("A vulnerability exposure names a catalogue entry.");
            }
            vulnerability = vulnerabilities.findByIdAndTenantId(r.vulnerabilityId(), user.tenantId())
                    .orElseThrow(() -> new ResourceNotFoundException("Vulnerability", r.vulnerabilityId()));
        } else if (r.vulnerabilityId() != null) {
            throw invalid("Only vulnerability exposures name a catalogue entry.");
        }
        String title = vulnerability != null ? vulnerability.getTitle() : trim(r.title());
        Severity severity = vulnerability != null ? vulnerability.getSeverity() : r.severity();
        if (title == null || severity == null) {
            throw invalid("Misconfigurations and exposed services need a title and a severity.");
        }
        if (r.kind() == ExposureKind.EXPOSED_SERVICE && r.port() == null) {
            throw invalid("An exposed service needs its port.");
        }
        Exposure exposure;
        try {
            exposure = exposures.saveAndFlush(new Exposure(user.tenantId(), r.assetId(),
                    vulnerability == null ? null : vulnerability.getId(), r.kind(), title, trim(r.details()), severity,
                    r.port(), user.userId(), clock.instant()));
        } catch (DataIntegrityViolationException e) {
            throw duplicate();
        }
        entityManager.refresh(exposure);
        queries.event(user.tenantId(), exposure.getId(), ExposureEventType.CREATED, user.userId(), null, "OPEN", null,
                clock.instant());
        record(user, "EXPOSURE_CREATED", exposure, Map.of("severity", severity.name(), "kind", r.kind().name()));
        rescore(user.tenantId(), Set.of(r.assetId()));
        return detail(exposure.getId());
    }

    @Transactional
    public ExposureDetail startRemediation(UUID id, StartRequest r) {
        return change(id, e -> {
            CurrentUser user = currentUser.require();
            UUID assignee = r.assigneeId();
            if (assignee != null) {
                directory.requireEligible(user.tenantId(), assignee, Permissions.EXPOSURES_MANAGE);
            }
            e.startRemediation(r.version(), clock.instant());
            if (assignee != null && !assignee.equals(e.getAssigneeId())) {
                e.assign(e.getVersion(), assignee, clock.instant());
                queries.event(user.tenantId(), id, ExposureEventType.ASSIGNED, user.userId(), null, assignee.toString(), null,
                        clock.instant());
            }
        }, null, "EXPOSURE_STATUS_CHANGED");
    }

    @Transactional
    public ExposureDetail remediate(UUID id, NoteRequest r) {
        return change(id, e -> e.remediate(r.version(), r.note().trim(), clock.instant()), r.note().trim(),
                "EXPOSURE_STATUS_CHANGED");
    }

    @Transactional
    public ExposureDetail markFalsePositive(UUID id, NoteRequest r) {
        return change(id, e -> e.markFalsePositive(r.version(), r.note().trim(), clock.instant()), r.note().trim(),
                "EXPOSURE_STATUS_CHANGED");
    }

    @Transactional
    public ExposureDetail acceptRisk(UUID id, AcceptRequest r) {
        UUID userId = currentUser.require().userId();
        return change(id, e -> e.acceptRisk(r.version(), r.reason().trim(), r.until(), userId, clock.instant()),
                r.reason().trim() + " (until " + r.until() + ")", "EXPOSURE_RISK_ACCEPTED");
    }

    @Transactional
    public ExposureDetail reopen(UUID id, NoteRequest r) {
        try {
            ExposureDetail detail = change(id, e -> e.reopen(r.version(), clock.instant()), r.note().trim(),
                    "EXPOSURE_STATUS_CHANGED");
            exposures.flush();
            return detail;
        } catch (DataIntegrityViolationException e) {
            throw duplicate();
        }
    }

    @Transactional
    public ExposureDetail assign(UUID id, AssignRequest r) {
        CurrentUser user = currentUser.require();
        Exposure exposure = load(user.tenantId(), id);
        if (r.assigneeId() != null) {
            directory.requireEligible(user.tenantId(), r.assigneeId(), Permissions.EXPOSURES_MANAGE);
        }
        UUID before = exposure.getAssigneeId();
        exposure.assign(r.version(), r.assigneeId(), clock.instant());
        exposures.flush();
        if (!Objects.equals(before, r.assigneeId())) {
            queries.event(user.tenantId(), id, r.assigneeId() == null ? ExposureEventType.UNASSIGNED : ExposureEventType.ASSIGNED,
                    user.userId(), before == null ? null : before.toString(),
                    r.assigneeId() == null ? null : r.assigneeId().toString(), null, clock.instant());
            Map<String, Object> details = new HashMap<>();
            details.put("assigneeId", r.assigneeId() == null ? "" : r.assigneeId().toString());
            record(user, "EXPOSURE_ASSIGNED", exposure, details);
        }
        return detail(id);
    }

    @Transactional
    public List<ExposureEventView> comment(UUID id, CommentRequest r) {
        CurrentUser user = currentUser.require();
        load(user.tenantId(), id);
        queries.event(user.tenantId(), id, ExposureEventType.COMMENT, user.userId(), null, null, r.text().trim(),
                clock.instant());
        return queries.events(user.tenantId(), id);
    }

    private ExposureDetail change(UUID id, Consumer<Exposure> transition, String note, String auditAction) {
        CurrentUser user = currentUser.require();
        Exposure exposure = load(user.tenantId(), id);
        ExposureStatus before = exposure.getStatus();
        transition.accept(exposure);
        exposures.flush();
        queries.event(user.tenantId(), id, ExposureEventType.STATUS_CHANGED, user.userId(), before.name(),
                exposure.getStatus().name(), note, clock.instant());
        Map<String, Object> details = new HashMap<>();
        details.put("from", before.name());
        details.put("to", exposure.getStatus().name());
        record(user, auditAction, exposure, details);
        rescore(user.tenantId(), Set.of(exposure.getAssetId()));
        return detail(id);
    }

    // ---- risk ----------------------------------------------------------------------------

    @Transactional(readOnly = true)
    public AssetRisk assetRisk(UUID assetId) {
        UUID tenantId = currentUser.require().tenantId();
        AssetSummary asset = assets.summaries(tenantId, List.of(assetId)).stream().findFirst()
                .orElseThrow(() -> new ResourceNotFoundException("Asset", assetId));
        List<ExposureSummary> live = queries.liveForAsset(tenantId, assetId, clock.instant());
        int openAlerts = assets.openAlertCounts(tenantId, List.of(assetId)).getOrDefault(assetId, 0);
        RiskScoring.Score score = asset.status() == AssetStatus.RETIRED
                ? new RiskScoring.Score(0, List.of(new RiskScoring.Factor("Retired asset", "0")))
                : RiskScoring.asset(live.stream().filter(e -> e.status() != ExposureStatus.RISK_ACCEPTED)
                        .map(ExposureSummary::riskScore).toList(), openAlerts);
        return new AssetRisk(asset, score.value(), score.factors(), openAlerts, live);
    }

    /** Assets changed (criticality, exposure, links ...): rescore them in the same transaction. */
    @EventListener
    public void onAssetChanged(AssetChangedEvent event) {
        rescore(event.tenantId(), event.assetIds());
    }

    /** Recomputes the risk of the live exposures of these assets and of the assets themselves. */
    public void rescore(UUID tenantId, Collection<UUID> assetIds) {
        List<UUID> ids = new ArrayList<>(new LinkedHashSet<>(assetIds));
        for (int from = 0; from < ids.size(); from += 500) {
            List<UUID> chunk = ids.subList(from, Math.min(ids.size(), from + 500));
            Map<UUID, AssetSummary> summaries = new HashMap<>();
            assets.summaries(tenantId, chunk).forEach(s -> summaries.put(s.id(), s));
            Map<UUID, RiskScoring.Score> exposureScores = new LinkedHashMap<>();
            Map<UUID, List<Integer>> live = new HashMap<>();
            Instant now = clock.instant();
            for (RiskInput input : queries.riskInputs(tenantId, chunk)) {
                AssetSummary asset = summaries.get(input.assetId());
                if (asset == null) {
                    continue;
                }
                RiskScoring.Score score = RiskScoring.exposure(input.severity(), input.cvss(), input.knownExploited(),
                        asset.internetFacing(), asset.criticality(), asset.dataClassification());
                exposureScores.put(input.id(), score);
                boolean accepted = input.status() == ExposureStatus.RISK_ACCEPTED
                        && input.acceptedUntil() != null && input.acceptedUntil().isAfter(now);
                if (!accepted) {
                    live.computeIfAbsent(input.assetId(), k -> new ArrayList<>()).add(score.value());
                }
            }
            Map<UUID, Integer> alerts = assets.openAlertCounts(tenantId, chunk);
            Map<UUID, Integer> assetScores = new LinkedHashMap<>();
            for (AssetSummary asset : summaries.values()) {
                assetScores.put(asset.id(), asset.status() == AssetStatus.RETIRED ? 0
                        : RiskScoring.asset(live.getOrDefault(asset.id(), List.of()), alerts.getOrDefault(asset.id(), 0)).value());
            }
            queries.updateRisk(exposureScores);
            assets.storeRiskScores(tenantId, assetScores);
        }
    }

    /** Rescores every asset of every tenant (maintenance job; each tenant in its own transaction). */
    public int rescoreAll() {
        List<UUID> tenants = transactions.execute(status -> queries.tenantsWithAssets());
        int count = 0;
        for (UUID tenantId : tenants == null ? List.<UUID>of() : tenants) {
            try {
                Integer n = transactions.execute(status -> {
                    List<UUID> ids = queries.assetIds(tenantId);
                    rescore(tenantId, ids);
                    return ids.size();
                });
                count += n == null ? 0 : n;
            } catch (RuntimeException e) {
                log.warn("Risk rescoring failed for tenant {}: {}", tenantId, e.getMessage());
            }
        }
        return count;
    }

    /** Reopens risk acceptances whose date has passed (maintenance job; tests call it directly). */
    public int expireAcceptances() {
        Instant now = clock.instant();
        List<UUID> due = transactions.execute(status -> exposures
                .findByStatusAndAcceptedUntilLessThanEqual(ExposureStatus.RISK_ACCEPTED, now).stream()
                .map(Exposure::getId).toList());
        int expired = 0;
        for (UUID id : due == null ? List.<UUID>of() : due) {
            Boolean done = transactions.execute(status -> {
                Exposure exposure = exposures.findById(id).orElseThrow();
                if (!exposure.expireAcceptance(clock.instant())) {
                    return false;
                }
                exposures.flush();
                queries.event(exposure.getTenantId(), id, ExposureEventType.ACCEPTANCE_EXPIRED, null, "RISK_ACCEPTED", "OPEN",
                        "The risk acceptance ended", clock.instant());
                audit.record(new AuditEvent(exposure.getTenantId(), null, null, "EXPOSURE_ACCEPTANCE_EXPIRED",
                        AuditLog.Outcome.SUCCESS, AUDIT_TARGET, id.toString(), ClientInfo.unknown(),
                        Map.of("reference", exposure.getReference())));
                rescore(exposure.getTenantId(), Set.of(exposure.getAssetId()));
                return true;
            });
            expired += Boolean.TRUE.equals(done) ? 1 : 0;
        }
        return expired;
    }

    // ---- scans (SIMULATED) ---------------------------------------------------------------

    @Transactional
    public ScanSummary scan(ScanRequest request) {
        CurrentUser user = currentUser.require();
        UUID assetId = request == null ? null : request.assetId();
        if (assetId != null && !queries.assetIsActive(user.tenantId(), assetId)) {
            throw new ResourceNotFoundException("Asset", assetId);
        }
        Instant now = clock.instant();
        List<ScanTarget> targets = queries.scanTargets(user.tenantId(), assetId, SCAN_LIMIT);
        List<CatalogEntry> catalog = queries.catalog(user.tenantId());
        Map<String, LatestFinding> latest = queries.latestFindings(user.tenantId());
        List<NewFinding> found = new ArrayList<>();
        List<UUID> seen = new ArrayList<>();
        Set<UUID> touched = new LinkedHashSet<>();
        for (ScanTarget target : targets) {
            for (CatalogEntry v : catalog) {
                if (!SimulatedScanner.finds(target.hostname(), target.assetType(), v.externalId(), v.affectedTypes())) {
                    continue;
                }
                LatestFinding previous = latest.get(target.id() + "|" + v.id());
                if (previous == null) {
                    found.add(new NewFinding(target.id(), v));
                    touched.add(target.id());
                } else if (!previous.status().closed()) {
                    seen.add(previous.id());
                    touched.add(target.id());
                } // remediated or false positive: the simulated fix holds, nothing is reported
            }
        }
        queries.insertFindings(user.tenantId(), found, user.userId(), now);
        queries.markSeen(seen, now);
        UUID scanId = queries.insertScan(user.tenantId(), assetId, user.userId(), now, targets.size(), found.size(), seen.size());
        rescore(user.tenantId(), touched);
        ScanSummary summary = queries.scans(user.tenantId(), scanId, 1).get(0);
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), "EXPOSURE_SCAN_RUN", AuditLog.Outcome.SUCCESS,
                "exposure_scan", scanId.toString(), ClientInfo.current(), Map.of("reference", summary.reference(),
                "assets", targets.size(), "new", found.size(), "seenAgain", seen.size(), "simulated", true)));
        return summary;
    }

    @Transactional(readOnly = true)
    public List<ScanSummary> scans() {
        return queries.scans(currentUser.require().tenantId(), null, 50);
    }

    // ---- dashboard -----------------------------------------------------------------------

    @Transactional(readOnly = true)
    public Dashboard dashboard() {
        UUID tenantId = currentUser.require().tenantId();
        Instant now = clock.instant();
        Map<String, Object> t = queries.totals(tenantId, now);
        List<UUID> riskiest = queries.riskiestAssets(tenantId, 8);
        Map<UUID, AssetSummary> byId = new HashMap<>();
        assets.summaries(tenantId, riskiest).forEach(s -> byId.put(s.id(), s));
        Object mttr = t.get("mttr_days");
        return new Dashboard(queries.openBySeverity(tenantId), number(t, "open"), number(t, "in_remediation"),
                number(t, "overdue"), number(t, "accepted"), number(t, "expiring"), number(t, "remediated"),
                mttr == null ? null : Math.round(((Number) mttr).doubleValue() * 10) / 10.0, queries.trend(tenantId, now),
                riskiest.stream().map(byId::get).filter(Objects::nonNull).toList(), queries.topVulnerabilities(tenantId, 6),
                queries.scans(tenantId, null, 5));
    }

    // ---- vulnerabilities -----------------------------------------------------------------

    @Transactional(readOnly = true)
    public List<VulnerabilityView> vulnerabilities(String text, List<Severity> severities) {
        return queries.vulnerabilities(currentUser.require().tenantId(), text, severities);
    }

    @Transactional(readOnly = true)
    public VulnerabilityView vulnerability(UUID id) {
        return queries.vulnerability(currentUser.require().tenantId(), id)
                .orElseThrow(() -> new ResourceNotFoundException("Vulnerability", id));
    }

    @Transactional
    public VulnerabilityView createVulnerability(VulnerabilityRequest r) {
        CurrentUser user = currentUser.require();
        Vulnerability.Attributes a = attributes(r);
        if (vulnerabilities.existsByTenantIdAndExternalId(user.tenantId(), a.externalId())) {
            throw new BusinessException(HttpStatus.CONFLICT, "VULNERABILITY_EXISTS", a.externalId() + " is already in the catalogue.");
        }
        Vulnerability v = vulnerabilities.saveAndFlush(new Vulnerability(user.tenantId(), a, user.userId(), clock.instant()));
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), "VULNERABILITY_CREATED",
                AuditLog.Outcome.SUCCESS, "vulnerability", v.getId().toString(), ClientInfo.current(),
                Map.of("externalId", a.externalId(), "severity", a.severity().name())));
        return vulnerability(v.getId());
    }

    @Transactional
    public VulnerabilityView updateVulnerability(UUID id, VulnerabilityRequest r) {
        CurrentUser user = currentUser.require();
        Vulnerability v = vulnerabilities.findByIdAndTenantId(id, user.tenantId())
                .orElseThrow(() -> new ResourceNotFoundException("Vulnerability", id));
        Vulnerability.Attributes a = attributes(r);
        if (!a.externalId().equals(v.getExternalId())) {
            throw invalid("The identifier of a catalogue entry cannot change.");
        }
        v.update(a, r.version(), clock.instant());
        vulnerabilities.flush();
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), "VULNERABILITY_UPDATED",
                AuditLog.Outcome.SUCCESS, "vulnerability", id.toString(), ClientInfo.current(),
                Map.of("externalId", a.externalId(), "severity", a.severity().name())));
        // Severity, CVSS or exploitation may have changed: rescore every asset with a live exposure to it.
        rescore(user.tenantId(), queries.search(user.tenantId(), user.userId(), new ExposureQuery(null,
                List.of(ExposureStatus.OPEN, ExposureStatus.IN_REMEDIATION, ExposureStatus.RISK_ACCEPTED), null, null, null, id,
                null, null, null, 0, 100), clock.instant()).content().stream().map(ExposureSummary::assetId).toList());
        return vulnerability(id);
    }

    private static Vulnerability.Attributes attributes(VulnerabilityRequest r) {
        String externalId = r.externalId().trim().toUpperCase();
        if (!externalId.matches("^(CVE|SYN)-\\d{4}-\\d{4,7}$")) {
            throw invalid("Use a CVE identifier (CVE-2024-12345) or a synthetic one (SYN-2026-0001).");
        }
        Severity severity = r.cvssScore() != null ? RiskScoring.band(r.cvssScore()) : r.severity();
        if (severity == null) {
            throw invalid("Give a CVSS score or a severity.");
        }
        if (r.cvssScore() != null && r.severity() != null && r.severity() != severity) {
            throw invalid("CVSS " + r.cvssScore().toPlainString() + " is " + severity.name().toLowerCase()
                    + ", not " + r.severity().name().toLowerCase() + ".");
        }
        List<String> types = new ArrayList<>();
        for (String t : r.affectedTypes() == null ? List.<String>of() : r.affectedTypes()) {
            String type = t.trim().toUpperCase();
            try {
                com.cybersoc.asset.AssetEnums.AssetType.valueOf(type);
            } catch (IllegalArgumentException e) {
                throw invalid("Unknown asset type '" + t + "'.");
            }
            if (!types.contains(type)) {
                types.add(type);
            }
        }
        return new Vulnerability.Attributes(externalId, r.title().trim(), trim(r.description()),
                r.cvssScore() == null ? null : r.cvssScore().setScale(1, java.math.RoundingMode.HALF_UP), severity,
                Boolean.TRUE.equals(r.knownExploited()), trim(r.affectedProduct()), types, trim(r.remediation()), r.publishedOn());
    }

    // ---- helpers -------------------------------------------------------------------------

    private void record(CurrentUser user, String action, Exposure exposure, Map<String, Object> details) {
        Map<String, Object> all = new HashMap<>(details);
        all.put("reference", exposure.getReference());
        all.put("title", exposure.getTitle());
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), action, AuditLog.Outcome.SUCCESS,
                AUDIT_TARGET, exposure.getId().toString(), ClientInfo.current(), all));
    }

    private Exposure load(UUID tenantId, UUID id) {
        return exposures.findByIdAndTenantId(id, tenantId).orElseThrow(() -> new ResourceNotFoundException("Exposure", id));
    }

    private static long number(Map<String, Object> row, String key) {
        Object value = row.get(key);
        return value == null ? 0 : ((Number) value).longValue();
    }

    private static BusinessException invalid(String message) {
        return new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_EXPOSURE", message);
    }

    private static BusinessException duplicate() {
        return new BusinessException(HttpStatus.CONFLICT, "EXPOSURE_EXISTS",
                "This asset already has an open exposure for the same issue.");
    }

    private static String trim(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }
}

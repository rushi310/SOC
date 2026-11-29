package com.cybersoc.intel;

import com.cybersoc.alert.AlertService;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.domain.ObservableNormalizer.Normalized;
import com.cybersoc.common.domain.ObservableNormalizer;
import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.common.external.ExternalCalls;
import com.cybersoc.intel.IndicatorScoring.Score;
import com.cybersoc.intel.IndicatorScoring.Signal;
import com.cybersoc.intel.IntelDtos.AlertIndicator;
import com.cybersoc.intel.IntelDtos.Capabilities;
import com.cybersoc.intel.IntelDtos.CreateIndicatorRequest;
import com.cybersoc.intel.IntelDtos.EnrichmentResponse;
import com.cybersoc.intel.IntelDtos.EnrichmentRun;
import com.cybersoc.intel.IntelDtos.IndicatorAlert;
import com.cybersoc.intel.IntelDtos.IndicatorDetail;
import com.cybersoc.intel.IntelDtos.IndicatorInvestigation;
import com.cybersoc.intel.IntelDtos.IndicatorQuery;
import com.cybersoc.intel.IntelDtos.IndicatorReport;
import com.cybersoc.intel.IntelDtos.IndicatorSummary;
import com.cybersoc.intel.IntelDtos.ProviderInfo;
import com.cybersoc.intel.IntelDtos.ScoreRequest;
import com.cybersoc.intel.IntelDtos.StatusRequest;
import com.cybersoc.intel.IntelDtos.UpdateIndicatorRequest;
import com.cybersoc.intel.IntelEnums.IntelVerdict;
import com.cybersoc.intel.IntelEnums.Tlp;
import com.cybersoc.intel.enrichment.EnrichmentProvider;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import com.cybersoc.tenant.TenantDirectory;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Indicators of compromise: curation, scoring, enrichment and links to alerts. Every lookup is tenant-scoped,
 * every change writes an audit row in the same transaction.
 *
 * <p>Investigations use {@link #references} and {@link #promote}; they never touch the indicator tables.
 */
@Service
public class IndicatorService {

    private static final Logger log = LoggerFactory.getLogger(IndicatorService.class);

    /** Result of promoting an observable: the indicator, and whether it was created by this call. */
    public record Promotion(UUID indicatorId, String value, boolean created) {}

    private final IndicatorRepository indicators;
    private final IndicatorEnrichmentRepository enrichments;
    private final ThreatActorRepository actors;
    private final CampaignRepository campaigns;
    private final IntelLinkRepository links;
    private final IntelQueryRepository queries;
    private final IntelAudit audit;
    private final List<EnrichmentProvider> providers;
    private final AlertService alertService;
    private final CurrentUserProvider currentUser;
    private final Clock clock;
    private final TenantDirectory tenants;
    private final ExternalCalls external;
    private final TransactionTemplate transactions;
    private final Duration callTimeout;

    public IndicatorService(IndicatorRepository indicators, IndicatorEnrichmentRepository enrichments,
                            ThreatActorRepository actors, CampaignRepository campaigns, IntelLinkRepository links,
                            IntelQueryRepository queries, IntelAudit audit, List<EnrichmentProvider> providers,
                            AlertService alertService, CurrentUserProvider currentUser, Clock clock,
                            TenantDirectory tenants, ExternalCalls external, PlatformTransactionManager transactionManager,
                            @Value("${cybersoc.external.call-timeout:10s}") Duration callTimeout) {
        this.tenants = tenants;
        this.external = external;
        this.transactions = new TransactionTemplate(transactionManager);
        this.callTimeout = callTimeout;
        this.indicators = indicators;
        this.enrichments = enrichments;
        this.actors = actors;
        this.campaigns = campaigns;
        this.links = links;
        this.queries = queries;
        this.audit = audit;
        this.providers = providers;
        this.alertService = alertService;
        this.currentUser = currentUser;
        this.clock = clock;
    }

    // ---- reads ---------------------------------------------------------------------

    @Transactional(readOnly = true)
    public PageResponse<IndicatorSummary> search(IndicatorQuery query) {
        return queries.searchIndicators(currentUser.require().tenantId(), query);
    }

    @Transactional(readOnly = true)
    public IndicatorDetail detail(UUID indicatorId) {
        IntelQueryRepository.IndicatorRow row = queries.indicator(currentUser.require().tenantId(), indicatorId)
                .orElseThrow(() -> new ResourceNotFoundException("Indicator", indicatorId));
        IndicatorSummary s = row.summary();
        return new IndicatorDetail(s.id(), s.type(), s.value(), s.hashAlgorithm(), s.reputation(), s.confidence(),
                s.scoreSource(), s.verdict(), s.status(), s.expired(), s.tlp(), s.source(), s.tags(), s.actorId(),
                s.actorName(), s.campaignId(), s.campaignName(), s.alertCount(), s.investigationCount(),
                s.lastEnrichedAt(), s.updatedAt(), row.description(), row.firstSeen(), row.lastSeen(), row.expiresAt(),
                row.createdByName(), row.createdAt(), row.version(),
                new Capabilities(currentUser.hasPermission(Permissions.INTEL_MANAGE)));
    }

    /** Finds the indicator for a (possibly defanged) value, or 404. Used to check for duplicates before creating. */
    @Transactional(readOnly = true)
    public IndicatorDetail lookup(ObservableType type, String value) {
        Normalized normalized = normalize(type, value);
        UUID tenantId = currentUser.require().tenantId();
        Indicator indicator = indicators.findByTenantIdAndTypeAndValue(tenantId, normalized.type(), normalized.value())
                .orElseThrow(() -> new ResourceNotFoundException("Indicator", normalized.value()));
        return detail(indicator.getId());
    }

    @Transactional(readOnly = true)
    public List<EnrichmentResponse> enrichments(UUID indicatorId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, indicatorId);
        return queries.enrichments(tenantId, indicatorId);
    }

    @Transactional(readOnly = true)
    public List<IndicatorAlert> alerts(UUID indicatorId) {
        UUID tenantId = currentUser.require().tenantId();
        Indicator indicator = load(tenantId, indicatorId);
        return queries.alerts(tenantId, indicatorId, indicator.getType(), indicator.getValue());
    }

    @Transactional(readOnly = true)
    public List<IndicatorInvestigation> investigations(UUID indicatorId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, indicatorId);
        return queries.investigations(tenantId, indicatorId);
    }

    @Transactional(readOnly = true)
    public List<IndicatorReport> reports(UUID indicatorId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, indicatorId);
        return queries.reportsOfIndicator(tenantId, indicatorId, currentUser.hasPermission(Permissions.INTEL_MANAGE));
    }

    /** Threat intelligence relevant to one alert (linked indicators and IP matches). 404 if the alert is not ours. */
    @Transactional(readOnly = true)
    public List<AlertIndicator> forAlert(UUID alertId) {
        UUID tenantId = currentUser.require().tenantId();
        if (alertService.references(tenantId, Set.of(alertId)).isEmpty()) {
            throw new ResourceNotFoundException("Alert", alertId);
        }
        return queries.forAlert(tenantId, alertId);
    }

    public List<ProviderInfo> providers() {
        return providers.stream()
                .map(p -> new ProviderInfo(p.name(),
                        Arrays.stream(ObservableType.values()).filter(ObservableType::isIndicatorType).filter(p::supports).toList(),
                        p.weight(), p.simulated()))
                .toList();
    }

    // ---- curation ------------------------------------------------------------------

    @Transactional
    public IndicatorDetail create(CreateIndicatorRequest request) {
        CurrentUser user = currentUser.require();
        Normalized normalized = normalize(request.type(), request.value());
        requireNew(user.tenantId(), normalized);
        UUID campaignId = requireCampaign(user.tenantId(), request.campaignId());
        UUID actorId = requireActor(user.tenantId(), request.actorId());
        Indicator indicator = indicators.saveAndFlush(new Indicator(user.tenantId(), normalized,
                blankToNull(request.source()) == null ? "Analyst" : request.source().trim(),
                request.tlp() == null ? Tlp.AMBER : request.tlp(), blankToNull(request.description()),
                tags(request.tags()), actorId, campaignId, request.reputation(), request.confidence(),
                request.expiresAt(), user.userId(), clock.instant()));
        audit.record(user, "INDICATOR_CREATED", IntelAudit.INDICATOR, indicator.getId(),
                "type", indicator.getType(), "value", indicator.getValue(), "scoreSource", indicator.getScoreSource());
        return detail(indicator.getId());
    }

    @Transactional
    public IndicatorDetail update(UUID indicatorId, UpdateIndicatorRequest request) {
        CurrentUser user = currentUser.require();
        Indicator indicator = loadForUpdate(user.tenantId(), indicatorId, request.version());
        indicator.update(request.tlp(), blankToNull(request.description()), tags(request.tags()),
                requireActor(user.tenantId(), request.actorId()), requireCampaign(user.tenantId(), request.campaignId()),
                request.expiresAt(), clock.instant());
        audit.record(user, "INDICATOR_UPDATED", IntelAudit.INDICATOR, indicatorId, "tlp", request.tlp(),
                "actorId", request.actorId(), "campaignId", request.campaignId());
        return refreshed(indicatorId);
    }

    @Transactional
    public IndicatorDetail score(UUID indicatorId, ScoreRequest request) {
        CurrentUser user = currentUser.require();
        Indicator indicator = loadForUpdate(user.tenantId(), indicatorId, request.version());
        if (request.useEnrichment()) {
            indicator.useEnrichmentScore(currentEnrichmentScore(user.tenantId(), indicatorId), clock.instant());
        } else {
            if (request.reputation() == null || request.confidence() == null) {
                throw new BusinessException(HttpStatus.BAD_REQUEST, "SCORE_REQUIRED",
                        "Give both a reputation and a confidence (0–100), or choose to use the enrichment score.");
            }
            indicator.scoreByAnalyst(request.reputation(), request.confidence(), clock.instant());
        }
        audit.record(user, "INDICATOR_SCORED", IntelAudit.INDICATOR, indicatorId, "reputation", indicator.getReputation(),
                "confidence", indicator.getConfidence(), "scoreSource", indicator.getScoreSource());
        return refreshed(indicatorId);
    }

    @Transactional
    public IndicatorDetail changeStatus(UUID indicatorId, StatusRequest request) {
        CurrentUser user = currentUser.require();
        Indicator indicator = loadForUpdate(user.tenantId(), indicatorId, request.version());
        var from = indicator.getStatus();
        indicator.changeStatus(request.status(), clock.instant());
        audit.record(user, "INDICATOR_STATUS_CHANGED", IntelAudit.INDICATOR, indicatorId, "from", from,
                "to", request.status(), "reason", blankToNull(request.reason()));
        return refreshed(indicatorId);
    }

    // ---- enrichment ----------------------------------------------------------------

    /**
     * Asks every provider that supports the indicator's type, stores each answer, and re-scores the indicator (unless an
     * analyst score is pinned). Providers are asked at the same time and outside any transaction; a provider that fails or
     * hangs is recorded as unavailable and does not affect the others. A lookup changes nothing on the provider's side, so a
     * request that was interrupted can simply be repeated. All current providers are SIMULATED.
     */
    public EnrichmentRun enrich(UUID indicatorId) {
        ExternalCalls.requireNoTransaction();
        CurrentUser user = currentUser.require();
        record Subject(ObservableType type, String value) {}
        Subject subject = transactions.execute(status -> {
            tenants.requireActive(user.tenantId());
            Indicator indicator = load(user.tenantId(), indicatorId);
            return new Subject(indicator.getType(), indicator.getValue());
        });
        List<EnrichmentProvider> asked = providers.stream().filter(p -> p.supports(subject.type())).toList();
        List<EnrichmentProvider.Result> results = ask(asked, subject.type(), subject.value());
        return transactions.execute(status -> {
            // Locked and read again: somebody may have edited the indicator, or enriched it, meanwhile.
            Indicator indicator = indicators.lockByIdAndTenantId(indicatorId, user.tenantId())
                    .orElseThrow(() -> new ResourceNotFoundException("Indicator", indicatorId));
            Instant now = clock.instant();
            List<Signal> signals = new ArrayList<>();
            Set<UUID> saved = new LinkedHashSet<>();
            int unavailable = 0;
            for (int i = 0; i < asked.size(); i++) {
                EnrichmentProvider provider = asked.get(i);
                EnrichmentProvider.Result result = results.get(i);
                if (result == null) {
                    unavailable++;
                    result = new EnrichmentProvider.Result(IntelVerdict.UNKNOWN, null,
                            "Provider unavailable: no result recorded", Map.of());
                }
                saved.add(enrichments.save(new IndicatorEnrichment(indicator, provider.name(), result.verdict(), result.score(),
                        result.summary(), result.details(), provider.simulated(), user.userId(), now)).getId());
                if (result.score() != null) {
                    signals.add(new Signal(result.score(), provider.weight()));
                }
            }
            boolean applied = indicator.applyEnrichment(IndicatorScoring.combine(signals), now);
            audit.record(user, "INDICATOR_ENRICHED", IntelAudit.INDICATOR, indicatorId, "providers", asked.size(),
                    "unavailable", unavailable, "scoreApplied", applied, "reputation", indicator.getReputation(), "simulated", true);
            indicators.flush();
            List<EnrichmentResponse> latest = queries.enrichments(user.tenantId(), indicatorId).stream()
                    .filter(x -> saved.contains(x.id())).toList();
            return new EnrichmentRun(detail(indicatorId), latest, applied);
        });
    }

    /** One answer per provider, in order; null where there was none. */
    private List<EnrichmentProvider.Result> ask(List<EnrichmentProvider> asked, ObservableType type, String value) {
        EnrichmentProvider.Result[] results = new EnrichmentProvider.Result[asked.size()];
        List<Thread> threads = new ArrayList<>();
        for (int i = 0; i < results.length; i++) {
            int index = i;
            EnrichmentProvider provider = asked.get(i);
            threads.add(Thread.ofVirtual().name("enrichment-", 0).start(() -> results[index] =
                    external.call("enrichment", provider.name(), callTimeout, () -> provider.lookup(type, value)).value()));
        }
        for (Thread t : threads) {
            try {
                t.join();
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return Arrays.asList(results.clone());
    }

    // ---- links to alerts -----------------------------------------------------------

    @Transactional
    public List<IndicatorAlert> linkAlerts(UUID indicatorId, List<UUID> alertIds) {
        CurrentUser user = currentUser.require();
        Indicator indicator = load(user.tenantId(), indicatorId);
        Set<UUID> requested = new LinkedHashSet<>(alertIds);
        Map<UUID, String> references = alertService.references(user.tenantId(), requested);
        for (UUID id : requested) {
            if (!references.containsKey(id)) {
                throw new ResourceNotFoundException("Alert", id);
            }
        }
        Instant now = clock.instant();
        List<String> linked = new ArrayList<>();
        for (UUID id : requested) {
            if (links.linkAlert(user.tenantId(), indicatorId, id, user.userId(), now)) {
                linked.add(references.get(id));
            }
        }
        if (!linked.isEmpty()) {
            indicator.seen(now, now);
            audit.record(user, "INDICATOR_ALERTS_LINKED", IntelAudit.INDICATOR, indicatorId, "alerts", linked);
        }
        indicators.flush();
        return queries.alerts(user.tenantId(), indicatorId, indicator.getType(), indicator.getValue());
    }

    @Transactional
    public void unlinkAlert(UUID indicatorId, UUID alertId) {
        CurrentUser user = currentUser.require();
        load(user.tenantId(), indicatorId);
        if (!links.unlinkAlert(user.tenantId(), indicatorId, alertId)) {
            throw new ResourceNotFoundException("Linked alert", alertId);
        }
        audit.record(user, "INDICATOR_ALERT_UNLINKED", IntelAudit.INDICATOR, indicatorId, "alertId", alertId);
    }

    // ---- for other modules ---------------------------------------------------------

    /** Values of those given indicators that exist in the tenant (missing ids are simply absent). */
    @Transactional(readOnly = true)
    public Map<UUID, String> references(UUID tenantId, Collection<UUID> indicatorIds) {
        return queries.indicatorValues(tenantId, indicatorIds);
    }

    /**
     * Turns an investigation observable into an indicator: returns the existing indicator for the value, or creates
     * an unscored one (TLP AMBER) whose source names the investigation. Caller checks permissions.
     */
    @Transactional
    public Promotion promote(ObservableType type, String value, String source) {
        CurrentUser user = currentUser.require();
        if (!type.isIndicatorType()) {
            throw Indicator.notAnIndicatorType(type);
        }
        Normalized normalized = normalize(type, value);
        Optional<Indicator> existing = indicators.findByTenantIdAndTypeAndValue(user.tenantId(), normalized.type(),
                normalized.value());
        if (existing.isPresent()) {
            return new Promotion(existing.get().getId(), existing.get().getValue(), false);
        }
        Indicator indicator = indicators.saveAndFlush(new Indicator(user.tenantId(), normalized, source, Tlp.AMBER, null,
                List.of(), null, null, null, null, null, user.userId(), clock.instant()));
        audit.record(user, "INDICATOR_CREATED", IntelAudit.INDICATOR, indicator.getId(), "type", indicator.getType(),
                "value", indicator.getValue(), "source", source);
        return new Promotion(indicator.getId(), indicator.getValue(), true);
    }

    // ---- helpers -------------------------------------------------------------------

    private Optional<Score> currentEnrichmentScore(UUID tenantId, UUID indicatorId) {
        Map<String, Integer> latest = queries.latestScores(tenantId, indicatorId);
        List<Signal> signals = new ArrayList<>();
        for (EnrichmentProvider provider : providers) {
            Integer score = latest.get(provider.name());
            if (score != null) {
                signals.add(new Signal(score, provider.weight()));
            }
        }
        return IndicatorScoring.combine(signals);
    }

    private static Normalized normalize(ObservableType type, String value) {
        if (type != null && !type.isIndicatorType()) {
            throw Indicator.notAnIndicatorType(type);
        }
        return ObservableNormalizer.normalize(type, value);
    }

    private void requireNew(UUID tenantId, Normalized normalized) {
        if (indicators.findByTenantIdAndTypeAndValue(tenantId, normalized.type(), normalized.value()).isPresent()) {
            throw new BusinessException(HttpStatus.CONFLICT, "INDICATOR_EXISTS",
                    "An indicator for " + normalized.value() + " already exists.");
        }
    }

    private UUID requireActor(UUID tenantId, UUID actorId) {
        if (actorId != null && actors.findByIdAndTenantId(actorId, tenantId).isEmpty()) {
            throw new ResourceNotFoundException("Threat actor", actorId);
        }
        return actorId;
    }

    private UUID requireCampaign(UUID tenantId, UUID campaignId) {
        if (campaignId != null && campaigns.findByIdAndTenantId(campaignId, tenantId).isEmpty()) {
            throw new ResourceNotFoundException("Campaign", campaignId);
        }
        return campaignId;
    }

    /** Tags are trimmed, lower-cased and de-duplicated, keeping their order. */
    static List<String> tags(List<String> raw) {
        if (raw == null) {
            return List.of();
        }
        return raw.stream().map(t -> t.trim().toLowerCase(Locale.ROOT)).filter(t -> !t.isEmpty()).distinct().toList();
    }

    Indicator load(UUID tenantId, UUID indicatorId) {
        return indicators.findByIdAndTenantId(indicatorId, tenantId)
                .orElseThrow(() -> new ResourceNotFoundException("Indicator", indicatorId));
    }

    private Indicator loadForUpdate(UUID tenantId, UUID indicatorId, Long version) {
        Indicator indicator = load(tenantId, indicatorId);
        Conflicts.requireVersion(indicator.getVersion(), version);
        return indicator;
    }

    /** JDBC reads do not trigger Hibernate auto-flush, so pending changes are written first. */
    private IndicatorDetail refreshed(UUID indicatorId) {
        indicators.flush();
        return detail(indicatorId);
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }
}

package com.cybersoc.asset;

import com.cybersoc.asset.AssetDtos.AssetDetail;
import com.cybersoc.asset.AssetDtos.AssetEventView;
import com.cybersoc.asset.AssetDtos.AssetQuery;
import com.cybersoc.asset.AssetDtos.AssetRequest;
import com.cybersoc.asset.AssetDtos.AssetSummary;
import com.cybersoc.asset.AssetDtos.Capabilities;
import com.cybersoc.asset.AssetDtos.Facets;
import com.cybersoc.asset.AssetDtos.LinkRequest;
import com.cybersoc.asset.AssetDtos.RelatedAsset;
import com.cybersoc.asset.AssetDtos.Relations;
import com.cybersoc.asset.AssetEnums.AssetEventType;
import com.cybersoc.asset.AssetEnums.AssetSource;
import com.cybersoc.asset.AssetEnums.DataClassification;
import com.cybersoc.asset.AssetEnums.Environment;
import com.cybersoc.asset.AssetEnums.LinkOrigin;
import com.cybersoc.asset.AssetEnums.LinkTargetType;
import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.domain.ObservableNormalizer;
import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import jakarta.persistence.EntityManager;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The asset inventory: create, update, retire and reactivate assets; ownership and classification; links to alerts,
 * incidents and investigations (manual, and automatic for alerts that name an asset's IP); history. Every lookup is
 * tenant-scoped, every change writes a history row and an audit row in the same transaction, and every change that can
 * move an asset's risk publishes {@link AssetChangedEvent} so the exposure module rescores it.
 */
@Service
public class AssetService {

    /** Published (inside the transaction) when an input of the assets' risk changed. */
    public record AssetChangedEvent(UUID tenantId, Set<UUID> assetIds) {}

    static final String AUDIT_TARGET = "asset";
    private static final Pattern TAG = Pattern.compile("^[a-z0-9][a-z0-9:._-]{0,39}$");
    private static final Duration ALERT_WINDOW = Duration.ofDays(30);

    private final AssetRepository assets;
    private final AssetQueryRepository queries;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final ApplicationEventPublisher events;
    private final EntityManager entityManager;
    private final Clock clock;

    public AssetService(AssetRepository assets, AssetQueryRepository queries, AuditService audit,
                        CurrentUserProvider currentUser, ApplicationEventPublisher events, EntityManager entityManager,
                        Clock clock) {
        this.assets = assets;
        this.queries = queries;
        this.audit = audit;
        this.currentUser = currentUser;
        this.events = events;
        this.entityManager = entityManager;
        this.clock = clock;
    }

    // ---- inventory -----------------------------------------------------------------------

    @Transactional(readOnly = true)
    public PageResponse<AssetSummary> search(AssetQuery query) {
        return queries.search(currentUser.require().tenantId(), query);
    }

    @Transactional(readOnly = true)
    public Facets facets() {
        return queries.facets(currentUser.require().tenantId());
    }

    @Transactional(readOnly = true)
    public AssetDetail detail(UUID id) {
        UUID tenantId = currentUser.require().tenantId();
        AssetQueryRepository.DetailRow row = queries.detail(tenantId, id)
                .orElseThrow(() -> new ResourceNotFoundException("Asset", id));
        return new AssetDetail(row.summary(), row.description(), row.businessUnit(), row.location(),
                AssetSource.valueOf(row.source()), row.firstSeenAt(), row.retiredAt(), row.createdAt(), row.updatedAt(),
                row.createdByName(), row.version(), new Capabilities(currentUser.hasPermission(Permissions.ASSETS_MANAGE)));
    }

    @Transactional
    public AssetDetail create(AssetRequest request) {
        CurrentUser user = currentUser.require();
        Asset.Attributes attributes = attributes(user.tenantId(), request);
        if (assets.existsByTenantIdAndHostname(user.tenantId(), attributes.hostname())) {
            throw hostnameTaken();
        }
        Asset asset = assets.saveAndFlush(new Asset(user.tenantId(), attributes, AssetSource.MANUAL, user.userId(),
                clock.instant()));
        entityManager.refresh(asset); // database-generated reference (AST-000123)
        queries.event(user.tenantId(), asset.getId(), AssetEventType.CREATED, user.userId(),
                Map.of("hostname", asset.getHostname()), clock.instant());
        record(user, "ASSET_CREATED", asset, Map.of("criticality", asset.getCriticality().name()));
        events.publishEvent(new AssetChangedEvent(user.tenantId(), Set.of(asset.getId())));
        return detail(asset.getId());
    }

    /** Creates an asset found by discovery and accepted by an analyst (called by {@link AssetDiscoveryService}). */
    UUID createDiscovered(CurrentUser user, Asset.Attributes attributes, String runReference) {
        Asset asset = assets.saveAndFlush(new Asset(user.tenantId(), attributes, AssetSource.DISCOVERY, user.userId(),
                clock.instant()));
        entityManager.refresh(asset);
        queries.markSeen(user.tenantId(), List.of(asset.getId()), clock.instant());
        queries.event(user.tenantId(), asset.getId(), AssetEventType.DISCOVERED, user.userId(),
                Map.of("run", runReference), clock.instant());
        record(user, "ASSET_CREATED", asset, Map.of("discoveryRun", runReference));
        events.publishEvent(new AssetChangedEvent(user.tenantId(), Set.of(asset.getId())));
        return asset.getId();
    }

    @Transactional
    public AssetDetail update(UUID id, AssetRequest request) {
        CurrentUser user = currentUser.require();
        if (request.version() == null) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED", "The version is required.");
        }
        Asset asset = load(user.tenantId(), id);
        Asset.Attributes attributes = attributes(user.tenantId(), request);
        if (!attributes.hostname().equals(asset.getHostname())
                && assets.existsByTenantIdAndHostnameAndIdNot(user.tenantId(), attributes.hostname(), id)) {
            throw hostnameTaken();
        }
        Map<String, Object> changed = asset.update(attributes, request.version(), clock.instant());
        if (!changed.isEmpty()) {
            assets.flush();
            queries.event(user.tenantId(), id, AssetEventType.UPDATED, user.userId(), changed, clock.instant());
            record(user, "ASSET_UPDATED", asset, Map.of("changed", List.copyOf(changed.keySet())));
            events.publishEvent(new AssetChangedEvent(user.tenantId(), Set.of(id)));
        }
        return detail(id);
    }

    @Transactional
    public AssetDetail retire(UUID id, Long version) {
        CurrentUser user = currentUser.require();
        Asset asset = load(user.tenantId(), id);
        asset.retire(version == null ? -1 : version, clock.instant());
        assets.flush();
        queries.event(user.tenantId(), id, AssetEventType.RETIRED, user.userId(), Map.of(), clock.instant());
        record(user, "ASSET_RETIRED", asset, Map.of());
        events.publishEvent(new AssetChangedEvent(user.tenantId(), Set.of(id)));
        return detail(id);
    }

    @Transactional
    public AssetDetail reactivate(UUID id, Long version) {
        CurrentUser user = currentUser.require();
        Asset asset = load(user.tenantId(), id);
        asset.reactivate(version == null ? -1 : version, clock.instant());
        assets.flush();
        queries.event(user.tenantId(), id, AssetEventType.REACTIVATED, user.userId(), Map.of(), clock.instant());
        record(user, "ASSET_REACTIVATED", asset, Map.of());
        events.publishEvent(new AssetChangedEvent(user.tenantId(), Set.of(id)));
        return detail(id);
    }

    @Transactional(readOnly = true)
    public List<AssetEventView> history(UUID id) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, id);
        return queries.events(tenantId, id);
    }

    // ---- relationships -------------------------------------------------------------------

    @Transactional(readOnly = true)
    public Relations relations(UUID id) {
        UUID tenantId = currentUser.require().tenantId();
        Asset asset = load(tenantId, id);
        Set<LinkTargetType> visible = visibleTypes();
        return new Relations(queries.links(tenantId, id, visible),
                queries.suggestions(tenantId, id, asset.getHostname(), asset.getIpAddress(),
                        clock.instant().minus(ALERT_WINDOW), visible));
    }

    @Transactional
    public Relations link(UUID id, LinkRequest request) {
        CurrentUser user = currentUser.require();
        Asset asset = load(user.tenantId(), id);
        requireVisible(request.type());
        UUID targetId = queries.targetByReference(user.tenantId(), request.type(), request.reference());
        if (targetId == null) {
            throw new BusinessException(HttpStatus.NOT_FOUND, "TARGET_NOT_FOUND",
                    "No " + request.type().name().toLowerCase() + " with reference " + request.reference().trim().toUpperCase()
                            + " exists in your organisation.");
        }
        String note = request.note() == null || request.note().isBlank() ? null : request.note().trim();
        UUID linkId = queries.insertLink(user.tenantId(), id, request.type(), targetId, LinkOrigin.MANUAL, note,
                user.userId(), clock.instant());
        if (linkId == null) {
            throw new BusinessException(HttpStatus.CONFLICT, "ALREADY_LINKED", "The asset is already linked to it.");
        }
        Map<String, Object> details = Map.of("type", request.type().name(), "reference", request.reference().trim().toUpperCase());
        queries.event(user.tenantId(), id, AssetEventType.LINKED, user.userId(), details, clock.instant());
        record(user, "ASSET_LINKED", asset, details);
        events.publishEvent(new AssetChangedEvent(user.tenantId(), Set.of(id)));
        return relations(id);
    }

    @Transactional
    public Relations unlink(UUID id, UUID linkId) {
        CurrentUser user = currentUser.require();
        Asset asset = load(user.tenantId(), id);
        AssetQueryRepository.LinkTarget target = queries.deleteLink(user.tenantId(), id, linkId)
                .orElseThrow(() -> new ResourceNotFoundException("Asset link", linkId));
        requireVisible(target.type());
        Map<String, Object> details = Map.of("type", target.type().name(), "reference", target.reference());
        queries.event(user.tenantId(), id, AssetEventType.UNLINKED, user.userId(), details, clock.instant());
        record(user, "ASSET_UNLINKED", asset, details);
        events.publishEvent(new AssetChangedEvent(user.tenantId(), Set.of(id)));
        return relations(id);
    }

    /** Assets related to one alert, incident or investigation of the caller's tenant (404 for another tenant). */
    @Transactional(readOnly = true)
    public List<RelatedAsset> related(LinkTargetType type, UUID targetId) {
        UUID tenantId = currentUser.require().tenantId();
        requireVisible(type);
        if (!queries.targetExists(tenantId, type, targetId)) {
            throw new ResourceNotFoundException(type.name().charAt(0) + type.name().substring(1).toLowerCase(), targetId);
        }
        Map<UUID, AssetQueryRepository.RelationRow> best = new LinkedHashMap<>();
        for (AssetQueryRepository.RelationRow row : queries.relations(tenantId, type, targetId)) {
            best.putIfAbsent(row.assetId(), row);
        }
        Map<UUID, AssetSummary> summaries = new HashMap<>();
        queries.summaries(tenantId, best.keySet()).forEach(s -> summaries.put(s.id(), s));
        List<RelatedAsset> related = new ArrayList<>();
        best.values().forEach(row -> {
            AssetSummary summary = summaries.get(row.assetId());
            if (summary != null) {
                related.add(new RelatedAsset(summary, row.relation(), row.linkId()));
            }
        });
        return related;
    }

    /**
     * Links a new alert to the active assets whose IP it names. Runs after the alert committed (see
     * {@link AssetAlertLinker}); automatic links are recorded in the asset history, not in the audit log.
     */
    @Transactional
    public int autoLink(UUID tenantId, UUID alertId, String reference, String sourceIp, String destinationIp) {
        Set<String> ips = new LinkedHashSet<>();
        if (sourceIp != null && !sourceIp.isBlank()) {
            ips.add(sourceIp);
        }
        if (destinationIp != null && !destinationIp.isBlank()) {
            ips.add(destinationIp);
        }
        Set<UUID> linked = new LinkedHashSet<>();
        for (UUID assetId : queries.activeAssetsWithIp(tenantId, ips)) {
            if (queries.insertLink(tenantId, assetId, LinkTargetType.ALERT, alertId, LinkOrigin.AUTOMATIC, null, null,
                    clock.instant()) != null) {
                queries.event(tenantId, assetId, AssetEventType.LINKED, null,
                        Map.of("type", "ALERT", "reference", reference, "automatic", true), clock.instant());
                linked.add(assetId);
            }
        }
        if (!linked.isEmpty()) {
            events.publishEvent(new AssetChangedEvent(tenantId, linked));
        }
        return linked.size();
    }

    // ---- inputs for risk scoring (exposure module) ----------------------------------------

    /** Open alerts of the last 30 days linked to each asset. */
    @Transactional(readOnly = true)
    public Map<UUID, Integer> openAlertCounts(UUID tenantId, Collection<UUID> assetIds) {
        return queries.openAlertCounts(tenantId, assetIds, clock.instant().minus(ALERT_WINDOW));
    }

    /** Stores computed risk scores with SQL (does not bump the asset's version). */
    @Transactional
    public int storeRiskScores(UUID tenantId, Map<UUID, Integer> scores) {
        return queries.updateRiskScores(tenantId, scores);
    }

    /** Summaries of assets of the tenant (unknown ids are skipped). */
    @Transactional(readOnly = true)
    public List<AssetSummary> summaries(UUID tenantId, Collection<UUID> ids) {
        return queries.summaries(tenantId, ids);
    }

    // ---- helpers -------------------------------------------------------------------------

    Asset.Attributes attributes(UUID tenantId, AssetRequest r) {
        String hostname = ObservableNormalizer.normalize(ObservableType.HOSTNAME, r.hostname()).value();
        String ip = blank(r.ipAddress()) ? null : ObservableNormalizer.normalize(ObservableType.IP_ADDRESS, r.ipAddress()).value();
        if (r.ownerId() != null && !queries.isActiveMember(tenantId, r.ownerId())) {
            throw new BusinessException(HttpStatus.UNPROCESSABLE_ENTITY, "INVALID_OWNER",
                    "The owner must be an active member of your organisation.");
        }
        Set<String> tags = new LinkedHashSet<>();
        if (r.tags() != null) {
            for (String raw : r.tags()) {
                if (blank(raw)) {
                    continue;
                }
                String tag = raw.trim().toLowerCase();
                if (!TAG.matcher(tag).matches()) {
                    throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_TAG",
                            "Tags use lower-case letters, digits and . _ : - (up to 40 characters): '" + raw.trim() + "'.");
                }
                tags.add(tag);
            }
        }
        return new Asset.Attributes(hostname, r.assetType(), r.criticality(),
                r.environment() == null ? Environment.PRODUCTION : r.environment(),
                r.dataClassification() == null ? DataClassification.INTERNAL : r.dataClassification(), ip,
                trim(r.operatingSystem()), trim(r.description()), trim(r.businessUnit()), trim(r.location()), r.ownerId(),
                trim(r.ownerTeam()), Boolean.TRUE.equals(r.internetFacing()), List.copyOf(tags));
    }

    private Set<LinkTargetType> visibleTypes() {
        Set<LinkTargetType> visible = EnumSet.noneOf(LinkTargetType.class);
        if (currentUser.hasPermission(Permissions.ALERTS_READ)) {
            visible.add(LinkTargetType.ALERT);
        }
        if (currentUser.hasPermission(Permissions.INCIDENTS_READ)) {
            visible.add(LinkTargetType.INCIDENT);
        }
        if (currentUser.hasPermission(Permissions.INVESTIGATIONS_READ)) {
            visible.add(LinkTargetType.INVESTIGATION);
        }
        return visible;
    }

    /** Callers only see and change links to records they are allowed to read. */
    private void requireVisible(LinkTargetType type) {
        if (!visibleTypes().contains(type)) {
            throw new BusinessException(HttpStatus.FORBIDDEN, "FORBIDDEN",
                    "You do not have permission to view " + type.name().toLowerCase() + "s.");
        }
    }

    private void record(CurrentUser user, String action, Asset asset, Map<String, Object> details) {
        Map<String, Object> all = new HashMap<>(details);
        all.put("reference", asset.getReference());
        all.put("hostname", asset.getHostname());
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), action, AuditLog.Outcome.SUCCESS,
                AUDIT_TARGET, asset.getId().toString(), ClientInfo.current(), all));
    }

    Asset load(UUID tenantId, UUID id) {
        return assets.findByIdAndTenantId(id, tenantId).orElseThrow(() -> new ResourceNotFoundException("Asset", id));
    }

    private static BusinessException hostnameTaken() {
        return new BusinessException(HttpStatus.CONFLICT, "HOSTNAME_TAKEN", "An asset with this host name already exists.");
    }

    private static boolean blank(String text) {
        return text == null || text.isBlank();
    }

    private static String trim(String text) {
        return blank(text) ? null : text.trim();
    }

    static Instant now(Clock clock) {
        return clock.instant();
    }
}

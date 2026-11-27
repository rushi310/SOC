package com.cybersoc.investigation;

import static com.cybersoc.investigation.InvestigationJournal.details;

import com.cybersoc.alert.AlertService;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.domain.ObservableNormalizer;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.incident.IncidentService;
import com.cybersoc.intel.IndicatorService;
import com.cybersoc.investigation.InvestigationDtos.Capabilities;
import com.cybersoc.investigation.InvestigationDtos.CreateInvestigationRequest;
import com.cybersoc.investigation.InvestigationDtos.EvidenceRequest;
import com.cybersoc.investigation.InvestigationDtos.EvidenceResponse;
import com.cybersoc.investigation.InvestigationDtos.InvestigationDetail;
import com.cybersoc.investigation.InvestigationDtos.InvestigationQuery;
import com.cybersoc.investigation.InvestigationDtos.InvestigationSummary;
import com.cybersoc.investigation.InvestigationDtos.LinkedAlert;
import com.cybersoc.investigation.InvestigationDtos.LinkedIncident;
import com.cybersoc.investigation.InvestigationDtos.LinkedIndicator;
import com.cybersoc.investigation.InvestigationDtos.NoteResponse;
import com.cybersoc.investigation.InvestigationDtos.ObservableRequest;
import com.cybersoc.investigation.InvestigationDtos.ObservableResponse;
import com.cybersoc.investigation.InvestigationDtos.PromotionResponse;
import com.cybersoc.investigation.InvestigationDtos.RelationshipRequest;
import com.cybersoc.investigation.InvestigationDtos.RelationshipResponse;
import com.cybersoc.investigation.InvestigationDtos.TimelineEntry;
import com.cybersoc.investigation.InvestigationDtos.TransitionRequest;
import com.cybersoc.investigation.InvestigationDtos.UpdateInvestigationRequest;
import com.cybersoc.investigation.InvestigationEnums.EventType;
import com.cybersoc.investigation.InvestigationLinkRepository.Target;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import com.cybersoc.user.UserDirectoryService;
import jakarta.persistence.EntityManager;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Investigation lifecycle and workspace: links to alerts and incidents, observables and their relationships,
 * evidence, notes and the timeline. Every lookup is tenant-scoped (a record of another tenant is "not found"); every
 * change is journaled (timeline + audit) in the same transaction; a concluded investigation is read-only.
 *
 * <p>Alerts, incidents and indicators are validated through their own services ({@link AlertService},
 * {@link IncidentService}, {@link IndicatorService}): linking never changes them (an investigation is analysis, not
 * response).
 */
@Service
public class InvestigationService {

    private final InvestigationRepository investigations;
    private final InvestigationObservableRepository observables;
    private final InvestigationRelationshipRepository relationships;
    private final InvestigationEvidenceRepository evidence;
    private final InvestigationNoteRepository notes;
    private final InvestigationLinkRepository links;
    private final InvestigationQueryRepository queries;
    private final InvestigationJournal journal;
    private final AlertService alertService;
    private final IncidentService incidentService;
    private final IndicatorService indicatorService;
    private final UserDirectoryService directory;
    private final CurrentUserProvider currentUser;
    private final EntityManager entityManager;
    private final Clock clock;

    public InvestigationService(InvestigationRepository investigations, InvestigationObservableRepository observables,
                                InvestigationRelationshipRepository relationships,
                                InvestigationEvidenceRepository evidence, InvestigationNoteRepository notes,
                                InvestigationLinkRepository links, InvestigationQueryRepository queries,
                                InvestigationJournal journal, AlertService alertService, IncidentService incidentService,
                                IndicatorService indicatorService, UserDirectoryService directory, CurrentUserProvider currentUser,
                                EntityManager entityManager, Clock clock) {
        this.investigations = investigations;
        this.observables = observables;
        this.relationships = relationships;
        this.evidence = evidence;
        this.notes = notes;
        this.links = links;
        this.queries = queries;
        this.journal = journal;
        this.alertService = alertService;
        this.incidentService = incidentService;
        this.indicatorService = indicatorService;
        this.directory = directory;
        this.currentUser = currentUser;
        this.entityManager = entityManager;
        this.clock = clock;
    }

    // ---- reads ---------------------------------------------------------------------

    @Transactional(readOnly = true)
    public PageResponse<InvestigationSummary> search(InvestigationQuery query) {
        CurrentUser user = currentUser.require();
        return queries.search(user.tenantId(), user.userId(), query);
    }

    @Transactional(readOnly = true)
    public InvestigationDetail detail(UUID investigationId) {
        UUID tenantId = currentUser.require().tenantId();
        InvestigationQueryRepository.InvestigationRow row = queries.detail(tenantId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Investigation", investigationId));
        InvestigationSummary s = row.summary();
        boolean manage = currentUser.hasPermission(Permissions.INVESTIGATIONS_MANAGE);
        Capabilities capabilities = new Capabilities(manage, manage && currentUser.hasPermission(Permissions.INTEL_MANAGE));
        List<InvestigationStatus> transitions = capabilities.manage() ? List.copyOf(s.status().next()) : List.of();
        return new InvestigationDetail(s.id(), s.reference(), s.title(), row.hypothesis(), s.status(), s.priority(),
                s.verdict(), row.conclusion(), s.ownerId(), s.ownerName(), row.createdById(), row.createdByName(),
                row.concludedAt(), s.createdAt(), s.updatedAt(), row.version(), s.alertCount(), s.incidentCount(),
                s.observableCount(), row.relationshipCount(), row.evidenceCount(), row.noteCount(),
                row.indicatorCount(), transitions,
                capabilities);
    }

    @Transactional(readOnly = true)
    public List<LinkedAlert> alerts(UUID investigationId) {
        UUID tenantId = readable(investigationId);
        return queries.alerts(tenantId, investigationId);
    }

    @Transactional(readOnly = true)
    public List<LinkedIncident> incidents(UUID investigationId) {
        UUID tenantId = readable(investigationId);
        return queries.incidents(tenantId, investigationId);
    }

    @Transactional(readOnly = true)
    public List<LinkedIndicator> indicators(UUID investigationId) {
        UUID tenantId = readable(investigationId);
        return queries.indicators(tenantId, investigationId);
    }

    @Transactional(readOnly = true)
    public List<ObservableResponse> observables(UUID investigationId) {
        UUID tenantId = readable(investigationId);
        return queries.observables(tenantId, investigationId);
    }

    @Transactional(readOnly = true)
    public List<RelationshipResponse> relationships(UUID investigationId) {
        UUID tenantId = readable(investigationId);
        return queries.relationships(tenantId, investigationId);
    }

    @Transactional(readOnly = true)
    public List<EvidenceResponse> evidence(UUID investigationId) {
        UUID tenantId = readable(investigationId);
        return queries.evidence(tenantId, investigationId);
    }

    @Transactional(readOnly = true)
    public List<NoteResponse> notes(UUID investigationId) {
        UUID tenantId = readable(investigationId);
        return queries.notes(tenantId, investigationId);
    }

    @Transactional(readOnly = true)
    public List<TimelineEntry> timeline(UUID investigationId) {
        UUID tenantId = readable(investigationId);
        return queries.timeline(tenantId, investigationId);
    }

    /**
     * References (INV-000123) of those given investigations that exist in the tenant. Lets other modules (threat
     * hunting) validate links without reading the investigation tables; missing ids are simply absent.
     */
    @Transactional(readOnly = true)
    public Map<UUID, String> references(UUID tenantId, java.util.Collection<UUID> investigationIds) {
        Map<UUID, String> references = new java.util.HashMap<>();
        if (!investigationIds.isEmpty()) {
            investigations.findByTenantIdAndIdIn(tenantId, investigationIds)
                    .forEach(i -> references.put(i.getId(), i.getReference()));
        }
        return references;
    }

    // ---- lifecycle -----------------------------------------------------------------

    @Transactional
    public InvestigationDetail create(CreateInvestigationRequest request) {
        CurrentUser user = currentUser.require();
        if (request.ownerId() != null) {
            directory.requireEligible(user.tenantId(), request.ownerId(), Permissions.INVESTIGATIONS_MANAGE);
        }
        Investigation investigation = new Investigation(user.tenantId(), request.title().trim(),
                blankToNull(request.hypothesis()), request.priority(), request.ownerId(), user.userId(), clock.instant());
        investigations.saveAndFlush(investigation);
        entityManager.refresh(investigation); // loads the database-generated reference (INV-000123)
        journal.record(investigation, user, EventType.CREATED, "INVESTIGATION_CREATED",
                "Investigation opened: " + investigation.getTitle(), details("priority", investigation.getPriority()));
        linkAll(investigation, user, Target.ALERT, orEmpty(request.alertIds()));
        linkAll(investigation, user, Target.INCIDENT, orEmpty(request.incidentIds()));
        return refreshed(investigation.getId());
    }

    @Transactional
    public InvestigationDetail update(UUID investigationId, UpdateInvestigationRequest request) {
        CurrentUser user = currentUser.require();
        Investigation investigation = loadForUpdate(user.tenantId(), investigationId, request.version());
        Map<String, Object> changes = new TreeMap<>();
        String title = request.title() == null ? null : request.title().trim();
        if (title != null && !title.equals(investigation.getTitle())) {
            changes.put("title", title);
        }
        if (request.priority() != null && request.priority() != investigation.getPriority()) {
            changes.put("priority", request.priority().name());
        }
        if (request.hypothesis() != null) {
            changes.put("hypothesis", "updated");
        }
        if (changes.isEmpty()) {
            return detail(investigationId);
        }
        investigation.update(title, request.hypothesis(), request.priority(), clock.instant());
        journal.record(investigation, user, EventType.UPDATED, "INVESTIGATION_UPDATED",
                "Updated " + String.join(", ", changes.keySet()), changes);
        return refreshed(investigationId);
    }

    @Transactional
    public InvestigationDetail assign(UUID investigationId, UUID ownerId, Long version) {
        CurrentUser user = currentUser.require();
        Investigation investigation = loadForUpdate(user.tenantId(), investigationId, version);
        if (Objects.equals(investigation.getOwnerId(), ownerId)) {
            return detail(investigationId);
        }
        String name = ownerId == null ? null
                : directory.requireEligible(user.tenantId(), ownerId, Permissions.INVESTIGATIONS_MANAGE).displayName();
        investigation.assign(ownerId, clock.instant());
        journal.record(investigation, user, EventType.OWNER_CHANGED, "INVESTIGATION_OWNER_CHANGED",
                name == null ? "Owner removed" : "Owner set to " + name, details("ownerId", ownerId));
        return refreshed(investigationId);
    }

    @Transactional
    public InvestigationDetail transition(UUID investigationId, TransitionRequest request) {
        CurrentUser user = currentUser.require();
        Investigation investigation = loadForUpdate(user.tenantId(), investigationId, request.version());
        InvestigationStatus from = investigation.getStatus();
        investigation.transitionTo(request.status(), request.verdict(), request.conclusion(), clock.instant());
        String note = blankToNull(request.note());
        String summary = from + " → " + request.status()
                + (investigation.getVerdict() == null ? "" : " (verdict: " + investigation.getVerdict() + ")")
                + (note == null ? "" : ": " + note);
        journal.record(investigation, user, EventType.STATUS_CHANGED, "INVESTIGATION_STATUS_CHANGED", summary,
                details("from", from, "to", request.status(), "verdict", investigation.getVerdict(), "note", note));
        return refreshed(investigationId);
    }

    // ---- links to alerts and incidents ---------------------------------------------

    @Transactional
    public List<LinkedAlert> linkAlerts(UUID investigationId, List<UUID> alertIds) {
        CurrentUser user = currentUser.require();
        linkAll(load(user.tenantId(), investigationId), user, Target.ALERT, alertIds);
        return queries.alerts(user.tenantId(), investigationId);
    }

    @Transactional
    public void unlinkAlert(UUID investigationId, UUID alertId) {
        unlink(investigationId, Target.ALERT, alertId);
    }

    @Transactional
    public List<LinkedIncident> linkIncidents(UUID investigationId, List<UUID> incidentIds) {
        CurrentUser user = currentUser.require();
        linkAll(load(user.tenantId(), investigationId), user, Target.INCIDENT, incidentIds);
        return queries.incidents(user.tenantId(), investigationId);
    }

    @Transactional
    public void unlinkIncident(UUID investigationId, UUID incidentId) {
        unlink(investigationId, Target.INCIDENT, incidentId);
    }

    @Transactional
    public List<LinkedIndicator> linkIndicators(UUID investigationId, List<UUID> indicatorIds) {
        CurrentUser user = currentUser.require();
        linkAll(load(user.tenantId(), investigationId), user, Target.INDICATOR, indicatorIds);
        return queries.indicators(user.tenantId(), investigationId);
    }

    @Transactional
    public void unlinkIndicator(UUID investigationId, UUID indicatorId) {
        unlink(investigationId, Target.INDICATOR, indicatorId);
    }

    /** Validates every id first (all or nothing), then links those not linked yet; one timeline entry per call. */
    private void linkAll(Investigation investigation, CurrentUser user, Target target, List<UUID> ids) {
        Set<UUID> requested = new LinkedHashSet<>(ids);
        if (requested.isEmpty()) {
            return;
        }
        investigation.requireOpen("link records to");
        Map<UUID, String> references = references(user, target, requested);
        for (UUID id : requested) {
            if (!references.containsKey(id)) {
                throw new ResourceNotFoundException(noun(target), id);
            }
        }
        Instant now = clock.instant();
        List<String> linked = new ArrayList<>();
        for (UUID id : requested) {
            if (links.link(target, user.tenantId(), investigation.getId(), id, user.userId(), now)) {
                linked.add(references.get(id));
            }
        }
        if (!linked.isEmpty()) {
            String plural = target.name().toLowerCase() + "s";
            EventType type = switch (target) {
                case ALERT -> EventType.ALERTS_LINKED;
                case INCIDENT -> EventType.INCIDENTS_LINKED;
                case INDICATOR -> EventType.INDICATORS_LINKED;
            };
            journal.record(investigation, user, type, "INVESTIGATION_" + plural.toUpperCase() + "_LINKED",
                    linked.size() + " " + target.name().toLowerCase() + "(s) linked: " + String.join(", ", linked),
                    details(plural, linked));
        }
    }

    private void unlink(UUID investigationId, Target target, UUID targetId) {
        CurrentUser user = currentUser.require();
        Investigation investigation = load(user.tenantId(), investigationId);
        investigation.requireOpen("change the links of");
        if (!links.unlink(target, user.tenantId(), investigationId, targetId)) {
            throw new ResourceNotFoundException("Linked " + noun(target).toLowerCase(), targetId);
        }
        String reference = references(user, target, Set.of(targetId)).getOrDefault(targetId, targetId.toString());
        EventType type = switch (target) {
            case ALERT -> EventType.ALERT_UNLINKED;
            case INCIDENT -> EventType.INCIDENT_UNLINKED;
            case INDICATOR -> EventType.INDICATOR_UNLINKED;
        };
        journal.record(investigation, user, type, "INVESTIGATION_" + target.name() + "_UNLINKED",
                noun(target) + " " + reference + " removed", details(target.name().toLowerCase(), reference));
    }

    private Map<UUID, String> references(CurrentUser user, Target target, Set<UUID> ids) {
        return switch (target) {
            case ALERT -> alertService.references(user.tenantId(), ids);
            case INCIDENT -> incidentService.references(user.tenantId(), ids);
            case INDICATOR -> indicatorService.references(user.tenantId(), ids);
        };
    }

    private static String noun(Target target) {
        return switch (target) {
            case ALERT -> "Alert";
            case INCIDENT -> "Incident";
            case INDICATOR -> "Indicator";
        };
    }

    // ---- observables and relationships ---------------------------------------------

    @Transactional
    public ObservableResponse addObservable(UUID investigationId, ObservableRequest request) {
        CurrentUser user = currentUser.require();
        Investigation investigation = load(user.tenantId(), investigationId);
        investigation.requireOpen("add observables to");
        ObservableNormalizer.Normalized value = ObservableNormalizer.normalize(request.type(), request.value());
        if (observables.existsByInvestigationIdAndTypeAndValue(investigationId, value.type(), value.value())) {
            throw new BusinessException(HttpStatus.CONFLICT, "OBSERVABLE_EXISTS",
                    "This " + label(value.type()) + " is already recorded in the investigation.");
        }
        InvestigationObservable observable = observables.save(new InvestigationObservable(investigation, value.type(),
                value.value(), blankToNull(request.note()), user.userId(), clock.instant()));
        journal.record(investigation, user, EventType.OBSERVABLE_ADDED, "INVESTIGATION_OBSERVABLE_ADDED",
                "Observable added: " + value.value() + " (" + label(value.type()) + ")",
                details("observableId", observable.getId(), "type", value.type(), "value", value.value()));
        investigations.flush();
        return queries.observables(user.tenantId(), investigationId).stream()
                .filter(o -> o.id().equals(observable.getId())).findFirst().orElseThrow();
    }

    /** Removing an observable also removes its relationships (ON DELETE CASCADE in V5). */
    @Transactional
    public void removeObservable(UUID investigationId, UUID observableId) {
        CurrentUser user = currentUser.require();
        Investigation investigation = load(user.tenantId(), investigationId);
        investigation.requireOpen("remove observables from");
        InvestigationObservable observable = observables
                .findByIdAndInvestigationIdAndTenantId(observableId, investigationId, user.tenantId())
                .orElseThrow(() -> new ResourceNotFoundException("Observable", observableId));
        observables.delete(observable);
        journal.record(investigation, user, EventType.OBSERVABLE_REMOVED, "INVESTIGATION_OBSERVABLE_REMOVED",
                "Observable removed: " + observable.getValue(),
                details("type", observable.getType(), "value", observable.getValue()));
    }

    /**
     * Turns an observable into a threat-intel indicator (or finds the existing one) and links it to this
     * investigation. Needs investigations.manage and intel.manage (checked by the controller).
     */
    @Transactional
    public PromotionResponse promoteObservable(UUID investigationId, UUID observableId) {
        CurrentUser user = currentUser.require();
        Investigation investigation = load(user.tenantId(), investigationId);
        investigation.requireOpen("promote observables of");
        InvestigationObservable observable = observable(user.tenantId(), investigationId, observableId);
        IndicatorService.Promotion promotion = indicatorService.promote(observable.getType(), observable.getValue(),
                "Investigation " + investigation.getReference());
        links.link(Target.INDICATOR, user.tenantId(), investigationId, promotion.indicatorId(), user.userId(),
                clock.instant());
        journal.record(investigation, user, EventType.OBSERVABLE_PROMOTED, "INVESTIGATION_OBSERVABLE_PROMOTED",
                (promotion.created() ? "Promoted to a new indicator: " : "Linked to the existing indicator: ")
                        + promotion.value(),
                details("indicatorId", promotion.indicatorId(), "created", promotion.created()));
        return new PromotionResponse(promotion.indicatorId(), promotion.value(), promotion.created());
    }

    @Transactional
    public RelationshipResponse addRelationship(UUID investigationId, RelationshipRequest request) {
        CurrentUser user = currentUser.require();
        Investigation investigation = load(user.tenantId(), investigationId);
        investigation.requireOpen("add relationships to");
        if (request.sourceId().equals(request.targetId())) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_RELATIONSHIP",
                    "A relationship needs two different observables.");
        }
        InvestigationObservable source = observable(user.tenantId(), investigationId, request.sourceId());
        InvestigationObservable target = observable(user.tenantId(), investigationId, request.targetId());
        if (relationships.existsBySourceIdAndTargetIdAndRelation(source.getId(), target.getId(), request.relation())) {
            throw new BusinessException(HttpStatus.CONFLICT, "RELATIONSHIP_EXISTS", "This relationship already exists.");
        }
        InvestigationRelationship relationship = relationships.save(new InvestigationRelationship(investigation,
                source.getId(), target.getId(), request.relation(), blankToNull(request.note()), user.userId(),
                clock.instant()));
        journal.record(investigation, user, EventType.RELATIONSHIP_ADDED, "INVESTIGATION_RELATIONSHIP_ADDED",
                source.getValue() + " " + label(request.relation()) + " " + target.getValue(),
                details("relationshipId", relationship.getId(), "relation", request.relation()));
        investigations.flush();
        return queries.relationships(user.tenantId(), investigationId).stream()
                .filter(r -> r.id().equals(relationship.getId())).findFirst().orElseThrow();
    }

    @Transactional
    public void removeRelationship(UUID investigationId, UUID relationshipId) {
        CurrentUser user = currentUser.require();
        Investigation investigation = load(user.tenantId(), investigationId);
        investigation.requireOpen("remove relationships from");
        InvestigationRelationship relationship = relationships
                .findByIdAndInvestigationIdAndTenantId(relationshipId, investigationId, user.tenantId())
                .orElseThrow(() -> new ResourceNotFoundException("Relationship", relationshipId));
        relationships.delete(relationship);
        journal.record(investigation, user, EventType.RELATIONSHIP_REMOVED, "INVESTIGATION_RELATIONSHIP_REMOVED",
                "Relationship removed (" + label(relationship.getRelation()) + ")",
                details("relationshipId", relationshipId, "relation", relationship.getRelation()));
    }

    // ---- evidence and notes --------------------------------------------------------

    @Transactional
    public EvidenceResponse addEvidence(UUID investigationId, EvidenceRequest request) {
        CurrentUser user = currentUser.require();
        Investigation investigation = load(user.tenantId(), investigationId);
        investigation.requireOpen("add evidence to");
        InvestigationEvidence item = evidence.save(new InvestigationEvidence(investigation, request.kind(),
                request.label().trim(), request.value().trim(),
                request.sha256() == null ? null : request.sha256().toLowerCase(), user.userId(), clock.instant()));
        journal.record(investigation, user, EventType.EVIDENCE_ADDED, "INVESTIGATION_EVIDENCE_ADDED",
                "Evidence added: " + item.getLabel() + " (" + label(item.getKind()) + ")",
                details("evidenceId", item.getId()));
        investigations.flush();
        return queries.evidence(user.tenantId(), investigationId).stream()
                .filter(e -> e.id().equals(item.getId())).findFirst().orElseThrow();
    }

    @Transactional
    public NoteResponse addNote(UUID investigationId, String text) {
        CurrentUser user = currentUser.require();
        Investigation investigation = load(user.tenantId(), investigationId);
        investigation.requireOpen("add notes to");
        String body = text.trim();
        InvestigationNote note = notes.save(new InvestigationNote(investigation, user.userId(), body, clock.instant()));
        String preview = body.length() > 120 ? body.substring(0, 117) + "..." : body;
        journal.record(investigation, user, EventType.NOTE_ADDED, "INVESTIGATION_NOTE_ADDED", "Note: " + preview,
                details("noteId", note.getId()));
        investigations.flush();
        return queries.notes(user.tenantId(), investigationId).stream()
                .filter(n -> n.id().equals(note.getId())).findFirst().orElseThrow();
    }

    // ---- helpers -------------------------------------------------------------------

    /** The investigation, or 404 if it is not in the tenant. */
    Investigation load(UUID tenantId, UUID investigationId) {
        return investigations.findByIdAndTenantId(investigationId, tenantId)
                .orElseThrow(() -> new ResourceNotFoundException("Investigation", investigationId));
    }

    private UUID readable(UUID investigationId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, investigationId);
        return tenantId;
    }

    private Investigation loadForUpdate(UUID tenantId, UUID investigationId, Long version) {
        Investigation investigation = load(tenantId, investigationId);
        Conflicts.requireVersion(investigation.getVersion(), version);
        return investigation;
    }

    private InvestigationObservable observable(UUID tenantId, UUID investigationId, UUID observableId) {
        return observables.findByIdAndInvestigationIdAndTenantId(observableId, investigationId, tenantId)
                .orElseThrow(() -> new ResourceNotFoundException("Observable", observableId));
    }

    /** JDBC reads do not trigger Hibernate auto-flush, so pending changes are written first. */
    private InvestigationDetail refreshed(UUID investigationId) {
        investigations.flush();
        return detail(investigationId);
    }

    private static String label(Enum<?> value) {
        return value.name().toLowerCase().replace('_', ' ');
    }

    private static List<UUID> orEmpty(List<UUID> ids) {
        return ids == null ? List.of() : ids;
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }
}

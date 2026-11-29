package com.cybersoc.alert;

import com.cybersoc.alert.AlertDtos.AlertAction;
import com.cybersoc.alert.AlertDtos.AlertDetail;
import com.cybersoc.alert.AlertDtos.AlertEventResponse;
import com.cybersoc.alert.AlertDtos.AlertQuery;
import com.cybersoc.alert.AlertDtos.AlertSummary;
import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.api.PageResponse;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.common.outbox.Outbox;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import com.cybersoc.user.UserDirectoryService;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Alert operations. Every method works inside the caller's tenant (from the JWT); every change writes an alert
 * history entry and an audit row in the same transaction, so the three can never disagree.
 *
 * <p>The incident module uses {@link #linkToIncident} / {@link #unlinkFromIncident} / {@link #forIncident}; it never
 * touches the alert tables directly.
 */
@Service
public class AlertService {

    public static final String AUDIT_TARGET = "alert";

    private final AlertRepository alerts;
    private final AlertEventRepository events;
    private final AlertQueryRepository queries;
    private final UserDirectoryService directory;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final Clock clock;
    private final org.springframework.context.ApplicationEventPublisher publisher;
    private final Outbox outbox;

    public AlertService(AlertRepository alerts, AlertEventRepository events, AlertQueryRepository queries,
                        UserDirectoryService directory, AuditService audit, CurrentUserProvider currentUser, Clock clock,
                        org.springframework.context.ApplicationEventPublisher publisher, Outbox outbox) {
        this.outbox = outbox;
        this.publisher = publisher;
        this.alerts = alerts;
        this.events = events;
        this.queries = queries;
        this.directory = directory;
        this.audit = audit;
        this.currentUser = currentUser;
        this.clock = clock;
    }

    // ---- reads ---------------------------------------------------------------------

    @Transactional(readOnly = true)
    public PageResponse<AlertSummary> search(AlertQuery query) {
        CurrentUser user = currentUser.require();
        return queries.search(user.tenantId(), user.userId(), query);
    }

    @Transactional(readOnly = true)
    public AlertDetail detail(UUID alertId) {
        UUID tenantId = currentUser.require().tenantId();
        AlertQueryRepository.AlertRow row = queries.detail(tenantId, alertId)
                .orElseThrow(() -> new ResourceNotFoundException("Alert", alertId));
        AlertSummary s = row.summary();
        return new AlertDetail(s.id(), s.reference(), s.title(), row.description(), s.severity(), s.status(),
                s.source(), row.integrationName(), s.sourceIp(), s.destinationIp(), s.riskScore(), s.assigneeId(),
                s.assigneeName(), s.incidentId(), s.incidentReference(), row.disposition(), row.resolutionNote(),
                row.occurredAt(), s.detectedAt(), row.closedAt(), row.updatedAt(), row.version(),
                allowedActions(s.status()));
    }

    @Transactional(readOnly = true)
    public List<AlertEventResponse> history(UUID alertId) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, alertId);
        return queries.events(tenantId, alertId);
    }

    @Transactional(readOnly = true)
    public List<AlertSummary> forIncident(UUID tenantId, UUID incidentId) {
        return queries.forIncident(tenantId, incidentId);
    }

    /**
     * References (ALT-000123) of those given alerts that exist in the tenant. Lets other modules (investigations,
     * threat intelligence) validate links without reading the alert tables; missing ids are simply absent.
     */
    @Transactional(readOnly = true)
    public Map<UUID, String> references(UUID tenantId, Collection<UUID> alertIds) {
        Map<UUID, String> references = new HashMap<>();
        if (!alertIds.isEmpty()) {
            alerts.findByTenantIdAndIdIn(tenantId, alertIds).forEach(a -> references.put(a.getId(), a.getReference()));
        }
        return references;
    }

    // ---- alerts raised by other modules ---------------------------------------------

    /**
     * A new alert raised by the platform itself: a deployed detection rule or a threat-hunt finding.
     *
     * @param actorUserId the person who raised it, or null for the detection engine
     * @param origin      audit label of the producer, e.g. "detection_rule" or "hunt"
     */
    public record NewAlert(UUID tenantId, String title, String description, com.cybersoc.common.domain.Severity severity,
                           String source, String sourceIp, String destinationIp, Instant occurredAt, UUID actorUserId,
                           String actorEmail, String origin, String originReference, UUID integrationId) {

        /** A platform alert that no connector produced (detection rule, hunt finding). */
        public NewAlert(UUID tenantId, String title, String description, com.cybersoc.common.domain.Severity severity,
                        String source, String sourceIp, String destinationIp, Instant occurredAt, UUID actorUserId,
                        String actorEmail, String origin, String originReference) {
            this(tenantId, title, description, severity, source, sourceIp, destinationIp, occurredAt, actorUserId,
                    actorEmail, origin, originReference, null);
        }
    }

    /** Outbox event type; the payload of version 1 is {@link AlertRaisedEvent}. */
    public static final String ALERT_RAISED = "alert.raised";

    /**
     * Published after an alert is raised (listeners such as playbook triggers receive it after commit). Carries only
     * display data, so listeners never need to read the alert tables. With the outbox enabled it is stored in the
     * alert's transaction and delivered to the same two consumers with retries.
     */
    public record AlertRaisedEvent(UUID tenantId, UUID alertId, String reference, String title,
                                   com.cybersoc.common.domain.Severity severity, String source, String sourceIp,
                                   String destinationIp, String origin) {}

    public record RaisedAlert(UUID id, String reference) {}

    /** Creates a NEW alert and writes its audit row in the caller's transaction. */
    @Transactional
    public RaisedAlert raise(NewAlert alert) {
        Instant now = clock.instant();
        Instant occurred = alert.occurredAt() == null || alert.occurredAt().isAfter(now) ? now : alert.occurredAt();
        RaisedAlert raised = queries.insert(alert, risk(alert.severity()), occurred, now);
        Map<String, Object> details = new HashMap<>();
        details.put("reference", raised.reference());
        details.put("severity", alert.severity().name());
        details.put("origin", alert.origin());
        if (alert.originReference() != null) {
            details.put("originReference", alert.originReference());
        }
        audit.record(new AuditEvent(alert.tenantId(), alert.actorUserId(), alert.actorEmail(), "ALERT_RAISED",
                AuditLog.Outcome.SUCCESS, AUDIT_TARGET, raised.id().toString(),
                alert.actorUserId() == null ? ClientInfo.unknown() : ClientInfo.current(), details));
        AlertRaisedEvent event = new AlertRaisedEvent(alert.tenantId(), raised.id(), raised.reference(), alert.title(),
                alert.severity(), alert.source(), alert.sourceIp(), alert.destinationIp(), alert.origin());
        if (outbox.publishes()) {
            outbox.append(alert.tenantId(), ALERT_RAISED, 1, raised.id(), raised.id().toString(), event, occurred);
        } else {
            publisher.publishEvent(event);
        }
        return raised;
    }

    private static int risk(com.cybersoc.common.domain.Severity severity) {
        return switch (severity) {
            case CRITICAL -> 90;
            case HIGH -> 70;
            case MEDIUM -> 45;
            case LOW -> 20;
        };
    }

    // ---- analyst actions -----------------------------------------------------------

    @Transactional
    public AlertDetail assign(UUID alertId, UUID assigneeId, Long version) {
        CurrentUser user = currentUser.require();
        Alert alert = loadForUpdate(user.tenantId(), alertId, version);
        UUID previous = alert.getAssigneeId();
        if (Objects.equals(previous, assigneeId)) {
            return detail(alertId);
        }
        String previousName = queries.detail(user.tenantId(), alertId).map(r -> r.summary().assigneeName()).orElse(null);
        Instant now = clock.instant();
        if (assigneeId == null) {
            alert.assign(null, now);
            history(alert, AlertEvent.Type.UNASSIGNED, user, previousName, null, null, now);
        } else {
            UserDirectoryService.Assignee assignee =
                    directory.requireEligible(user.tenantId(), assigneeId, Permissions.ALERTS_ASSIGN);
            alert.assign(assigneeId, now);
            history(alert, AlertEvent.Type.ASSIGNED, user, previousName, assignee.displayName(), null, now);
        }
        auditChange(user, alert, previous == null ? "ALERT_ASSIGNED" : "ALERT_REASSIGNED",
                details("from", str(previous), "to", str(assigneeId)));
        return refreshed(alertId);
    }

    @Transactional
    public AlertDetail start(UUID alertId, Long version) {
        CurrentUser user = currentUser.require();
        Alert alert = loadForUpdate(user.tenantId(), alertId, version);
        UUID previousAssignee = alert.getAssigneeId();
        Instant now = clock.instant();
        alert.start(user.userId(), now);
        if (previousAssignee == null) {
            alerts.flush();
            String name = queries.detail(user.tenantId(), alertId).map(r -> r.summary().assigneeName()).orElse(null);
            history(alert, AlertEvent.Type.ASSIGNED, user, null, name, null, now);
        }
        transition(alert, user, AlertStatus.NEW, null, now);
        return refreshed(alertId);
    }

    @Transactional
    public AlertDetail escalate(UUID alertId, String note, Long version) {
        CurrentUser user = currentUser.require();
        Alert alert = loadForUpdate(user.tenantId(), alertId, version);
        AlertStatus from = alert.getStatus();
        alert.escalate(clock.instant());
        transition(alert, user, from, note, clock.instant());
        return refreshed(alertId);
    }

    @Transactional
    public AlertDetail close(UUID alertId, AlertDisposition disposition, String note, Long version) {
        CurrentUser user = currentUser.require();
        Alert alert = loadForUpdate(user.tenantId(), alertId, version);
        AlertStatus from = alert.getStatus();
        Instant now = clock.instant();
        alert.close(disposition, blankToNull(note), now);
        events.save(new AlertEvent(alert, AlertEvent.Type.STATUS_CHANGED, user.userId(), from.name(),
                AlertStatus.CLOSED.name() + " (" + disposition.name() + ")", blankToNull(note), now));
        auditChange(user, alert, "ALERT_CLOSED", details("from", from.name(), "disposition", disposition.name()));
        return refreshed(alertId);
    }

    @Transactional
    public AlertDetail reopen(UUID alertId, String reason, Long version) {
        CurrentUser user = currentUser.require();
        Alert alert = loadForUpdate(user.tenantId(), alertId, version);
        String previousDisposition = alert.getDisposition() == null ? null : alert.getDisposition().name();
        Instant now = clock.instant();
        alert.reopen(now);
        events.save(new AlertEvent(alert, AlertEvent.Type.STATUS_CHANGED, user.userId(), AlertStatus.CLOSED.name(),
                AlertStatus.IN_PROGRESS.name(), reason, now));
        auditChange(user, alert, "ALERT_REOPENED", details("previousDisposition", previousDisposition));
        return refreshed(alertId);
    }

    @Transactional
    public AlertEventResponse comment(UUID alertId, String text) {
        CurrentUser user = currentUser.require();
        Alert alert = load(user.tenantId(), alertId);
        AlertEvent event = events.save(new AlertEvent(alert, AlertEvent.Type.COMMENT, user.userId(), null, null,
                text.trim(), clock.instant()));
        auditChange(user, alert, "ALERT_COMMENTED", Map.of());
        alerts.flush();
        return queries.events(user.tenantId(), alertId).stream()
                .filter(e -> e.id().equals(event.getId()))
                .findFirst()
                .orElseThrow();
    }

    // ---- incident integration ------------------------------------------------------

    /**
     * Links alerts of the caller's tenant to an incident and escalates the open ones.
     * Unknown ids, ids of another tenant and already-linked alerts are refused (nothing is linked then).
     *
     * @return references of the linked alerts, in request order
     */
    @Transactional
    public List<String> linkToIncident(Collection<UUID> alertIds, UUID incidentId, String incidentReference) {
        CurrentUser user = currentUser.require();
        Set<UUID> requested = new LinkedHashSet<>(alertIds);
        if (requested.isEmpty()) {
            return List.of();
        }
        Map<UUID, Alert> found = new HashMap<>();
        alerts.findByTenantIdAndIdIn(user.tenantId(), requested).forEach(a -> found.put(a.getId(), a));
        List<String> references = new ArrayList<>();
        Instant now = clock.instant();
        for (UUID id : requested) {
            Alert alert = found.get(id);
            if (alert == null) {
                throw new ResourceNotFoundException("Alert", id);
            }
            AlertStatus from = alert.getStatus();
            alert.linkToIncident(incidentId, now);
            history(alert, AlertEvent.Type.LINKED_TO_INCIDENT, user, null, incidentReference, null, now);
            if (from != alert.getStatus()) {
                history(alert, AlertEvent.Type.STATUS_CHANGED, user, from.name(), alert.getStatus().name(),
                        "Escalated to " + incidentReference, now);
            }
            auditChange(user, alert, "ALERT_LINKED_TO_INCIDENT", details("incident", incidentReference));
            references.add(alert.getReference());
        }
        return references;
    }

    /** @return the reference of the unlinked alert */
    @Transactional
    public String unlinkFromIncident(UUID alertId, UUID incidentId, String incidentReference) {
        CurrentUser user = currentUser.require();
        Alert alert = load(user.tenantId(), alertId);
        if (!incidentId.equals(alert.getIncidentId())) {
            throw new ResourceNotFoundException("Linked alert", alertId);
        }
        AlertStatus from = alert.getStatus();
        Instant now = clock.instant();
        alert.unlinkFromIncident(now);
        history(alert, AlertEvent.Type.UNLINKED_FROM_INCIDENT, user, incidentReference, null, null, now);
        if (from != alert.getStatus()) {
            history(alert, AlertEvent.Type.STATUS_CHANGED, user, from.name(), alert.getStatus().name(),
                    "Removed from " + incidentReference, now);
        }
        auditChange(user, alert, "ALERT_UNLINKED_FROM_INCIDENT", details("incident", incidentReference));
        return alert.getReference();
    }

    // ---- helpers -------------------------------------------------------------------

    /** JDBC reads do not trigger Hibernate auto-flush, so pending entity changes are written first. */
    private AlertDetail refreshed(UUID alertId) {
        alerts.flush();
        return detail(alertId);
    }

    private List<AlertAction> allowedActions(AlertStatus status) {
        List<AlertAction> actions = new ArrayList<>();
        boolean canWork = currentUser.hasPermission(Permissions.ALERTS_ASSIGN);
        boolean canClose = currentUser.hasPermission(Permissions.ALERTS_CLOSE);
        if (canWork && status != AlertStatus.CLOSED) {
            actions.add(AlertAction.ASSIGN);
        }
        if (canWork && status == AlertStatus.NEW) {
            actions.add(AlertAction.START);
        }
        if (canWork && (status == AlertStatus.NEW || status == AlertStatus.IN_PROGRESS)) {
            actions.add(AlertAction.ESCALATE);
        }
        if (canClose && status != AlertStatus.CLOSED) {
            actions.add(AlertAction.CLOSE);
        }
        if (canClose && status == AlertStatus.CLOSED) {
            actions.add(AlertAction.REOPEN);
        }
        if (canWork) {
            actions.add(AlertAction.COMMENT);
        }
        return actions;
    }

    private Alert load(UUID tenantId, UUID alertId) {
        return alerts.findByIdAndTenantId(alertId, tenantId)
                .orElseThrow(() -> new ResourceNotFoundException("Alert", alertId));
    }

    private Alert loadForUpdate(UUID tenantId, UUID alertId, Long version) {
        Alert alert = load(tenantId, alertId);
        Conflicts.requireVersion(alert.getVersion(), version);
        return alert;
    }

    private void transition(Alert alert, CurrentUser user, AlertStatus from, String note, Instant now) {
        events.save(new AlertEvent(alert, AlertEvent.Type.STATUS_CHANGED, user.userId(), from.name(),
                alert.getStatus().name(), blankToNull(note), now));
        auditChange(user, alert, "ALERT_STATUS_CHANGED", details("from", from.name(), "to", alert.getStatus().name()));
    }

    private void history(Alert alert, AlertEvent.Type type, CurrentUser user, String from, String to, String note,
                         Instant now) {
        events.save(new AlertEvent(alert, type, user.userId(), from, to, note, now));
    }

    private void auditChange(CurrentUser user, Alert alert, String action, Map<String, Object> details) {
        Map<String, Object> all = new HashMap<>(details);
        all.put("reference", alert.getReference());
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), action, AuditLog.Outcome.SUCCESS,
                AUDIT_TARGET, alert.getId().toString(), ClientInfo.current(), all));
    }

    /** Map.of without null values (absent fields are simply omitted from the audit details). */
    private static Map<String, Object> details(String... keyValues) {
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            if (keyValues[i + 1] != null) {
                map.put(keyValues[i], keyValues[i + 1]);
            }
        }
        return map;
    }

    private static String str(UUID id) {
        return id == null ? null : id.toString();
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }

    static BusinessException noAlerts() {
        return new BusinessException(HttpStatus.BAD_REQUEST, "NO_ALERTS", "Select at least one alert.");
    }
}

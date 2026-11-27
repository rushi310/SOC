package com.cybersoc.incident;

import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.incident.IncidentDtos.ContainmentRequest;
import com.cybersoc.incident.IncidentDtos.ContainmentResponse;
import com.cybersoc.incident.IncidentEnums.EventType;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Approval-controlled containment. Responders request; a different person with {@code containment.approve}
 * approves or rejects; only approved actions can be executed. Execution is SIMULATED (no connectors before Phase 11).
 */
@Service
public class ContainmentService {

    private final ContainmentActionRepository actions;
    private final IncidentService incidents;
    private final IncidentQueryRepository queries;
    private final IncidentJournal journal;
    private final CurrentUserProvider currentUser;
    private final Clock clock;

    public ContainmentService(ContainmentActionRepository actions, IncidentService incidents,
                              IncidentQueryRepository queries, IncidentJournal journal,
                              CurrentUserProvider currentUser, Clock clock) {
        this.actions = actions;
        this.incidents = incidents;
        this.queries = queries;
        this.journal = journal;
        this.currentUser = currentUser;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<ContainmentResponse> list(UUID incidentId) {
        UUID tenantId = currentUser.require().tenantId();
        incidents.load(tenantId, incidentId);
        return queries.containment(tenantId, incidentId);
    }

    @Transactional
    public ContainmentResponse request(UUID incidentId, ContainmentRequest request) {
        CurrentUser user = currentUser.require();
        Incident incident = incidents.load(user.tenantId(), incidentId);
        incident.requireOpen("request containment for");
        ContainmentAction action = actions.save(new ContainmentAction(incident, request.actionType(),
                request.target().trim(), request.reason().trim(), user.userId(), clock.instant()));
        journal.record(incident, user, EventType.CONTAINMENT_REQUESTED, "CONTAINMENT_REQUESTED",
                "Containment requested: " + describe(action) + " (awaiting approval)",
                IncidentService.details("actionId", action.getId(), "type", action.getActionType(), "target", action.getTarget()));
        return response(user, incidentId, action.getId());
    }

    @Transactional
    public ContainmentResponse approve(UUID incidentId, UUID actionId, String note) {
        CurrentUser user = currentUser.require();
        Incident incident = incidents.load(user.tenantId(), incidentId);
        ContainmentAction action = load(user, incidentId, actionId);
        action.approve(user.userId(), blankToNull(note), clock.instant());
        journal.record(incident, user, EventType.CONTAINMENT_APPROVED, "CONTAINMENT_APPROVED",
                "Containment approved: " + describe(action), IncidentService.details("actionId", actionId, "note", note));
        return response(user, incidentId, actionId);
    }

    @Transactional
    public ContainmentResponse reject(UUID incidentId, UUID actionId, String note) {
        CurrentUser user = currentUser.require();
        Incident incident = incidents.load(user.tenantId(), incidentId);
        ContainmentAction action = load(user, incidentId, actionId);
        action.reject(user.userId(), note.trim(), clock.instant());
        journal.record(incident, user, EventType.CONTAINMENT_REJECTED, "CONTAINMENT_REJECTED",
                "Containment rejected: " + describe(action) + ": " + note.trim(),
                IncidentService.details("actionId", actionId));
        return response(user, incidentId, actionId);
    }

    @Transactional
    public ContainmentResponse execute(UUID incidentId, UUID actionId) {
        CurrentUser user = currentUser.require();
        Incident incident = incidents.load(user.tenantId(), incidentId);
        incident.requireOpen("execute containment for");
        ContainmentAction action = load(user, incidentId, actionId);
        action.executeSimulated(user.userId(), clock.instant());
        journal.record(incident, user, EventType.CONTAINMENT_EXECUTED, "CONTAINMENT_EXECUTED",
                "SIMULATED execution recorded: " + describe(action),
                IncidentService.details("actionId", actionId, "simulated", true));
        return response(user, incidentId, actionId);
    }

    @Transactional
    public ContainmentResponse cancel(UUID incidentId, UUID actionId) {
        CurrentUser user = currentUser.require();
        Incident incident = incidents.load(user.tenantId(), incidentId);
        ContainmentAction action = load(user, incidentId, actionId);
        action.cancel(clock.instant());
        journal.record(incident, user, EventType.CONTAINMENT_CANCELLED, "CONTAINMENT_CANCELLED",
                "Containment cancelled: " + describe(action), IncidentService.details("actionId", actionId));
        return response(user, incidentId, actionId);
    }

    private ContainmentAction load(CurrentUser user, UUID incidentId, UUID actionId) {
        return actions.findByIdAndIncidentIdAndTenantId(actionId, incidentId, user.tenantId())
                .orElseThrow(() -> new ResourceNotFoundException("Containment action", actionId));
    }

    private ContainmentResponse response(CurrentUser user, UUID incidentId, UUID actionId) {
        actions.flush();
        return queries.containment(user.tenantId(), incidentId).stream()
                .filter(a -> a.id().equals(actionId)).findFirst().orElseThrow();
    }

    private static String describe(ContainmentAction action) {
        return action.getActionType() + " " + action.getTarget();
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }
}

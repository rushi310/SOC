package com.cybersoc.incident;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.incident.IncidentEnums.Category;
import com.cybersoc.incident.IncidentEnums.ContainmentStatus;
import com.cybersoc.incident.IncidentEnums.ContainmentType;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Incident lifecycle, SLA and the containment approval rules, without a database. */
class IncidentLifecycleTest {

    private static final Instant NOW = Instant.parse("2026-11-27T10:00:00Z");

    @ParameterizedTest(name = "{0} -> {1} allowed={2}")
    @CsvSource({
            "OPEN, INVESTIGATING, true", "OPEN, CLOSED, false", "OPEN, CONTAINED, false",
            "INVESTIGATING, CONTAINED, true", "INVESTIGATING, IN_REVIEW, true", "INVESTIGATING, ERADICATED, false",
            "CONTAINED, ERADICATED, true", "CONTAINED, INVESTIGATING, true",
            "ERADICATED, RECOVERED, true", "RECOVERED, IN_REVIEW, true",
            "IN_REVIEW, CLOSED, true", "IN_REVIEW, INVESTIGATING, true",
            "CLOSED, INVESTIGATING, true", "CLOSED, OPEN, false"
    })
    void transitionTable(IncidentStatus from, IncidentStatus to, boolean allowed) {
        assertThat(from.canMoveTo(to)).isEqualTo(allowed);
    }

    @Test
    void slaFollowsSeverityFromTheOpeningTime() {
        Incident incident = new Incident(UUID.randomUUID(), "x", null, Severity.CRITICAL, Category.MALWARE,
                null, null, NOW);
        assertThat(incident.getSlaDueAt()).isEqualTo(NOW.plus(Duration.ofHours(4)));

        incident.classify(null, null, Severity.LOW, null, NOW.plusSeconds(60));

        assertThat(incident.getSlaDueAt()).isEqualTo(NOW.plus(Duration.ofDays(7)));
    }

    @Test
    void closingRequiresAResolutionSummaryAndSetsResolvedAt() {
        Incident incident = Incident.forTest(IncidentStatus.IN_REVIEW);

        assertThatThrownBy(() -> incident.transitionTo(IncidentStatus.CLOSED, " ", NOW))
                .extracting("code").isEqualTo("RESOLUTION_REQUIRED");

        incident.transitionTo(IncidentStatus.CLOSED, "Root cause fixed", NOW);
        assertThat(incident.getStatus()).isEqualTo(IncidentStatus.CLOSED);
        assertThat(incident.getResolvedAt()).isEqualTo(NOW);
    }

    @Test
    void reopeningClearsTheResolutionTime() {
        Incident incident = Incident.forTest(IncidentStatus.CLOSED);

        incident.transitionTo(IncidentStatus.INVESTIGATING, null, NOW);

        assertThat(incident.getResolvedAt()).isNull();
    }

    @Test
    void invalidTransitionIsRefused() {
        assertThatThrownBy(() -> Incident.forTest(IncidentStatus.OPEN).transitionTo(IncidentStatus.RECOVERED, null, NOW))
                .extracting("code").isEqualTo("INVALID_TRANSITION");
    }

    @Test
    void closedIncidentCannotBeEdited() {
        assertThatThrownBy(() -> Incident.forTest(IncidentStatus.CLOSED).assign(UUID.randomUUID(), NOW))
                .extracting("code").isEqualTo("INVALID_TRANSITION");
    }

    // ---- containment -----------------------------------------------------------------

    private static ContainmentAction requestedBy(UUID requester) {
        return new ContainmentAction(Incident.forTest(IncidentStatus.INVESTIGATING), ContainmentType.ISOLATE_HOST,
                "ws-042", "Active ransomware", requester, NOW);
    }

    @Test
    void requesterCannotApproveTheirOwnAction() {
        UUID responder = UUID.randomUUID();
        ContainmentAction action = requestedBy(responder);

        assertThatThrownBy(() -> action.approve(responder, null, NOW))
                .extracting("code").isEqualTo("SELF_APPROVAL_FORBIDDEN");
        assertThat(action.getStatus()).isEqualTo(ContainmentStatus.PENDING_APPROVAL);
    }

    @Test
    void onlyApprovedActionsCanBeExecutedAndExecutionIsSimulated() {
        ContainmentAction action = requestedBy(UUID.randomUUID());
        UUID manager = UUID.randomUUID();

        assertThatThrownBy(() -> action.executeSimulated(manager, NOW))
                .extracting("code").isEqualTo("CONTAINMENT_NOT_APPROVED");

        action.approve(manager, "Go", NOW);
        action.executeSimulated(manager, NOW);
        assertThat(action.getStatus()).isEqualTo(ContainmentStatus.EXECUTED);
    }

    @Test
    void rejectedActionCannotBeApprovedOrCancelled() {
        ContainmentAction action = requestedBy(UUID.randomUUID());
        action.reject(UUID.randomUUID(), "Too disruptive", NOW);

        assertThatThrownBy(() -> action.approve(UUID.randomUUID(), null, NOW))
                .extracting("code").isEqualTo("INVALID_TRANSITION");
        assertThatThrownBy(() -> action.cancel(NOW)).extracting("code").isEqualTo("INVALID_TRANSITION");
    }

    @Test
    void approvedActionCanStillBeCancelled() {
        ContainmentAction action = requestedBy(UUID.randomUUID());
        action.approve(UUID.randomUUID(), null, NOW);

        action.cancel(NOW);

        assertThat(action.getStatus()).isEqualTo(ContainmentStatus.CANCELLED);
    }
}

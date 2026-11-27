package com.cybersoc.alert;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.exception.BusinessException;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** The alert state machine, without a database. */
class AlertLifecycleTest {

    private static final Instant NOW = Instant.parse("2026-11-27T10:00:00Z");
    private static final UUID ANALYST = UUID.randomUUID();

    private static Alert alert(AlertStatus status) {
        return Alert.forTest(UUID.randomUUID(), "ALT-000001", status);
    }

    @Test
    void startingAnUnassignedAlertAssignsItToTheAnalyst() {
        Alert alert = alert(AlertStatus.NEW);

        alert.start(ANALYST, NOW);

        assertThat(alert.getStatus()).isEqualTo(AlertStatus.IN_PROGRESS);
        assertThat(alert.getAssigneeId()).isEqualTo(ANALYST);
    }

    @Test
    void startingKeepsAnExistingAssignee() {
        Alert alert = alert(AlertStatus.NEW);
        UUID other = UUID.randomUUID();
        alert.assign(other, NOW);

        alert.start(ANALYST, NOW);

        assertThat(alert.getAssigneeId()).isEqualTo(other);
    }

    @ParameterizedTest
    @EnumSource(value = AlertStatus.class, names = {"IN_PROGRESS", "ESCALATED", "CLOSED"})
    void onlyNewAlertsCanBeStarted(AlertStatus status) {
        assertThatThrownBy(() -> alert(status).start(ANALYST, NOW))
                .isInstanceOf(BusinessException.class)
                .extracting("code").isEqualTo("INVALID_TRANSITION");
    }

    @Test
    void closingRecordsTheDispositionAndClosingTime() {
        Alert alert = alert(AlertStatus.IN_PROGRESS);

        alert.close(AlertDisposition.FALSE_POSITIVE, "Tuning needed", NOW);

        assertThat(alert.getStatus()).isEqualTo(AlertStatus.CLOSED);
        assertThat(alert.getDisposition()).isEqualTo(AlertDisposition.FALSE_POSITIVE);
        assertThat(alert.getClosedAt()).isEqualTo(NOW);
    }

    @Test
    void closingWithoutADispositionIsRefused() {
        assertThatThrownBy(() -> alert(AlertStatus.NEW).close(null, null, NOW))
                .extracting("code").isEqualTo("DISPOSITION_REQUIRED");
    }

    @Test
    void reopeningClearsTheTriageOutcome() {
        Alert alert = alert(AlertStatus.CLOSED);

        alert.reopen(NOW);

        assertThat(alert.getStatus()).isEqualTo(AlertStatus.IN_PROGRESS);
        assertThat(alert.getDisposition()).isNull();
        assertThat(alert.getClosedAt()).isNull();
    }

    @Test
    void closedAlertsCannotBeAssignedEscalatedOrClosedAgain() {
        Alert alert = alert(AlertStatus.CLOSED);

        assertThatThrownBy(() -> alert.assign(ANALYST, NOW)).extracting("code").isEqualTo("INVALID_TRANSITION");
        assertThatThrownBy(() -> alert.escalate(NOW)).extracting("code").isEqualTo("INVALID_TRANSITION");
        assertThatThrownBy(() -> alert.close(AlertDisposition.DUPLICATE, null, NOW))
                .extracting("code").isEqualTo("INVALID_TRANSITION");
    }

    @Test
    void linkingEscalatesOpenAlertsAndRefusesASecondIncident() {
        Alert alert = alert(AlertStatus.NEW);
        UUID incident = UUID.randomUUID();

        alert.linkToIncident(incident, NOW);

        assertThat(alert.getStatus()).isEqualTo(AlertStatus.ESCALATED);
        assertThat(alert.getIncidentId()).isEqualTo(incident);
        assertThatThrownBy(() -> alert.linkToIncident(UUID.randomUUID(), NOW))
                .extracting("code").isEqualTo("ALERT_ALREADY_LINKED");
    }

    @Test
    void linkingAClosedAlertKeepsItsOutcome() {
        Alert alert = alert(AlertStatus.CLOSED);

        alert.linkToIncident(UUID.randomUUID(), NOW);

        assertThat(alert.getStatus()).isEqualTo(AlertStatus.CLOSED);
    }

    @Test
    void unlinkingReturnsAnEscalatedAlertToTheQueue() {
        Alert alert = alert(AlertStatus.NEW);
        alert.linkToIncident(UUID.randomUUID(), NOW);

        alert.unlinkFromIncident(NOW);

        assertThat(alert.getStatus()).isEqualTo(AlertStatus.IN_PROGRESS);
        assertThat(alert.getIncidentId()).isNull();
    }
}

package com.cybersoc.hunting;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.hunting.HuntDtos.DayCount;
import com.cybersoc.hunting.HuntEnums.HuntStatus;
import com.cybersoc.hunting.HuntEnums.Outcome;
import com.cybersoc.telemetry.TelemetryDtos.EventRow;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class HuntRulesTest {

    private static final Instant NOW = Instant.parse("2026-11-27T10:00:00Z");

    @Test
    void concludingNeedsAnOutcomeAndAConclusionAndMakesTheHuntReadOnly() {
        Hunt hunt = Hunt.forTest(HuntStatus.ACTIVE);
        assertThatThrownBy(() -> hunt.conclude(Outcome.NO_FINDINGS, " ", NOW))
                .isInstanceOf(BusinessException.class).hasMessageContaining("written conclusion");

        hunt.conclude(Outcome.THREAT_FOUND, " found it ", NOW);
        assertThat(hunt.getStatus()).isEqualTo(HuntStatus.CONCLUDED);
        assertThatThrownBy(() -> hunt.ran(NOW)).isInstanceOf(BusinessException.class);
        assertThatThrownBy(() -> hunt.update("t", null, null, NOW)).isInstanceOf(BusinessException.class);

        hunt.reopen(NOW);
        assertThat(hunt.getStatus()).isEqualTo(HuntStatus.ACTIVE);
        assertThat(hunt.getOutcome()).isNull();
        assertThatThrownBy(() -> hunt.reopen(NOW)).hasMessageContaining("Cannot reopen");
    }

    @Test
    void eventsAreDescribedForAlerts() {
        EventRow event = new EventRow(UUID.randomUUID(), NOW, "NETWORK", "SIM-Firewall", "ALLOWED", "srv-db-01", null,
                "10.20.3.15", "192.0.2.80", 443, "TCP", 786432000L, "rclone.exe", null, null, null, null, null, null,
                null, true);

        assertThat(HuntService.describe(event)).isEqualTo(
                "network, host srv-db-01, process rclone.exe, from 10.20.3.15, to 192.0.2.80:443, at 2026-11-27T10:00:00Z");
    }

    @Test
    void dashboardDaysAreFilledWithZeros() {
        LocalDate today = LocalDate.of(2026, 11, 27);
        List<DayCount> filled = HuntingDashboardService.fill(List.of(new DayCount(today.minusDays(1), 4)), today, 3);

        assertThat(filled).extracting(DayCount::count).containsExactly(0L, 4L, 0L);
        assertThat(filled.get(2).day()).isEqualTo(today);
    }
}

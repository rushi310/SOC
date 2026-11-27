package com.cybersoc.dashboard;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class DashboardServiceTest {

    private static final Instant NOW = Instant.parse("2026-11-26T15:30:00Z");

    private final DashboardQueryRepository queries = mock(DashboardQueryRepository.class);
    private final DashboardService service = new DashboardService(queries, Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void changePercentIsRoundedToOneDecimal() {
        assertThat(DashboardService.kpi(61, 58).changePercent()).isEqualTo(5.2);
        assertThat(DashboardService.kpi(4, 6).changePercent()).isEqualTo(-33.3);
        assertThat(DashboardService.kpi(10, 10).changePercent()).isEqualTo(0.0);
    }

    @Test
    void changePercentIsNullWhenThereIsNothingToCompareWith() {
        assertThat(DashboardService.kpi(7, 0).changePercent()).isNull();
    }

    @Test
    void sevenDayTrendStartsAtUtcMidnightSixDaysAgoAndEndsAtTodaysMidnight() {
        UUID tenant = UUID.randomUUID();

        service.alertTrend(tenant, 7);

        verify(queries).dailyAlertTrend(eq(tenant),
                eq(Instant.parse("2026-11-20T00:00:00Z")), eq(Instant.parse("2026-11-26T00:00:00Z")));
    }

    @Test
    void severityWindowIsRelativeToNow() {
        UUID tenant = UUID.randomUUID();

        service.severityDistribution(tenant, 24);

        verify(queries).severityDistribution(eq(tenant), eq(Instant.parse("2026-11-25T15:30:00Z")));
    }
}

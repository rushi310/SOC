package com.cybersoc.hunting;

import com.cybersoc.hunting.HuntDtos.Dashboard;
import com.cybersoc.hunting.HuntDtos.DayCount;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.telemetry.TelemetryService;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Hunting dashboard: hunt activity, telemetry volume (SIMULATED), recent runs and hunted ATT&CK techniques. */
@Service
public class HuntingDashboardService {

    private final HuntQueryRepository queries;
    private final TelemetryService telemetry;
    private final CurrentUserProvider currentUser;
    private final Clock clock;

    public HuntingDashboardService(HuntQueryRepository queries, TelemetryService telemetry,
                                   CurrentUserProvider currentUser, Clock clock) {
        this.queries = queries;
        this.telemetry = telemetry;
        this.currentUser = currentUser;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public Dashboard dashboard() {
        UUID tenantId = currentUser.require().tenantId();
        Instant now = clock.instant();
        LocalDate today = now.atZone(ZoneOffset.UTC).toLocalDate();
        Instant weekStart = today.minusDays(6).atStartOfDay(ZoneOffset.UTC).toInstant();
        Instant fortnightStart = today.minusDays(13).atStartOfDay(ZoneOffset.UTC).toInstant();

        List<DayCount> runsByDay = fill(queries.runsByDay(tenantId, weekStart), today, 7);
        Map<LocalDate, Long> volume = telemetry.dailyVolume(tenantId, fortnightStart);
        List<DayCount> telemetryByDay = fill(volume.entrySet().stream()
                .map(e -> new DayCount(e.getKey(), e.getValue())).toList(), today, 14);
        return new Dashboard(queries.counts(tenantId), runsByDay.stream().mapToLong(DayCount::count).sum(),
                queries.linkCount(tenantId, "alerts"), queries.linkCount(tenantId, "investigations"), runsByDay,
                telemetry.volumeByType(tenantId, now.minus(Duration.ofHours(24))), telemetryByDay,
                queries.recentRuns(tenantId, 8), queries.techniqueFocus(tenantId, 12), true);
    }

    /** One entry per day for the last {@code days} days (zero where there is no data), oldest first. */
    static List<DayCount> fill(List<DayCount> counts, LocalDate today, int days) {
        List<DayCount> filled = new ArrayList<>();
        for (int i = days - 1; i >= 0; i--) {
            LocalDate day = today.minusDays(i);
            filled.add(new DayCount(day, counts.stream().filter(c -> c.day().equals(day))
                    .mapToLong(DayCount::count).sum()));
        }
        return filled;
    }
}

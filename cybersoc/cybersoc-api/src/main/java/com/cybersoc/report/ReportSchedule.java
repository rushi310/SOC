package com.cybersoc.report;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.report.ReportDtos.Schedule;
import java.time.DayOfWeek;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.time.temporal.TemporalAdjusters;
import org.springframework.http.HttpStatus;

/** Next run times of scheduled reports, in UTC. Pure: tests pin {@code after}. */
public final class ReportSchedule {

    private ReportSchedule() {}

    /** Validates the schedule fields; returns the day to store (null for NONE and DAILY). */
    public static Integer validate(Schedule schedule, int hour, Integer day) {
        if (hour < 0 || hour > 23) {
            throw invalid("The hour must be between 0 and 23 (UTC).");
        }
        return switch (schedule) {
            case NONE, DAILY -> null;
            case WEEKLY -> {
                if (day == null || day < 1 || day > 7) {
                    throw invalid("Weekly reports need a day of the week (1 = Monday … 7 = Sunday).");
                }
                yield day;
            }
            case MONTHLY -> {
                if (day == null || day < 1 || day > 28) {
                    throw invalid("Monthly reports need a day of the month between 1 and 28.");
                }
                yield day;
            }
        };
    }

    /** The first run strictly after {@code after}, or null when the report is not scheduled. */
    public static Instant next(Schedule schedule, int hour, Integer day, Instant after) {
        if (schedule == Schedule.NONE) {
            return null;
        }
        ZonedDateTime from = after.atZone(ZoneOffset.UTC);
        ZonedDateTime candidate = from.truncatedTo(ChronoUnit.DAYS).withHour(hour);
        switch (schedule) {
            case DAILY -> {
                if (!candidate.isAfter(from)) {
                    candidate = candidate.plusDays(1);
                }
            }
            case WEEKLY -> {
                candidate = candidate.with(TemporalAdjusters.nextOrSame(DayOfWeek.of(day)));
                if (!candidate.isAfter(from)) {
                    candidate = candidate.plusWeeks(1);
                }
            }
            case MONTHLY -> {
                candidate = candidate.withDayOfMonth(day);
                if (!candidate.isAfter(from)) {
                    candidate = candidate.plusMonths(1).withDayOfMonth(day);
                }
            }
            default -> throw new IllegalStateException();
        }
        return candidate.toInstant();
    }

    private static BusinessException invalid(String message) {
        return new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_SCHEDULE", message);
    }
}

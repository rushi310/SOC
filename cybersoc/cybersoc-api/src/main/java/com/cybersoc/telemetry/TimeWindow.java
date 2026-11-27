package com.cybersoc.telemetry;

import com.cybersoc.common.exception.BusinessException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.springframework.http.HttpStatus;

/** The time range a query runs over: defaults to the last 7 days, at most 31 days, never in the future. */
public record TimeWindow(Instant from, Instant to) {

    public static final Duration DEFAULT = Duration.ofDays(7);
    public static final Duration MAX = Duration.ofDays(31);

    public static TimeWindow resolve(Instant from, Instant to, Clock clock) {
        Instant now = clock.instant();
        Instant end = to == null || to.isAfter(now) ? now : to;
        Instant start = from == null ? end.minus(DEFAULT) : from;
        if (!start.isBefore(end)) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_TIME_RANGE", "'from' must be before 'to'.");
        }
        if (Duration.between(start, end).compareTo(MAX) > 0) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_TIME_RANGE",
                    "A query can cover at most " + MAX.toDays() + " days.");
        }
        return new TimeWindow(start, end);
    }
}

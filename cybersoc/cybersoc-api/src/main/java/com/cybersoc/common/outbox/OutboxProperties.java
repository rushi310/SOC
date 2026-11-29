package com.cybersoc.common.outbox;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Two switches, both off by default. With publishing off, producers use the in-memory events they always used. To turn
 * the outbox off again, stop publishing first and keep dispatching until no delivery is pending.
 *
 * @param publishEnabled  producers write events to the outbox instead of publishing them in memory
 * @param dispatchEnabled this instance delivers outbox events
 * @param claimTimeout    a delivery whose worker died is taken over after this time
 * @param maxAttempts     afterwards the delivery is DEAD and kept for an operator
 * @param retention       completed events are deleted after this time
 */
@ConfigurationProperties("cybersoc.outbox")
public record OutboxProperties(
        @DefaultValue("false") boolean publishEnabled,
        @DefaultValue("false") boolean dispatchEnabled,
        @DefaultValue("100") int batchSize,
        @DefaultValue("30s") Duration claimTimeout,
        @DefaultValue("10") int maxAttempts,
        @DefaultValue("5s") Duration firstBackoff,
        @DefaultValue("15m") Duration maxBackoff,
        @DefaultValue("7d") Duration retention) {

    public OutboxProperties {
        if (batchSize < 1 || maxAttempts < 1 || !positive(claimTimeout) || !positive(firstBackoff)
                || !positive(maxBackoff) || !positive(retention)) {
            throw new IllegalArgumentException("cybersoc.outbox: sizes, attempts and durations must be positive");
        }
    }

    private static boolean positive(Duration d) {
        return !d.isNegative() && !d.isZero();
    }

    /** Exponential: first, 2x, 4x ... up to the maximum. */
    Duration backoff(int attempts) {
        Duration delay = firstBackoff.multipliedBy(1L << Math.min(20, Math.max(0, attempts - 1)));
        return delay.compareTo(maxBackoff) > 0 ? maxBackoff : delay;
    }
}

package com.cybersoc.security;

import java.time.Duration;
import java.time.Instant;

/**
 * Fixed-window hit counters. {@link DatabaseRateLimitStore} (default) is shared by every API instance;
 * {@link InMemoryRateLimitStore} counts per instance and is meant for tests and single-node development only
 * ({@code cybersoc.security.rate-limit.store=memory}).
 */
public interface RateLimitStore {

    /** Counts one hit for {@code key} and returns the number of hits in the current window, including this one. */
    int hit(String key, Instant now, Duration window);
}

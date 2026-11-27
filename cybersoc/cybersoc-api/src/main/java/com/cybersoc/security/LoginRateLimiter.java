package com.cybersoc.security;

import com.cybersoc.common.exception.BusinessException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/**
 * Fixed-window limiter for login attempts per client IP (default 10 per minute).
 * Complements the per-account lockout: lockout stops guessing one account's password,
 * this stops one client spraying many accounts.
 *
 * <p>In-memory, so limits are per API instance. With several replicas (Phase 15) move this to
 * a shared store such as Redis or the ingress rate limiter.
 */
@Component
public class LoginRateLimiter {

    private static final Duration WINDOW = Duration.ofMinutes(1);
    private static final int CLEANUP_THRESHOLD = 10_000;

    private record Window(Instant start, int count) {}

    private final ConcurrentHashMap<String, Window> windows = new ConcurrentHashMap<>();
    private final int limit;
    private final Clock clock;

    public LoginRateLimiter(SecurityProperties properties, Clock clock) {
        this.limit = properties.login().rateLimitPerMinute();
        this.clock = clock;
    }

    /** Counts one attempt for {@code key}; throws 429 RATE_LIMITED once the window's limit is exceeded. */
    public void check(String key) {
        Instant now = clock.instant();
        String bucket = key == null ? "unknown" : key;
        // compute() is atomic per key, so concurrent attempts cannot both slip under the limit.
        Window window = windows.compute(bucket, (k, current) ->
                current == null || !now.isBefore(current.start().plus(WINDOW))
                        ? new Window(now, 1)
                        : new Window(current.start(), current.count() + 1));
        if (windows.size() > CLEANUP_THRESHOLD) {
            windows.entrySet().removeIf(e -> !now.isBefore(e.getValue().start().plus(WINDOW)));
        }
        if (window.count() > limit) {
            throw new BusinessException(HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMITED",
                    "Too many sign-in attempts. Please wait a minute and try again.");
        }
    }
}

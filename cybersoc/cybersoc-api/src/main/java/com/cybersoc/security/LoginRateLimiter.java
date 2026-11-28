package com.cybersoc.security;

import java.time.Clock;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Sign-in and password-link attempts per client IP (default 10 per minute), counted in the shared store so the limit
 * holds across every API replica. Complements the per-account lockout: lockout stops guessing one account's password,
 * this stops one client spraying many accounts. The client IP is the TCP peer, or the X-Forwarded-For entry added by
 * a trusted proxy (prod: server.forward-headers-strategy=native with internal-proxies); clients cannot spoof it.
 */
@Component
public class LoginRateLimiter {

    private final RateLimiter limiter;
    private final int limit;

    @Autowired
    public LoginRateLimiter(SecurityProperties properties, RateLimiter limiter) {
        this.limiter = limiter;
        this.limit = properties.login().rateLimitPerMinute();
    }

    /** Unit tests: per-instance counters. */
    public LoginRateLimiter(SecurityProperties properties, Clock clock) {
        this(properties, new RateLimiter(new InMemoryRateLimitStore(), clock, null));
    }

    /** Counts one attempt for {@code clientIp}; throws 429 RATE_LIMITED once the window's limit is exceeded. */
    public void check(String clientIp) {
        limiter.check("login", clientIp, limit, "Too many sign-in attempts. Please wait a minute and try again.");
    }
}

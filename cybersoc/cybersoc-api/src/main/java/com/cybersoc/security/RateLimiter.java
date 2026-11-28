package com.cybersoc.security;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.scheduling.JobLocks;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.util.HexFormat;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;

/**
 * Fixed one-minute windows per scope and key, e.g. {@code login:<client ip>} or {@code ingest:<token hash>}.
 * Exceeding the limit answers 429 RATE_LIMITED (Problem Details). Keys are hashed, so client IPs and tokens are
 * never stored in clear text in the counters table.
 */
public class RateLimiter {

    public static final Duration WINDOW = Duration.ofMinutes(1);

    private final RateLimitStore store;
    private final Clock clock;
    private final JobLocks jobLocks;

    public RateLimiter(RateLimitStore store, Clock clock, JobLocks jobLocks) {
        this.store = store;
        this.clock = clock;
        this.jobLocks = jobLocks;
    }

    /** Counts one request; throws 429 once {@code limitPerMinute} is exceeded in the current window. */
    public void check(String scope, String key, int limitPerMinute, String message) {
        int hits = store.hit(scope + ":" + digest(key == null ? "unknown" : key), clock.instant(), WINDOW);
        if (hits > limitPerMinute) {
            throw new BusinessException(HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMITED", message);
        }
    }

    /** Every 10 minutes, on one instance: drop windows older than an hour. */
    @Scheduled(initialDelayString = "PT2M", fixedDelayString = "PT10M")
    public void purge() {
        if (store instanceof DatabaseRateLimitStore database && jobLocks != null) {
            jobLocks.runExclusive("rate-limit-purge", Duration.ofMinutes(10), Duration.ofMinutes(9),
                    () -> database.purgeOlderThan(Duration.ofHours(1)));
        }
    }

    static String digest(String key) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash, 0, 16); // 128 bits: collisions are irrelevant for counters
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}

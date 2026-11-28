package com.cybersoc.security;

import com.cybersoc.common.scheduling.JobLocks;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;

/** {@code cybersoc.security.rate-limit.store}: {@code database} (default, shared by all replicas) or {@code memory}. */
@Configuration
public class RateLimitConfig {

    @Bean
    RateLimitStore rateLimitStore(@Value("${cybersoc.security.rate-limit.store:database}") String store,
                                  NamedParameterJdbcTemplate jdbc, Clock clock) {
        return switch (store) {
            case "database" -> new DatabaseRateLimitStore(jdbc, clock);
            case "memory" -> new InMemoryRateLimitStore();
            default -> throw new IllegalStateException(
                    "cybersoc.security.rate-limit.store must be 'database' or 'memory', not '" + store + "'");
        };
    }

    @Bean
    RateLimiter rateLimiter(RateLimitStore store, Clock clock, JobLocks jobLocks) {
        return new RateLimiter(store, clock, jobLocks);
    }
}

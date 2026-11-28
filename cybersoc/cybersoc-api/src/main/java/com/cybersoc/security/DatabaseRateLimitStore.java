package com.cybersoc.security;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;

/**
 * Counters in the UNLOGGED table {@code rate_limit_buckets}, shared by every API instance: one atomic upsert per hit
 * (row lock on one key; no read-modify-write race). Used for sign-in, password links and ingestion.
 * PostgreSQL is already a hard dependency, so this needs no Redis; a very high request rate would move it there.
 */
public class DatabaseRateLimitStore implements RateLimitStore {

    private final NamedParameterJdbcTemplate jdbc;
    private final Clock clock;

    public DatabaseRateLimitStore(NamedParameterJdbcTemplate jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    @Override
    public int hit(String key, Instant now, Duration window) {
        Integer hits = jdbc.queryForObject("""
                INSERT INTO rate_limit_buckets (bucket_key, window_start, hits) VALUES (:key, :now, 1)
                ON CONFLICT (bucket_key) DO UPDATE SET
                    window_start = CASE WHEN rate_limit_buckets.window_start <= :expired THEN :now
                                        ELSE rate_limit_buckets.window_start END,
                    hits = CASE WHEN rate_limit_buckets.window_start <= :expired THEN 1
                                ELSE rate_limit_buckets.hits + 1 END
                RETURNING hits""", new MapSqlParameterSource("key", key).addValue("now", Timestamp.from(now))
                .addValue("expired", Timestamp.from(now.minus(window))), Integer.class);
        return hits == null ? 1 : hits;
    }

    /** Removes windows that ended long ago (called by {@link RateLimiter#purge}). */
    public int purgeOlderThan(Duration age) {
        return jdbc.update("DELETE FROM rate_limit_buckets WHERE window_start < :cutoff",
                new MapSqlParameterSource("cutoff", Timestamp.from(clock.instant().minus(age))));
    }
}

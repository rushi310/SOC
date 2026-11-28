package com.cybersoc.common.scheduling;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Cluster-wide mutual exclusion for background jobs, so several API replicas can run behind a load balancer without
 * every replica evaluating detections, generating scheduled reports or retrying playbooks at the same time.
 *
 * <p>A job holds a <b>lease</b> in {@code scheduler_locks}: one atomic upsert takes the row only if the previous lease
 * has ended. The lease ends at {@code lockAtMost} even if the holder dies (crash, pod eviction), so a job can never be
 * blocked forever; it is held for at least {@code lockAtLeast} after a successful run, so replicas whose fixed-delay
 * timers fire a moment later do not run the job again. Clocks of the replicas must be roughly in sync (NTP); the
 * margins are seconds, not milliseconds.
 *
 * <p>Jobs that process rows still use {@code FOR UPDATE SKIP LOCKED} where they had it: the lease prevents duplicate
 * runs, the row locks keep a run that overlaps a lease expiry correct.
 */
@Component
public class JobLocks {

    private static final Logger log = LoggerFactory.getLogger(JobLocks.class);

    /** What happened to one scheduled invocation. */
    public enum Outcome { RAN, SKIPPED_LOCKED, FAILED }

    /** One row of scheduler_locks, for the system status page. */
    public record JobState(String name, Instant lockedAt, Instant lockedUntil, String lockedBy, Instant lastFinishedAt,
                           String lastOutcome) {}

    private final NamedParameterJdbcTemplate jdbc;
    private final Clock clock;
    private final String instanceId;
    private final java.util.Set<String> misconfigured = java.util.concurrent.ConcurrentHashMap.newKeySet();

    public JobLocks(NamedParameterJdbcTemplate jdbc, Clock clock,
                    @Value("${cybersoc.instance-id:${HOSTNAME:local}}") String instance) {
        this.jdbc = jdbc;
        this.clock = clock;
        // A restarted pod keeps its host name; the suffix tells its leases apart from those of its previous life.
        this.instanceId = truncate(instance, 100) + "-" + UUID.randomUUID().toString().substring(0, 8);
    }

    public String instanceId() {
        return instanceId;
    }

    /**
     * Runs {@code job} if this instance gets the lease {@code name}; otherwise does nothing. Exceptions of the job are
     * logged and recorded (the scheduler thread survives) and reported as {@link Outcome#FAILED}.
     */
    public Outcome runExclusive(String name, Duration lockAtMost, Duration lockAtLeast, Runnable job) {
        if (lockAtLeast.compareTo(lockAtMost) > 0) {
            // A caller mistake must never stop a job from running (it did: hourly jobs silently never ran).
            if (misconfigured.add(name)) {
                log.warn("Job {}: lockAtLeast {} exceeds lockAtMost {}; using {} for both", name, lockAtLeast, lockAtMost, lockAtLeast);
            }
            lockAtMost = lockAtLeast;
        }
        // Microseconds: what PostgreSQL stores, so the release can match the row's locked_at exactly.
        Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
        if (!acquire(name, now, now.plus(lockAtMost))) {
            log.debug("Job {} skipped: another instance holds the lease", name);
            return Outcome.SKIPPED_LOCKED;
        }
        boolean succeeded = false;
        try {
            job.run();
            succeeded = true;
            return Outcome.RAN;
        } catch (RuntimeException e) {
            log.error("Job {} failed", name, e);
            return Outcome.FAILED;
        } finally {
            release(name, now, succeeded ? lockAtLeast : Duration.ZERO, succeeded);
        }
    }

    public List<JobState> states() {
        return jdbc.query("""
                SELECT name, locked_at, locked_until, locked_by, last_finished_at, last_outcome
                  FROM scheduler_locks ORDER BY name""", (rs, i) -> new JobState(rs.getString(1),
                rs.getTimestamp(2).toInstant(), rs.getTimestamp(3).toInstant(), rs.getString(4),
                rs.getTimestamp(5) == null ? null : rs.getTimestamp(5).toInstant(), rs.getString(6)));
    }

    boolean acquire(String name, Instant now, Instant until) {
        // INSERT for the first run ever; otherwise take the row only if its lease has ended. Atomic in PostgreSQL:
        // concurrent callers serialise on the row, and the loser's WHERE sees the winner's lease.
        int rows = jdbc.update("""
                INSERT INTO scheduler_locks (name, locked_until, locked_at, locked_by)
                VALUES (:name, :until, :now, :me)
                ON CONFLICT (name) DO UPDATE
                   SET locked_until = EXCLUDED.locked_until, locked_at = EXCLUDED.locked_at, locked_by = EXCLUDED.locked_by
                 WHERE scheduler_locks.locked_until <= :now""", new MapSqlParameterSource("name", name)
                .addValue("until", Timestamp.from(until)).addValue("now", Timestamp.from(now)).addValue("me", instanceId));
        return rows == 1;
    }

    private void release(String name, Instant lockedAt, Duration holdAtLeast, boolean succeeded) {
        Instant finished = clock.instant();
        Instant releaseAt = lockedAt.plus(holdAtLeast);
        if (releaseAt.isBefore(finished)) {
            releaseAt = finished;
        }
        try {
            jdbc.update("""
                    UPDATE scheduler_locks
                       SET locked_until = :releaseAt, last_finished_at = :finished, last_outcome = :outcome
                     WHERE name = :name AND locked_by = :me AND locked_at = :lockedAt""",
                    new MapSqlParameterSource("name", name).addValue("me", instanceId)
                            .addValue("lockedAt", Timestamp.from(lockedAt)).addValue("releaseAt", Timestamp.from(releaseAt))
                            .addValue("finished", Timestamp.from(finished))
                            .addValue("outcome", succeeded ? "SUCCEEDED" : "FAILED"));
        } catch (RuntimeException e) {
            // The lease still ends at lockAtMost; nothing else to do.
            log.warn("Could not release job lease {}: {}", name, e.getMessage());
        }
    }

    private static String truncate(String value, int max) {
        String v = value == null || value.isBlank() ? "local" : value;
        return v.length() <= max ? v : v.substring(0, max);
    }
}

package com.cybersoc.detection;

import com.cybersoc.common.scheduling.JobLocks;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Runs the detection engine periodically when {@code cybersoc.detection.engine.enabled=true} (local profile). */
@Component
@ConditionalOnProperty(prefix = "cybersoc.detection.engine", name = "enabled", havingValue = "true")
class DetectionScheduler {

    private final DetectionEngine engine;
    private final JobLocks locks;
    private final Duration interval;

    DetectionScheduler(DetectionEngine engine, JobLocks locks,
                       @Value("${cybersoc.detection.engine.interval-ms:60000}") long intervalMs) {
        this.engine = engine;
        this.locks = locks;
        this.interval = Duration.ofMillis(intervalMs);
    }

    @Scheduled(initialDelayString = "${cybersoc.detection.engine.initial-delay-ms:15000}",
               fixedDelayString = "${cybersoc.detection.engine.interval-ms:60000}")
    void run() {
        // One replica per interval: the lease outlives slow runs (10 min) and is kept for 90% of the interval.
        locks.runExclusive("detection-engine", Duration.ofMinutes(10), interval.multipliedBy(9).dividedBy(10), engine::evaluateAll);
    }
}

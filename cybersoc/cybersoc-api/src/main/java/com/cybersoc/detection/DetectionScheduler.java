package com.cybersoc.detection;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Runs the detection engine periodically when {@code cybersoc.detection.engine.enabled=true} (local profile). */
@Component
@ConditionalOnProperty(prefix = "cybersoc.detection.engine", name = "enabled", havingValue = "true")
class DetectionScheduler {

    private final DetectionEngine engine;

    DetectionScheduler(DetectionEngine engine) {
        this.engine = engine;
    }

    @Scheduled(initialDelayString = "${cybersoc.detection.engine.initial-delay-ms:15000}",
               fixedDelayString = "${cybersoc.detection.engine.interval-ms:60000}")
    void run() {
        engine.evaluateAll();
    }
}

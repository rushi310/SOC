package com.cybersoc.integration;

import com.cybersoc.common.scheduling.JobLocks;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Checks every enabled integration periodically when {@code cybersoc.integrations.health-checks.enabled=true}. */
@Component
@ConditionalOnProperty(prefix = "cybersoc.integrations.health-checks", name = "enabled", havingValue = "true")
class IntegrationHealthScheduler {

    private final IntegrationService integrations;
    private final JobLocks locks;
    private final Duration interval;

    IntegrationHealthScheduler(IntegrationService integrations, JobLocks locks,
                               @Value("${cybersoc.integrations.health-checks.interval-ms:300000}") long intervalMs) {
        this.integrations = integrations;
        this.locks = locks;
        this.interval = Duration.ofMillis(intervalMs);
    }

    @Scheduled(initialDelayString = "${cybersoc.integrations.health-checks.initial-delay-ms:20000}",
               fixedDelayString = "${cybersoc.integrations.health-checks.interval-ms:300000}")
    void run() {
        locks.runExclusive("integration-health", Duration.ofMinutes(10), interval.multipliedBy(9).dividedBy(10),
                integrations::checkAll);
    }
}

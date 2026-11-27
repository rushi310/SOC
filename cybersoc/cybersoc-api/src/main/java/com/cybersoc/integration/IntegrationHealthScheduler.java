package com.cybersoc.integration;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Checks every enabled integration periodically when {@code cybersoc.integrations.health-checks.enabled=true}. */
@Component
@ConditionalOnProperty(prefix = "cybersoc.integrations.health-checks", name = "enabled", havingValue = "true")
class IntegrationHealthScheduler {

    private final IntegrationService integrations;

    IntegrationHealthScheduler(IntegrationService integrations) {
        this.integrations = integrations;
    }

    @Scheduled(initialDelayString = "${cybersoc.integrations.health-checks.initial-delay-ms:20000}",
               fixedDelayString = "${cybersoc.integrations.health-checks.interval-ms:300000}")
    void run() {
        integrations.checkAll();
    }
}

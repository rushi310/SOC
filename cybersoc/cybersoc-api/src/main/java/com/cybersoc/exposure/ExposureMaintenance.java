package com.cybersoc.exposure;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Hourly (and shortly after start-up): reopens expired risk acceptances and rescores every asset, so scores follow
 * alerts that closed or aged out of the 30-day window. Enabled with {@code cybersoc.exposures.maintenance.enabled}.
 */
@Component
@ConditionalOnProperty(prefix = "cybersoc.exposures.maintenance", name = "enabled", havingValue = "true")
class ExposureMaintenance {

    private static final Logger log = LoggerFactory.getLogger(ExposureMaintenance.class);

    private final ExposureService service;

    ExposureMaintenance(ExposureService service) {
        this.service = service;
    }

    @Scheduled(initialDelayString = "PT20S", fixedDelayString = "${cybersoc.exposures.maintenance.interval:PT1H}")
    void run() {
        int expired = service.expireAcceptances();
        int assets = service.rescoreAll();
        log.info("Exposure maintenance: {} risk acceptance(s) expired, {} asset(s) rescored", expired, assets);
    }
}

package com.cybersoc.exposure;

import com.cybersoc.common.scheduling.JobLocks;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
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
    private final JobLocks locks;

    ExposureMaintenance(ExposureService service, JobLocks locks) {
        this.service = service;
        this.locks = locks;
    }

    @Scheduled(initialDelayString = "PT20S", fixedDelayString = "${cybersoc.exposures.maintenance.interval:PT1H}")
    void run() {
        // Hourly by default: the lease lasts at most 55 min and is held 50 min after a run, so other replicas do not repeat it.
        locks.runExclusive("exposure-maintenance", Duration.ofMinutes(55), Duration.ofMinutes(50), () -> {
            int expired = service.expireAcceptances();
            int assets = service.rescoreAll();
            log.info("Exposure maintenance: {} risk acceptance(s) expired, {} asset(s) rescored", expired, assets);
        });
    }
}

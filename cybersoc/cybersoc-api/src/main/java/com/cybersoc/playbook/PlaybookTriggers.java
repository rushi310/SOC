package com.cybersoc.playbook;

import com.cybersoc.common.scheduling.JobLocks;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import com.cybersoc.alert.AlertService.AlertRaisedEvent;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionalEventListener;

/**
 * Automation entry points: new alerts start matching ALERT-triggered playbooks once the alert is committed (so a
 * rolled-back alert never triggers anything); the scheduler resumes runs whose retry delay has passed.
 */
@Component
class PlaybookTriggers {

    private final PlaybookService playbooks;

    PlaybookTriggers(PlaybookService playbooks) {
        this.playbooks = playbooks;
    }

    @TransactionalEventListener(fallbackExecution = true)
    void onAlertRaised(AlertRaisedEvent event) {
        playbooks.onAlert(event.tenantId(), event.alertId(), event.reference(), event.title(), event.severity().name(),
                event.source(), event.sourceIp(), event.destinationIp());
    }

    /** Retries, every 10 seconds, when {@code cybersoc.playbooks.scheduler.enabled=true}. */
    @Component
    @ConditionalOnProperty(prefix = "cybersoc.playbooks.scheduler", name = "enabled", havingValue = "true")
    static class RetryScheduler {

        private final PlaybookService playbooks;
        private final JobLocks locks;
        private final Duration interval;

        RetryScheduler(PlaybookService playbooks, JobLocks locks,
                       @Value("${cybersoc.playbooks.scheduler.interval-ms:10000}") long intervalMs) {
            this.playbooks = playbooks;
            this.locks = locks;
            this.interval = Duration.ofMillis(intervalMs);
        }

        @Scheduled(initialDelayString = "PT10S", fixedDelayString = "${cybersoc.playbooks.scheduler.interval-ms:10000}")
        void run() {
            locks.runExclusive("playbook-retries", Duration.ofMinutes(5), interval.multipliedBy(9).dividedBy(10),
                    playbooks::processDue);
        }
    }
}

package com.cybersoc.playbook;

import com.cybersoc.alert.AlertService;
import com.cybersoc.common.outbox.OutboxConsumer;
import com.cybersoc.common.outbox.OutboxMessage;
import com.cybersoc.common.scheduling.JobLocks;
import java.time.Clock;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import com.cybersoc.alert.AlertService.AlertRaisedEvent;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionalEventListener;
import tools.jackson.databind.ObjectMapper;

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

    /** The same step for events from the outbox: a playbook that already ran for the alert is not started again. */
    @Component
    static class FromOutbox implements OutboxConsumer {

        private final PlaybookService playbooks;
        private final ObjectMapper json;
        private final PlaybookProperties properties;
        private final Clock clock;

        FromOutbox(PlaybookService playbooks, ObjectMapper json, PlaybookProperties properties, Clock clock) {
            this.properties = properties;
            this.clock = clock;
            this.playbooks = playbooks;
            this.json = json;
        }

        @Override
        public String name() {
            return "playbook.alert-trigger";
        }

        @Override
        public String eventType() {
            return AlertService.ALERT_RAISED;
        }

        @Override
        public int eventVersion() {
            return 1;
        }

        @Override
        public void handle(OutboxMessage message) {
            if (message.occurredAt().plus(properties.maxResumeAge()).isBefore(clock.instant())) {
                return; // e.g. raised before a long suspension: an automatic reaction would come far too late
            }
            AlertRaisedEvent e = json.readValue(message.payload(), AlertRaisedEvent.class);
            playbooks.onAlertOnce(message.tenantId(), e.alertId(), e.reference(), e.title(), e.severity().name(), e.source(),
                    e.sourceIp(), e.destinationIp());
        }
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
            // Short, so another instance recovers soon after a crash. Overlap is harmless: every run is locked or leased.
            locks.runExclusive("playbook-retries", Duration.ofMinutes(1), interval.multipliedBy(9).dividedBy(10),
                    playbooks::processDue);
        }
    }
}

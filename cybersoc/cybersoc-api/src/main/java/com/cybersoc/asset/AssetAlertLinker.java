package com.cybersoc.asset;

import com.cybersoc.alert.AlertService;
import com.cybersoc.alert.AlertService.AlertRaisedEvent;
import com.cybersoc.common.outbox.OutboxConsumer;
import com.cybersoc.common.outbox.OutboxMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.ObjectMapper;

/**
 * Links every new alert to the active assets whose IP it names, after the alert's transaction committed (a rolled
 * back alert links nothing) and in a transaction of its own (a failure here never affects the alert).
 */
@Component
class AssetAlertLinker {

    private static final Logger log = LoggerFactory.getLogger(AssetAlertLinker.class);

    private final AssetService assets;
    private final TransactionTemplate transactions;

    AssetAlertLinker(AssetService assets, PlatformTransactionManager transactionManager) {
        this.assets = assets;
        this.transactions = new TransactionTemplate(transactionManager);
        this.transactions.setPropagationBehavior(TransactionTemplate.PROPAGATION_REQUIRES_NEW);
    }

    /** The same step for events from the outbox. Joins the delivery's transaction, and links are unique: exactly once. */
    @Component
    static class FromOutbox implements OutboxConsumer {

        private final AssetService assets;
        private final ObjectMapper json;

        FromOutbox(AssetService assets, ObjectMapper json) {
            this.assets = assets;
            this.json = json;
        }

        @Override
        public String name() {
            return "asset.alert-linker";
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
            AlertRaisedEvent event = json.readValue(message.payload(), AlertRaisedEvent.class);
            if (event.sourceIp() != null || event.destinationIp() != null) {
                assets.autoLink(message.tenantId(), event.alertId(), event.reference(), event.sourceIp(), event.destinationIp());
            }
        }
    }

    @TransactionalEventListener(fallbackExecution = true)
    void onAlertRaised(AlertRaisedEvent event) {
        if (event.sourceIp() == null && event.destinationIp() == null) {
            return;
        }
        try {
            transactions.executeWithoutResult(status -> assets.autoLink(event.tenantId(), event.alertId(),
                    event.reference(), event.sourceIp(), event.destinationIp()));
        } catch (RuntimeException e) {
            log.warn("Alert {} could not be linked to assets: {}", event.reference(), e.getMessage());
        }
    }
}

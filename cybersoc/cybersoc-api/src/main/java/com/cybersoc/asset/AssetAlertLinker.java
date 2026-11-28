package com.cybersoc.asset;

import com.cybersoc.alert.AlertService.AlertRaisedEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.support.TransactionTemplate;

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

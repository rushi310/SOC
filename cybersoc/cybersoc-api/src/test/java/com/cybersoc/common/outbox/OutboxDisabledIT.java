package com.cybersoc.common.outbox;

import static org.assertj.core.api.Assertions.assertThat;

import com.cybersoc.alert.AlertService;
import com.cybersoc.alert.AlertService.NewAlert;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.support.AbstractIntegrationTest;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;

/** The default: nothing is written to the outbox and no dispatcher is scheduled. In-memory behaviour: PlaybookIT, AssetIT. */
class OutboxDisabledIT extends AbstractIntegrationTest {

    @Autowired private AlertService alerts;
    @Autowired private OutboxProperties properties;
    @Autowired private ApplicationContext context;

    @Test
    void defaultsAreOff() {
        assertThat(properties.publishEnabled()).isFalse();
        assertThat(properties.dispatchEnabled()).isFalse();
        assertThat(context.getBeansOfType(OutboxDispatcher.Schedule.class)).isEmpty();

        UUID tenant = newTenant();
        alerts.raise(new NewAlert(tenant, "t", "d", Severity.LOW, "Test", null, null, Instant.now(), null, null,
                "detection_rule", null));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM outbox_events WHERE tenant_id = ?", Integer.class, tenant)).isZero();
    }
}

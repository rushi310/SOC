package com.cybersoc.common.outbox;

import java.time.Duration;

/** Thrown by a consumer that cannot handle an event NOW (for example a suspended tenant): not a failed attempt. */
public class DeliveryDeferredException extends RuntimeException {

    private final transient Duration delay;

    public DeliveryDeferredException(String reason, Duration delay) {
        super(reason);
        this.delay = delay;
    }

    Duration delay() {
        return delay;
    }
}

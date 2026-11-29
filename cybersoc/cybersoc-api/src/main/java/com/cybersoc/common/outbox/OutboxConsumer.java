package com.cybersoc.common.outbox;

/**
 * Receives outbox events of one type. Delivery is AT LEAST ONCE and not strictly ordered, so {@link #handle} must be
 * idempotent: it runs in a transaction that also marks the delivery as done, so database work that joins it happens
 * exactly once; work in other transactions (or outside the database) must check for itself whether it was done.
 * There is no signed-in user; the tenant is {@link OutboxMessage#tenantId()}. Throwing means "retry later".
 */
public interface OutboxConsumer {

    /** Stable name: part of the delivery's key, so renaming it would orphan pending deliveries. */
    String name();

    String eventType();

    int eventVersion();

    void handle(OutboxMessage message);
}

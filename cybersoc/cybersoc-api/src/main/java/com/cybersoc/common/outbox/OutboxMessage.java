package com.cybersoc.common.outbox;

import java.time.Instant;
import java.util.UUID;

/** An event as a consumer sees it. {@code payload} is JSON in the format of {@code type} and {@code version}. */
public record OutboxMessage(UUID eventId, UUID tenantId, String type, int version, UUID aggregateId,
                            String correlationId, Instant occurredAt, String payload) {}

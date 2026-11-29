-- Phase 18: transactional outbox (additive: no existing table, row or constraint is changed).
--
-- A business transaction writes its event here, so the event exists exactly when the change does. A dispatcher then
-- hands it to each consumer, with retries. Off by default (cybersoc.outbox.*). See documentation/OUTBOX.md.

CREATE TABLE outbox_events (
    id              UUID         PRIMARY KEY,
    seq             BIGINT       GENERATED ALWAYS AS IDENTITY,
    tenant_id       UUID         NOT NULL REFERENCES tenants (id),
    event_type      VARCHAR(100) NOT NULL,
    event_version   INTEGER      NOT NULL CHECK (event_version > 0),
    aggregate_id    UUID         NOT NULL,
    -- The producer's idempotency key: appending the same business event twice stores it once.
    dedupe_key      VARCHAR(200) NOT NULL,
    correlation_id  VARCHAR(100),
    payload         JSONB        NOT NULL,
    occurred_at     TIMESTAMPTZ  NOT NULL,
    created_at      TIMESTAMPTZ  NOT NULL,
    CONSTRAINT uq_outbox_events_dedupe UNIQUE (tenant_id, event_type, event_version, dedupe_key)
);
CREATE INDEX ix_outbox_events_created ON outbox_events (created_at);

-- One row per event and consumer: the consumer's idempotency record and its retry state.
CREATE TABLE outbox_deliveries (
    event_id        UUID         NOT NULL REFERENCES outbox_events (id) ON DELETE CASCADE,
    consumer        VARCHAR(100) NOT NULL,
    status          VARCHAR(10)  NOT NULL DEFAULT 'PENDING',
    attempts        INTEGER      NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ  NOT NULL,
    -- Identifies the worker that holds the delivery; a worker whose claim expired can no longer complete it.
    claim_token     UUID,
    last_error      VARCHAR(500),
    completed_at    TIMESTAMPTZ,
    PRIMARY KEY (event_id, consumer),
    CONSTRAINT ck_outbox_deliveries_status CHECK (status IN ('PENDING', 'DONE', 'DEAD')),
    CONSTRAINT ck_outbox_deliveries_done CHECK ((status = 'DONE') = (completed_at IS NOT NULL))
);
CREATE INDEX ix_outbox_deliveries_due ON outbox_deliveries (next_attempt_at) WHERE status = 'PENDING';

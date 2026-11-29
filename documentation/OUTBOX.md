# Transactional Outbox

> Status: Phase 18. Implemented in the monolith, **off by default**, tested on disposable databases. No Kafka.

## Why
`AlertRaisedEvent` was delivered in memory after commit. If the process stopped in between, the playbook run or the asset
link was lost. The outbox stores the event in the alert's own transaction and delivers it afterwards, with retries.
Audit is **not** affected: `AuditService` still writes its row in the caller's transaction.

## How
```mermaid
flowchart LR
    raise["AlertService.raise"] -->|"same transaction"| tables[("alerts + audit_logs +<br/>outbox_events + outbox_deliveries")]
    tables --> dispatcher["OutboxDispatcher<br/>claim, handle, retry"]
    dispatcher --> a["asset.alert-linker"]
    dispatcher --> p["playbook.alert-trigger"]
```

| Property | Mechanism |
|---|---|
| Event exists exactly when the change does | `Outbox.append` requires the caller's transaction (`MANDATORY`) |
| Producer idempotency | Unique (`tenant_id`, `event_type`, `event_version`, `dedupe_key`) |
| Consumer idempotency | One `outbox_deliveries` row per event and consumer; work that joins the delivery's transaction commits with it. Playbooks run in their own transaction, so `onAlertOnce` skips a playbook that already ran for the alert; asset links are unique |
| Crash safety | The claim is committed first, counts the attempt and hides the row for `claim-timeout`; afterwards another worker takes over. While handled, the row stays locked |
| Retry | Exponential backoff (`first-backoff` doubled up to `max-backoff`) |
| Give up | After `max-attempts` the delivery is `DEAD`, logged as an error and kept |
| Isolation between events | One failing delivery does not block others |
| Several instances | `FOR UPDATE SKIP LOCKED`; the job lease only keeps the order |
| Tracing | The request's correlation id is stored and restored while handling |
| Retention | Events whose deliveries are all done are deleted after `retention` (7 days) |

**Guarantee:** at least once, not strictly ordered (a retry can arrive after a newer event). Consumers must tolerate both.

**Playbooks (Phase 19):** the consumer only *enqueues* runs; the [isolated executor](PLAYBOOK_EXECUTION.md) executes them afterwards.
A consumer that cannot act now (suspended tenant, emergency stop) throws `DeliveryDeferredException`: the event waits without
using up attempts. The dispatcher's job lease is 30 s, so a killed instance delays delivery only briefly (the event it was
handling waits for `claim-timeout`).

## Configuration
| Setting (`cybersoc.outbox.*`) | Environment | Default |
|---|---|---|
| `publish-enabled` | `CYBERSOC_OUTBOX_PUBLISH_ENABLED` | `false` |
| `dispatch-enabled` | `CYBERSOC_OUTBOX_DISPATCH_ENABLED` | `false` |
| `interval-ms`, `batch-size` | | 1000, 100 |
| `claim-timeout`, `max-attempts` | | 30s, 10 |
| `first-backoff`, `max-backoff`, `retention` | | 5s, 15m, 7d |

**Switch on:** enable dispatch first, then publish. **Switch off:** disable publish, wait until
`SELECT count(*) FROM outbox_deliveries WHERE status = 'PENDING'` is 0, then disable dispatch. Publishing without
dispatching delays playbooks and asset links until something dispatches.

## Operations
- Metric `cybersoc_outbox_deliveries_total{consumer,outcome="delivered|failed|dead"}`; alert on `dead`.
- **Administration → System** shows the jobs `outbox-dispatcher` and `outbox-purge` once enabled.
- Retry a dead delivery after fixing the cause:
  `UPDATE outbox_deliveries SET status='PENDING', attempts=0, next_attempt_at=now() WHERE event_id='…' AND consumer='…';`

## Adding an event
1. Append it in the transaction that makes the change; the payload is a record without secrets.
2. Implement `OutboxConsumer` (idempotent; stable `name()`), and test redelivery.
3. Fields may be added to a version. Removing or renaming one needs a new version and both consumers for a while.

`OutboxIT` covers rollback, duplicates, retry, dead letters, crashes, concurrency, purge and the end-to-end alert path.

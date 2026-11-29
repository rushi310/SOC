# Playbook Execution

> Status: Phase 19 (steps 19.1–19.5). Two modes exist; **`legacy` is the default** until Review A is approved.
> All connectors are still simulated. Plan and findings: [PHASE_19_PLAN.md](PHASE_19_PLAN.md).

## Modes
| | `legacy` (default) | `isolated` |
|---|---|---|
| Connector calls | Inside the caller's transaction | Outside every transaction (enforced) |
| Action ledger, idempotency keys, audit before the action | No | Yes |
| A late failure | Erases history and audit of earlier actions | Keeps them |
| Unknown outcome | Not recognised | Recorded; a person decides |
| Automatic runs | In the request that raised the alert | By the worker, shortly after |
| Row locks, suspension, emergency stop, age limit | Yes | Yes |

`cybersoc.playbooks.execution-mode` decides for **new** runs. A run the isolated executor owns (a row in `playbook_run_work`)
stays with it in both modes, so switching back never strands or re-executes one. Legacy runs are adopted when they move on in
isolated mode. Runs created by the [outbox](OUTBOX.md) are always isolated, because the outbox must not wait for connectors.

## One action (isolated)
```mermaid
sequenceDiagram
    participant W as Request or worker
    participant D as Database
    participant C as Connector
    W->>D: lock run, check tenant, stop, age
    W->>D: ledger CLAIMED + audit REQUESTED, commit
    W->>C: key, deadline (no transaction)
    C-->>W: success, failure, or no clear answer
    W->>D: ledger, attempt, audit, next state, commit
```

| Ledger status | Meaning |
|---|---|
| `CLAIMED` | May be running, or its worker died. Nobody else may try |
| `SUCCEEDED` | The connector confirmed success |
| `FAILED` | The connector confirmed that **nothing** was executed |
| `UNKNOWN` | Timeout, exception, crash, or the connector does not know. Never treated as success |

Audit: `INTEGRATION_ACTION_REQUESTED` (intent; `confirmed: false`; its outcome SUCCESS only means that the request was recorded),
then `INTEGRATION_ACTION_EXECUTED` (confirmed success or failure) **or** `INTEGRATION_ACTION_OUTCOME_UNKNOWN`.

## Safety classes
| Class | Actions | Unknown outcome |
|---|---|---|
| `READ_ONLY` | look up indicator | Repeated, up to the step's attempts |
| `SET_STATE` | isolate, release, block, unblock, disable account | Repeated with the **same key** only if the connector honours keys, within 15 minutes of the first attempt, up to the step's attempts; otherwise a person decides |
| `ONE_SHOT` | kill process, revoke sessions, quarantine sender, anything undeclared | A person decides |

Before that, the connector is asked what happened (`outcomeOf`), if it can tell. No connector claims key support today, so no
simulated action is repeated automatically after an unknown outcome. `ConnectorIdempotencyTest` makes changing a class or a
claim a visible decision.

## Deciding about an unknown outcome
The run waits (`WAITING_APPROVAL`) and the step shows "Outcome unknown". Someone with `playbooks.approve` who neither started nor
last retried the run decides; the existing page works unchanged:

| Decision | Effect |
|---|---|
| Approve | The action runs again, with the same key |
| Approve with `{"outcome": "EXECUTED", "note": "…"}` (API) | Marked as confirmed by a person, not repeated; the run continues |
| Reject | The run ends, nothing is repeated |

In an organisation with a single approver who also starts runs, nobody can decide: cancel the run, or add an approver.

## Worker
Runs every 10 s in `local`, `demo` and, since Phase 19, plain `prod` (`cybersoc.playbooks.scheduler.enabled`). Settles abandoned
claims, continues due runs (8 in parallel, each under a lease), retries legacy runs. Bounded by attempts per step (at most 5), the
15-minute window, 10 internal errors per run, and an age limit: work pending for more than 24 h is not executed but fails with an
explanation, so a long suspension or outage is not followed by surprise actions. A person can retry it.

**Upgrading plain `prod`:** retries that were stuck because no worker ran are either continued or, after 24 h, failed.

## Pausing
| | Suspended organisation | Emergency stop |
|---|---|---|
| Set by | Platform operator | `POST /api/v1/playbook-automation/stop` (`playbooks.run`), or `CYBERSOC_PLAYBOOKS_EMERGENCY_STOP=true` for the platform |
| Lifted by | Reactivation | `…/resume` (`playbooks.approve`), or configuration |
| New runs | Not started (sign-in is refused too) | `409 AUTOMATION_STOPPED`; alerts start none |
| Pending runs | Wait, history kept | Wait, history kept |
| Running call | Finishes and is recorded | Same |
| Ingestion | `403 TENANT_SUSPENDED` | Continues |
| Detection, scheduled reports, health checks | Skipped | Continue |

The outbox defers alert events while automation is paused (without using up attempts) and ignores events older than 24 h.
Without the outbox, an alert raised during a stop starts no playbook later.

## Configuration (`cybersoc.playbooks.*`)
`execution-mode`, `emergency-stop`, `action-timeout` 30s, `claim-grace` 30s, `lease` 3m, `request-budget` 10s, `worker-budget` 60s,
`unknown-retry-window` 15m (cannot be longer), `max-resume-age` 24h, `pause-poll` 60s, `max-failures` 10.

## Monitoring
`cybersoc_playbooks_actions_total{safety,outcome}`, `cybersoc_playbooks_outcomes_unresolved`, `cybersoc_playbooks_claims_open`
(gauges of the instance that ran the last worker round). Alert on any unresolved outcome, and on open claims older than a few minutes.

## Rollback
Set `execution-mode=legacy` and restart: new runs are legacy, isolated ones finish under their rules. To an older image: first stop
new runs and wait until `SELECT count(*) FROM playbook_run_work w JOIN playbook_runs r ON r.id = w.run_id WHERE r.finished_at IS NULL`
is 0, because older code neither resumes nor can decide them. V18 is additive; Phase 18 starts on it (verified).

## Limits
- Exactly-once effects are impossible without the target's help. Guaranteed: no unrecorded attempt, and no repetition of a
  `ONE_SHOT` action without an independent decision.
- A call that timed out may still be running at the target when a person decides; the text says to check first.
- Emergency stop and confirmation as executed have no screen; Angular is unchanged.
- `legacy` keeps its known problems (`PlaybookLegacyIT` documents them).
- `NOTIFY` steps are simulated in process; a real channel must become an action.
- Health checks and enrichment are still called inside transactions (step 19.6).

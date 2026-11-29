# Playbook Execution

> Status: Phase 19 (steps 19.1–19.6). **`isolated` is the default** since Review A, in `local`, `demo` and `prod`; `legacy` remains as
> an explicit rollback.
> All connectors are still simulated. Plan and findings: [PHASE_19_PLAN.md](PHASE_19_PLAN.md).

## Modes
| | `legacy` (rollback) | `isolated` (default) |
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

**Which mode applies:** `application.yml` says `isolated`, and so does the code if no file does. An environment variable
(`CYBERSOC_PLAYBOOKS_EXECUTION_MODE=legacy`) or system property overrides it in every profile. In Compose:
`PLAYBOOKS_EXECUTION_MODE` in `.env.prod`; in Kubernetes: the ConfigMap. A mistyped value stops the start.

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

Audit: `INTEGRATION_ACTION_REQUESTED` (intent, see [reading the audit trail](#reading-the-audit-trail)), then `INTEGRATION_ACTION_EXECUTED` (confirmed success or failure) **or** `INTEGRATION_ACTION_OUTCOME_UNKNOWN`.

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

The same rules hold in both modes and for API and UI.

### Small organisations
With only one person holding `playbooks.approve`, a run that this person started or retried **cannot be decided by anyone**. That
is intended: an initiator never approves their own destructive action, and there is no override for owners or administrators.

| Situation | What to do |
|---|---|
| Before it happens | Give `playbooks.approve` to a second person (custom role if needed), or let someone with only `playbooks.run` start runs so that the approver stays independent. Automatic runs have no initiator: any approver may decide |
| A run is waiting | Check the target by hand. Then have a second approver decide, or **cancel** the run (anyone with `playbooks.run`). The unknown outcome stays in the ledger and audit as `CANCELLED` |
| If the action is still needed | Do it by hand on the target, or start a new run. Never change roles for a moment to approve one's own run: role changes are audited, and the start stays attributed to the person |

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
| Detection, scheduled reports, scheduled health checks, enrichment | Skipped or refused | Continue |

The outbox defers alert events while automation is paused (without using up attempts) and ignores events older than 24 h.
Without the outbox, an alert raised during a stop starts no playbook later.

## API and procedures
| Endpoint | Permission | Effect |
|---|---|---|
| `GET /api/v1/playbook-automation` | `playbooks.read` | `{stopped, platformStopped, reason, changedAt}` of the caller's organisation |
| `POST /api/v1/playbook-automation/stop` `{"reason": "…"}` | `playbooks.run` | Stops; audited as `PLAYBOOK_AUTOMATION_STOPPED`. 400 without a reason |
| `POST /api/v1/playbook-automation/resume` `{"reason": "…"}` | `playbooks.approve` | Resumes; audited as `PLAYBOOK_AUTOMATION_RESUMED`. Does not lift a platform stop |
| `POST /api/v1/playbook-runs/{runId}/steps/{stepId}/approve` `{"note"}` | `playbooks.approve`, not the initiator | Unknown outcome: the action runs again. Approval step: continues |
| the same with `{"outcome": "EXECUTED", "note": "how verified"}` | as above | Confirms without repeating. 400 `NOTE_REQUIRED` without a note |
| `…/reject` `{"note"}` | `playbooks.approve`, not the initiator | Ends the run without repeating |

Answers: 401 not signed in, 403 permission missing, 404 other organisation, 409 `SELF_APPROVAL`, `AUTOMATION_STOPPED` or
`INVALID_TRANSITION` (someone decided first). All take a bearer token and act on the caller's organisation only.

**Emergency stop**
1. Stop (API), or for the whole platform set `CYBERSOC_PLAYBOOKS_EMERGENCY_STOP=true` and restart. Calls already in progress finish.
2. Check: `GET …/playbook-automation`, and that `cybersoc_playbooks_claims_open` falls to 0 (at most action timeout plus grace: 60 s).
3. Find the cause; disable the playbook; cancel unwanted runs (cancelling works during a stop).
4. Resume. Pending runs continue within about 60 s, except those older than 24 h. Without the outbox, start missed ones by hand.

**Unknown outcome**
1. Open the run: it waits with "Outcome unknown". Do not retry elsewhere.
2. Look at the target system for the action and time (the step's history shows both; the audit has the idempotency key).
3. Not executed → approve. Executed → confirm through the API with a note. Unsure, or no longer wanted → reject or cancel.

## Reading the audit trail
| Row | Stored outcome | `details.confirmed` | Shown, exported and filtered as | Meaning |
|---|---|---|---|---|
| `INTEGRATION_ACTION_REQUESTED` | `SUCCESS` | `false` | **`REQUESTED`** | The request was recorded, before anything was tried. Says nothing about the action |
| `INTEGRATION_ACTION_EXECUTED` | `SUCCESS` | `true` | `SUCCESS` | The connector confirmed it |
| `INTEGRATION_ACTION_EXECUTED` | `FAILURE` | `true` | `FAILURE` | The connector confirmed that nothing was executed |
| `INTEGRATION_ACTION_OUTCOME_UNKNOWN` | `FAILURE` | `false` | `FAILURE` | Nobody knows; counted with failures so it is not overlooked |

The table accepts only `SUCCESS` and `FAILURE` (CHECK constraint since V2) and is append-only, so the stored value was **not**
changed. `AuditLog.READABLE_OUTCOME_SQL` translates it wherever people read it: the audit page, its CSV, the user activity list. The
filter `outcome=SUCCESS` no longer finds such rows; `outcome=REQUESTED` is new in the API. Reports count events and `FAILURE`
rows only; a test refuses SQL that counts `SUCCESS`. **Anyone reading the table directly** must exclude rows with
`details @> '{"phase": "INTENT", "confirmed": false}'`. A third stored value would need a migration of the constraint and is
left for a separate decision. Rows written in `legacy` mode have no `confirmed`; their outcome is the connector's answer.

## Configuration (`cybersoc.playbooks.*`)
`execution-mode`, `emergency-stop`, `action-timeout` 30s, `claim-grace` 30s, `lease` 90s, `request-budget` 10s, `worker-budget` 60s,
`unknown-retry-window` 15m (cannot be longer), `max-resume-age` 24h, `pause-poll` 60s, `max-failures` 10.

## Recovery after a crash
| What was in progress | When it continues |
|---|---|
| Nothing but the run itself | Next worker round, or when the run's lease ends (90 s) |
| A connector call | Settled as unknown after timeout plus grace (60 s); the run's lease is released at once |
| An outbox event | After its claim ends (30 s; the row lock protects a handler that is still running) |
| Job leases | 30 s (outbox), 1 min (playbooks) |

None of these times protects against duplicates; that is done by row locks, claim tokens and unique indexes. On a normal stop
(`SIGTERM`) the server lets running calls finish for up to 15 s and starts no further step, so a deployment leaves no unknown outcomes.
Give the container at least 30 s to stop.

## Health checks and enrichment (19.6)
Through `ExternalCalls`, like connector actions: never in a transaction (refused), at most `cybersoc.external.call-timeout` (10 s), at
most 4 calls per target. Both only read, so an interrupted one is simply repeated.

| | Health check | Enrichment |
|---|---|---|
| No answer or error | `DOWN` with a neutral message | "Provider unavailable" for that provider; the others count |
| Isolation | Scheduled checks run separately, 8 at a time | Providers are asked at the same time |
| Changed meanwhile | A disabled integration stays disabled; `version` is not touched | The indicator is locked and read again; a pinned score stays |
| Suspended organisation | Not checked; by hand refused | Refused |
| Audit | `INTEGRATION_HEALTH_CHECKED` for checks by a person | `INDICATOR_ENRICHED`, with the number of unavailable providers |

Creating or enabling an integration now commits and audits first and checks its health afterwards (its own audit row; `health` is no
longer part of `INTEGRATION_CREATED` and `INTEGRATION_ENABLED`).

## Monitoring
`cybersoc_external_calls_seconds{kind,outcome}` (action, health, enrichment, reconcile),
`cybersoc_playbooks_actions_total{safety,outcome}`, `cybersoc_playbooks_outcomes_unresolved`, `cybersoc_playbooks_claims_open`
(gauges of the instance that ran the last worker round). Alert on any unresolved outcome, and on open claims older than a few minutes.

## Rollback
Set `execution-mode=legacy` and restart: new runs are legacy, isolated ones finish under their rules (verified with runs waiting for
approval, waiting for a retry, in progress and unknown, in both directions; history stayed byte-identical). To an older image: first stop
new runs and wait until `SELECT count(*) FROM playbook_run_work w JOIN playbook_runs r ON r.id = w.run_id WHERE r.finished_at IS NULL`
is 0, because older code neither resumes nor can decide them. V18 is additive; Phase 18 starts on it (verified).

## Limits
- Exactly-once effects are impossible without the target's help. Guaranteed: no unrecorded attempt, and no repetition of a
  `ONE_SHOT` action without an independent decision.
- A call that timed out may still be running at the target when a person decides; the text says to check first.
- Emergency stop and confirmation as executed have no screen; Angular is unchanged.
- `legacy` keeps its known problems (`PlaybookLegacyIT` documents them).
- `NOTIFY` steps are simulated in process; a real channel must become an action.
- Without the outbox (default), an automatic run is created right after the alert commits; a crash in between loses it.

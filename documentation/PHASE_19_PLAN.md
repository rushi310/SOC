# Phase 19 Implementation Plan: Playbook Readiness

> Status: 19.1–19.7 approved and implemented ([PLAYBOOK_EXECUTION.md](PLAYBOOK_EXECUTION.md), [JWT_KEYS.md](JWT_KEYS.md)); the rest is a plan. Differences from the
> plan: P2 was confirmed for the worker only; an unknown outcome **pauses** the run for an independent approval instead of failing it, so no
> API change was needed for confirmation. Written for commit `4caed8d`. Evidence: code reading, plus read-only catalogue queries on the isolated demo
> database. Findings marked *(by reading)* were not reproduced by a test; step 19.1 does that first.

Contents: [1 Findings](#1-current-state-findings) · [2 Files](#2-files-and-classes-involved) · [3 Sequence](#3-proposed-implementation-sequence) ·
[4 Database](#4-database-impact) · [5 API](#5-api-impact) · [6 Security](#6-security-impact) · [7 Tests](#7-testing-requirements) ·
[8 Rollback](#8-rollback-strategy) · [9 Risks](#9-risks-and-dependencies) · [10 Acceptance](#10-acceptance-criteria) ·
[11 Extraction readiness](#11-playbook-extraction-readiness) · [12 Decisions](#12-decisions-needed)

## 1. Current-state findings

### 1.1 Playbook transaction safety
Every path runs the whole remaining playbook, all connector calls included, in **one** database transaction:

| Entry point | Transaction |
|---|---|
| `POST /playbooks/{id}/runs` → `PlaybookService.start` | Request transaction |
| `…/approve` → `decide` → `executor.advance` | Request transaction |
| `POST /playbook-runs/{id}/retry` | Request transaction |
| `onAlert` (in memory, after commit) | One per run; the raising request's connection is still held |
| `onAlertOnce` (outbox) | One per run, **inside the dispatcher's transaction** |
| `processDue` (scheduler) | One per run |

| # | Severity | Finding |
|---|---|---|
| P1 | **High** | If that transaction fails after an action ran, the action stays done but its step state, attempt **and audit row** are rolled back. With several actions, one late failure erases the record of all of them |
| P2 | **High** | Concurrent calls (two approvals, approve and cancel, double retry) both reach the connector. `@Version` detects the conflict only at flush, after the action ran twice *(by reading)* |
| P3 | **High** | No idempotency key is passed to connectors. `attempt` only drives simulated failures |
| P4 | **High** | There is no "unknown outcome". A timeout would be reported as transient and retried, so destructive actions could repeat. Nothing says which actions are destructive |
| P5 | Medium | An exception from a connector rolls back the run; an automatic run then disappears without a trace |
| P6 | Medium | A crash has no recovery: today it rolls back; once work is split, runs could stay `RUNNING` forever unless something reclaims them |
| P7 | Medium | `processDue` has a five-minute lease. If it takes longer, a second instance works on the same runs |
| P8 | Medium | **Introduced in Phase 18:** the outbox consumer runs playbooks while the dispatcher's transaction and row lock are open. Off by default, harmless with simulated connectors, but it must only *enqueue* |
| P9 | Low | Cancel cannot interrupt a step, because state is only visible after commit |
| P10 | Medium | In plain `prod` (without `demo`) the retry scheduler is off, so a run in `RETRY_WAIT` never resumes. The same holds for the detection engine, exposure maintenance and report schedules. `DEPLOYMENT.md` lists them as demo features |
| P11 | **High** | Background work does not check whether the tenant is suspended: playbooks, detection and ingestion continue for a suspended tenant *(by reading)* |

Other provider calls inside transactions:

| Call | Where | Side effect | Plan |
|---|---|---|---|
| Connector action | `IntegrationService.execute` | **Yes** | 19.3–19.5 |
| Health check (`checkNow`, `checkAll`) | `IntegrationService` | No; `checkAll` holds one transaction for all integrations | 19.6 |
| Enrichment lookup | `IndicatorService.enrich` | No, but would hold a connection for each provider | 19.6 |
| `map`, `sample`, scanner, discovery | in process | No network by design | None |

All of these are simulated today, so **no real system has been affected**.

### 1.2 Authentication (HS256)
| # | Severity | Finding |
|---|---|---|
| A1 | **High** (before a second verifier) | One symmetric key signs and verifies |
| A2 | Medium | No `kid`, no `aud`; rotation tries both keys one after the other |
| A3 | Medium | `SessionGuard` refuses only *older* `sv` values. A token with a higher `sv` than the database is accepted. Only the key holder can make one, but it means raising `sv` does **not** defend against a leaked key |
| A4 | Low | The session cache is keyed by user only; on a cache hit the token's tenant is not compared. Not exploitable while only Identity signs; must be fixed before service tokens exist |
| A5 | Good | Refresh tokens are opaque, hashed, rotated with reuse detection and independent of the signing key, so sessions survive a change of algorithm |

### 1.3 Session revocation
`security_version` is raised in nine places: role changes (2), disable, revoke sessions, tenant suspension, reuse detection,
logout, password reset and password change. Dependencies on Identity tables per request: `users` and `tenants`
(`SessionGuard`). `refresh_sessions` is used only by `auth` and `admin` and has no `tenant_id`, which is acceptable because it
never leaves Identity. Logout raises the version for the user, so other devices refresh once (existing behaviour, kept).

### 1.4 Tenant isolation
| # | Severity | Finding |
|---|---|---|
| T1 | **High** | In Docker the application's database role is **superuser with BYPASSRLS** and owns all tables. Row-level security would have no effect, and the audit trigger can be removed. Terraform/RDS was not inspected for this plan |
| T2 | Medium | 13 foreign keys between tenant tables omit `tenant_id` (list below). The Phase 18 design named only the five that cross a service boundary or point to users |
| T3 | Good | Demo data: zero mismatches on those five |
| T4 | Low | 11 `findById` calls without a tenant. Each takes its id from a tenant-scoped row, a token or a scheduler list; none takes it unchecked from a request. They are patterns to remove, not known leaks |
| T5 | Medium | Background jobs read across tenants in one role |
| T6 | Low | Several derived queries filter by a parent id without the tenant (for example `countByIncidentIdAndStatusIn`), relying on the parent having been checked |
| T7 | High | P11 (suspended tenants) |

The 13: `role_permissions`, `user_roles` (2, protected by a trigger), `refresh_sessions`, `audit_logs.actor_user_id`,
`alerts.integration_id`, `alerts.assignee_id`, `incidents.assignee_id`, `investigation_relationships` (2),
`detection_rule_tests`, `detection_alerts`, `password_tokens.created_by`. Of 141 foreign keys to tables other than `tenants`, 121 include `tenant_id`.

## 2. Files and classes involved
| Work | Existing files | New |
|---|---|---|
| Execution model | `playbook/PlaybookExecutor`, `PlaybookService`, `PlaybookTriggers`, `PlaybookRun`, `PlaybookRunStep`, `PlaybookRunRepository`, `PlaybookRunStepRepository`, `PlaybookQueryRepository`, `PlaybookController` (optional body), `PlaybookDtos` | `playbook/RunWorker`, `RunTransitions`, `ActionExecution` (ledger), `ActionExecutionRepository`, `UnknownOutcomeResolver` |
| Connector boundary | `integration/IntegrationService`, `connector/Connector`, `connector/SimulatedConnectors`, `IntegrationHealthScheduler` | `integration/ConnectorGateway` |
| Enrichment | `intel/IndicatorService` | |
| Tenant state | `tenant/TenantDirectory`, `detection/DetectionEngine`, `integration/IngestionService` | `tenant/TenantGate` |
| JWT | `security/JwtConfig`, `SecurityProperties`, `SessionGuard`, `SecurityConfig`, `auth/TokenService`, `config/RequiredConfigurationCheck` | `security/SigningKeys`, `security/JwksController`, `security/SessionStateSource` |
| Configuration | `application*.yml`, `docker-compose.prod.yml` (only new optional variables) | |
| Database | none edited | `V18__playbook_executions.sql`, later `V19__tenant_foreign_keys.sql`; role and RLS scripts under `infrastructure/database/` |
| Tests | `PlaybookIT`, `OutboxIT`, `IntegrationIT`, `SecurityHardeningIT`, `TenantIsolationIT`, `EndpointSecurityIT`, contract and architecture tests | `PlaybookSafetyIT`, `ConnectorGatewayIT`, `JwtMigrationIT`, `RowLevelSecurityIT` |
| Angular | **none** | |

## 3. Proposed implementation sequence
Each step is a separate commit series on a new branch `feature/phase-19-playbook-readiness`, created **from** the Phase 18
branch, with the full suite green.

| Step | Content | Switch | Approval gate |
|---|---|---|---|
| 19.1 | Characterise today's behaviour; a test-only fault connector; tests that **demonstrate** P1–P5, P11 | none | |
| 19.2 | Lock the run row (`FOR UPDATE`) for every transition (fixes P2); tenant gate for background work (P11) | none | |
| 19.3 | V18 ledger; `ConnectorGateway`: prepare (transaction) → call (no transaction) → record (transaction) | `cybersoc.playbooks.execution=legacy` (default) or `isolated` | |
| 19.4 | Worker and recovery; outbox consumer only enqueues (P8); cancel works between and during steps | same | |
| 19.5 | Action safety classes, idempotency keys, unknown outcome, confirmed retry, emergency stop | same | |
| | **Make `isolated` the default** after all tests pass in both modes | | **Review A** |
| 19.6 | Health checks and enrichment outside transactions | none | |
| 19.7 | Accept RS256 and publish JWKS; fix A3 and A4. Still **issuing HS256** | `cybersoc.security.jwt.*` | **Review B** before issuing RS256 anywhere |
| 19.8 | `SessionStateSource` interface with the database implementation; `session.invalidated` event design and contract test | off | |
| 19.9 | Tenant pilot on disposable databases only: separate roles, RLS on the four playbook tables, V19 composite keys | scripts not wired into startup | **Review C** |
| 19.10 | Readiness review against [§11](#11-playbook-extraction-readiness); remove `legacy` only in a later phase | | **Review D** |

Recommended first approval: **19.1–19.5**. Redis, Kafka, a gateway and any new service are out of scope.

### 3.1 Execution model
```mermaid
sequenceDiagram
    participant W as Request or worker
    participant D as Database
    participant G as ConnectorGateway
    participant C as Connector
    W->>D: TX 1: lock run, check tenant, cancel, approval, stop switch
    W->>D: write CLAIMED ledger row, key, audit "requested"
    Note over W,D: commit, connection returned
    W->>G: call with idempotency key and deadline
    G->>C: no transaction (enforced)
    C-->>G: result, failure, timeout or exception
    W->>D: TX 2: lock run, check claim, record outcome, attempt, audit
    W->>W: next step, or wait, or finish
```

- **API stays synchronous for people.** The controller calls a *non-transactional* orchestrator, which runs steps until the run
  waits, ends or a budget (10 s) is used. Within the budget the response looks as today; beyond it the run is `RUNNING`, a
  status the UI already shows and polls.
- **Automatic runs** are created in a short transaction and executed by the worker. The alert request and the outbox
  dispatcher no longer wait for connectors.
- **Worker:** picks `RUNNING` runs without a live lease (`SKIP LOCKED`), so several instances are safe and a crashed
  instance's runs are resumed. It replaces `processDue` in `isolated` mode and must be **enabled in every profile** (P10).
- **Enforcement:** `ConnectorGateway` throws if a transaction is active. A test calls every connector entry point inside a
  transaction and expects the refusal; ArchUnit allows `Connector.execute`, `checkHealth` and provider lookups only there.
- Connection pool, deadline (30 s default) and a limit of parallel calls per integration.

### 3.2 Idempotency and unknown outcomes
Key: `tenant : run : step : generation`. Automatic retries keep the key; a manual retry after a **definite** failure starts a new
generation. The ledger allows one open claim per step and one success per generation.

| Crash or failure point | Ledger after recovery | Outcome |
|---|---|---|
| Before TX 1 commits | none | Nothing happened; runs normally |
| After TX 1, before the call | `CLAIMED`, lease expired | Treated as **unknown** (cannot be told apart from the next line) |
| During or after the call, before TX 2 | `CLAIMED`, lease expired | **Unknown** |
| TX 2 fails | as above; TX 2 is retried three times first | **Unknown** if it never succeeds |
| After TX 2 | `SUCCEEDED` or `FAILED` | Continues with the next step |

An unknown outcome is first resolved by asking the connector for the status of the key, if it supports that. Otherwise:

| Class | Actions | Definite transient failure | Unknown outcome |
|---|---|---|---|
| `READ_ONLY` | look up indicator | Retry | Retry |
| `SET_STATE` | isolate, release, block, unblock, disable account | Retry | Retry **with the same key only if** the connector declares that it honours keys, the run is not cancelled, and less than 15 minutes have passed (a late retry could undo an analyst's newer decision) |
| `ONE_SHOT` | kill process, revoke sessions, quarantine sender, real notifications | Retry | **Never automatically** |

"Never automatically" means: step `FAILED` with "Outcome unknown: check the target system", run `FAILED` even with *continue on
failure*. Retrying then answers `409 OUTCOME_UNKNOWN` unless the request confirms it and gives a reason; this is audited.
An unclassified action counts as `ONE_SHOT`. "Definite" means the connector states that nothing was executed.

**Honest limit:** exactly-once effects in an external system are impossible without that system's help. The design guarantees
*at most once without a person's decision* for `ONE_SHOT`, and no unrecorded attempt for any action.

### 3.3 Preserved behaviour
Four-eyes approval, step snapshot, backoff formula, attempts and history, hourly limit, templates, simulated labelling, permission
checks, audit actions, demo runs (5 waiting for approval today must continue). Intended differences in `isolated` mode: an
additional audit row `INTEGRATION_ACTION_REQUESTED` before each action; automatic runs finish shortly *after* the alert
request; action history survives a failing run.

### 3.4 JWT migration (RS256)
Builds on [SECURITY_MIGRATION.md](SECURITY_MIGRATION.md) §2, with these changes found necessary:
- **Select by header, not by trying:** `alg` + `kid` choose exactly one configured verifier; HS256 tokens have no `kid`. Unknown → 401.
- **Algorithm confusion:** RS256 verifiers hold RSA public keys only; tests sign an HS256 token with the public key text and expect 401.
- **JWKS** at `/.well-known/jwks.json` on the API port: public keys only, `max-age=300`, rate limited, unauthenticated; added to the
  explicit public list of `EndpointSecurityIT`. Nginx does not proxy the path, so it stays internal.
- **Session equality (A3):** if the token's `sv` differs from the cached one, reload; accept only equality. Cache key = user **and** tenant (A4).
- **Key compromise:** remove the key from the accepted list and JWKS (the only effective measure), then raise all versions so
  that clients refresh. Verifiers drop unlisted keys within 5 minutes or on a forced refresh.
- **Sessions:** refresh cookies continue through every step. Access tokens live 15 minutes; both algorithms are accepted for 20.
  Rolling back to an image that knows only HS256 costs each user one silent refresh, nobody is signed out.

| Stage | Issues | Accepts | In Phase 19? |
|---|---|---|---|
| 0 | HS256 | HS256 | today |
| 1 | HS256 | HS256 + RS256 | 19.7 |
| 2 | RS256 | both | after Review B, later phase |
| 3 | RS256 | RS256 with `aud` | after a second verifier works |

### 3.5 Cross-service revocation
Chosen: versions pushed through the outbox into Redis, read-through to Identity ([SECURITY_MIGRATION.md](SECURITY_MIGRATION.md) §3).
Rejected: short tokens alone (minutes of delay), introspection on every request (Identity becomes a bottleneck), deny-lists by
`jti` (grow with every user change). Phase 19 builds only the interface and the event; **no Redis yet**.

| Situation | Reads | Changes and approvals | Automation |
|---|---|---|---|
| Fresh local state (≤ 5 s) | Allow | Allow | Allow |
| Redis answers | Allow | Allow | Allow |
| Redis down, Identity answers | Allow | Allow | Allow |
| Both down | **503** | **503** | **Pause:** no new action is claimed; runs stay `RUNNING`; running calls are recorded |
| User or tenant revoked | 401 | 401 | Suspended tenant: pause; not cancelled |

503 rather than 401, so browsers keep their session. A stale-read grace period is possible but not recommended.

### 3.6 Tenant strategy and row-level security
| Option | Verdict |
|---|---|
| Predicates only (today) | Keep as first line |
| Composite foreign keys everywhere | Yes: V19 for `alerts.integration_id`, `alerts.assignee_id`, `incidents.assignee_id`, `password_tokens.created_by`. `audit_logs` needs care (`ON DELETE SET NULL`, append-only trigger) and is left out. Others are in-domain and protected by their parent |
| RLS on everything now | **No:** impossible with the current role (T1), and 61 tables at once is a large risk |
| RLS pilot on the playbook tables | **Yes**, disposable databases only, to measure cost and find broken jobs |
| Schema or database per tenant | No: migrations and pooling multiply |

Required order: separate roles (owner for migrations, application without superuser, `BYPASSRLS` or ownership, read-only) →
`SET LOCAL app.tenant_id` per transaction → policies with `FORCE` → a separate audited role for cross-tenant jobs → tests with
pooled connections that a tenant never leaks into the next transaction. A missing setting must return **no rows**, not all.

Before any extraction: T1 and T7 fixed, composite keys applied, RLS decision made from the pilot, two-tenant tests per
endpoint and consumer.

## 4. Database impact
| Migration | Content | Existing data |
|---|---|---|
| V18 (19.3) | New table `playbook_action_executions` (tenant, run, step, generation, key, class, status `CLAIMED/SUCCEEDED/FAILED/UNKNOWN`, claim token, deadline, result, actor, times; partial unique indexes) and `playbook_run_leases`; composite tenant keys | Untouched; no column or constraint of an existing table changes |
| V19 (19.9, separate approval) | Composite foreign keys, added `NOT VALID` then validated; short locks | Must validate; mismatches block it (demo: none) |
| Roles, RLS | Scripts for disposable databases | Not applied anywhere else |

New statuses live in the ledger, **not** in `playbook_runs` or `playbook_run_steps`, so their CHECK constraints and API enums stay.
Nothing is migrated on the demo or development database. Verification as in Phase 18: in-memory PostgreSQL created by the previous
image, checksums before and after, history rows compared, old image started on the new schema.

## 5. API impact
| Change | Compatible? |
|---|---|
| All 255 operations, paths, statuses and fields stay | Yes; enforced by the contract tests |
| Retry accepts an optional body `{confirmUnknownOutcome, reason}` | Yes, additive; without a body works as today |
| New error `409 OUTCOME_UNKNOWN` on retry, only for the new situation | Yes; the UI shows error messages as text |
| Catalogue gains the action's safety class | Additive field |
| A long run returns `RUNNING` instead of a final status | Allowed by today's contract; UI polls |
| `GET /.well-known/jwks.json` | New, internal |
| `503` when session state cannot be checked | New only with a remote source (not in Phase 19) |

Limit: confirming an unknown outcome needs the API or a new run, because the Angular UI is not changed.

## 6. Security impact
**Improves:** no unrecorded actions (audit before and after), no duplicate execution through races, emergency stop, suspended
tenants stop, strict key selection, `sv` equality, smaller database privileges (pilot).
**New risks:** private key handling (environment secret, never logged, 3072 bit, startup check), a public JWKS endpoint, more
states to reason about, parameters of actions stored in the ledger (stored as a hash plus the existing redacted view; secrets are
never parameters).
**Unchanged:** passwords, cookies, CSRF, rate limits, permissions, audit transaction rule (audit rows stay in the transaction of
the state they describe).

## 7. Testing requirements
| Area | Tests |
|---|---|
| Regression | 237 unit, 221 integration, 228 Angular, 28 E2E, API contract, in **both** execution modes |
| Crash | Stop at each point of §3.2 (fault hooks), also by killing a container on a disposable stack |
| Duplicates | Two approvals, approve and cancel, double retry, two workers, redelivered event: connector called exactly once |
| Unknown | Timeout after effect, exception, late answer after lease expiry, status lookup, each class |
| Transactions | Gateway refuses inside a transaction; connection pool of 2 with 20 slow connectors stays responsive |
| Recovery | Runs from `legacy` mode finish in `isolated` mode and the reverse |
| Tenant | Suspended tenant: no claims, ingestion refused, resumes after reactivation; two-tenant ledger access |
| JWT | Both algorithms, unknown `kid`, confusion, `none`, wrong `aud`, rotation, removed key, rollback image, existing sessions kept |
| Session | Lower, equal and higher `sv`; cache with other tenant; state source down |
| RLS pilot | Missing tenant, wrong tenant, pooled reuse, jobs, query plans before and after |
| Performance | k6 and a 200-run burst; p95 of other routes within 10 % |

## 8. Rollback strategy
| Step | Action | Data |
|---|---|---|
| 19.2 | Revert the commit | none |
| 19.3–19.5 | Set `execution=legacy` and restart. First stop the worker and wait until no ledger row is `CLAIMED`; unresolved runs are listed and decided by a person (they stay `RUNNING` in legacy mode, which would never pick them up) | V18 stays; unused tables are harmless |
| Image | Previous image starts on V18 (Phase 18 images tolerate newer migrations; older ones need the documented setting) | none |
| 19.7 | Remove the RS256 keys from configuration; HS256 was never stopped | none |
| 19.9 | Drop the disposable database; V19: drop the new keys, the old ones are kept until validated | none |

Never: `down -v`, deleting volumes, editing applied migrations, rewriting history.

## 9. Risks and dependencies
| # | Risk | L | I | Answer |
|---|---|---|---|---|
| 1 | A behaviour change nobody noticed in the executor | 2 | 3 | Characterisation tests first; `legacy` default until Review A |
| 2 | Wrong safety class makes an action repeat | 2 | 3 | Unclassified = `ONE_SHOT`; classes reviewed; test per action |
| 3 | Connectors that claim to honour keys but do not | 2 | 3 | Declared per connector, off by default; contract test per real connector |
| 4 | Two execution modes to maintain | 3 | 2 | Remove `legacy` one phase after Review A |
| 5 | Mode switched while runs are in flight | 2 | 2 | Documented drain; startup refuses `legacy` while claims are open |
| 6 | RS256 key leaked or lost | 1 | 3 | Two published keys; emergency procedure rehearsed |
| 7 | `sv` equality signs users out because of cache lag | 2 | 2 | Reload before refusing; two-instance test |
| 8 | RLS breaks jobs or slows queries | 2 | 3 | Pilot only; decision after measurement |
| 9 | Changing the Docker database role affects existing volumes | 2 | 3 | Not done in Phase 19; new roles only on disposable databases |
| 10 | Synchronous budget changes response times | 2 | 1 | Configurable; measured |
| 11 | Simulated connectors hide real-world failures | 3 | 2 | Fault connector; no claim of real-world proof |

**Dependencies:** Phase 18 branch; no new library needed for 19.1–19.8 (Nimbus JOSE is already used). Open from earlier phases:
base-image and Angular vulnerabilities, CI and Kubernetes never run.

## 10. Acceptance criteria
1. Gateway refuses to run inside a transaction, proven by test; no connector or provider call remains in one.
2. Each crash point ends in a recorded, recoverable state; no action is executed without a committed ledger and audit row.
3. Concurrency tests call the connector exactly once; `ONE_SHOT` never repeats without a confirmed, audited request.
4. Suspended tenants: no automation, no ingestion.
5. All existing tests and the API contract pass in both modes; Angular files unchanged by this phase.
6. RS256 accepted, JWKS served, all negative tests pass, HS256 still issued, existing sessions unaffected.
7. `sv` equality and tenant-keyed cache in place without false sign-outs in the two-instance test.
8. Written RLS measurement and recommendation; V19 tested on a copy.
9. Demo and development databases, volumes, `.env` files, `master` and Phase 18 history untouched; nothing pushed.
10. Updated documentation, and a go or no-go statement for extraction.

## 11. Playbook extraction readiness
**Assessment today: not ready. After 19.1–19.5: technically separable. After 19.7–19.9 and Reviews B–C: ready to be decided.**

| Aspect | Target | Ready today? | Open |
|---|---|---|---|
| **API boundaries** | `/playbooks`, `/playbook-runs` (13 operations) unchanged behind the route | Yes: no other module imports `playbook` (tested) | Idempotency keys on internal calls |
| **Internal APIs needed** | Alert summary by id; connector `actions`, `execute(key)`, `status(key)`; user display names | No | Contracts and contract tests; `execute` stays in Integration, which owns secrets |
| **Database ownership** | 4 tables, later ledger and leases, two sequences; own schema and role | Partly | Replace: `playbook_runs → alerts` key, joins to `alerts` and `users`, 4 keys to Identity (by tenant-checked calls and stored names) |
| **Events** | In: `alert.raised` v1. Out: `playbook.run.changed`, `audit.recorded` | Yes / no | Broker; remote inbox using the delivery record; audit only once the Identity phase allows it. Until then audit must be written by a synchronous, retried call **before** an action is claimed |
| **Authentication** | RS256 via JWKS; user token forwarded; service token for automation | No | 19.7, service tokens |
| **Authorization** | Same four `playbooks.*` permissions in the service; four-eyes stays local; automation acts with the playbook's tenant and scope `connector.execute` only | Yes / partly | Owner of an automatic run; re-check on approval |
| **Connector execution** | Never in the service: calls Integration with a key and deadline | After 19.5 | Timeout rules across the network are the unknown-outcome rules |
| **Failure recovery** | Worker, leases, ledger, resolver | After 19.4 | Alert or Integration down: run waits, no loss; Identity down: pause |
| **Deployment** | Own image, probes, 512 MB limit, one schema, network policy | No | Compose profile, kustomize base; Kubernetes never run |
| **Monitoring** | Runs by status, oldest waiting run, claims open, unknown outcomes, dead events, latency per connector; alert on any unknown or dead | Partly (outbox metric) | Dashboards, tracing |
| **Rollback** | Route back and flag back while tables stay in place ([audit §8.2](MICROSERVICES_AUDIT.md#82-plan-for-every-extraction)) | After 19.5 | Rehearse with runs in flight, waiting for approval and unknown |

**Go conditions:** all acceptance criteria; a documented decision on audit delivery; database role separation; a measured reason or an
explicit decision to extract for learning; and the review you asked for planned directly after extraction. If no measurement
supports it, staying in the monolith with this safer executor is a good result.

## 12. Decisions needed
| # | Question | Recommendation |
|---|---|---|
| 1 | Approve 19.1–19.5 first? | Yes; it is the safety work and stands alone |
| 2 | Who may confirm an unknown destructive action? | Someone with `playbooks.approve`, not the person who started the run |
| 3 | Unknown `SET_STATE` retried automatically within 15 minutes? | Yes, only for connectors that honour keys |
| 4 | Suspended tenants: refuse ingestion and pause automation? | Yes (changes behaviour for suspended tenants only) |
| 5 | Enable the playbook worker in plain `prod` (P10)? | Yes for playbooks; decide the other jobs separately |
| 6 | Extra audit row per action? | Yes |
| 7 | 19.7 (accept RS256) in Phase 19 or later? | In Phase 19, after Review A |
| 8 | V19 and database roles | Pilot only; separate approval to apply |

## 13. Corrections to earlier documents (to apply with the implementation)
- `SECURITY_MIGRATION.md` §5: names five foreign keys without the tenant; there are 13 among tenant tables.
- `SECURITY_MIGRATION.md` §2: raising `security_version` does not stop tokens forged with a leaked key; removing the key does.
- `OUTBOX.md`: the playbook consumer currently holds the dispatcher's transaction (P8).

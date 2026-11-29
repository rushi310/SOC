# CyberSOC Enterprise: Automation & Playbooks and Integrations (Batch 6)

Phase 11 (Integrations) and Phase 10 (Automation & Playbooks). Same architecture as earlier batches: Flyway
migrations (V10, V11), small JPA write models, SQL read models, tenant from the JWT, `@PreAuthorize` on every
endpoint, audit rows in the same transaction as every change, optimistic concurrency via `version`.

**Every connector is SIMULATED.** No configuration can make the platform contact a real system:
- **Catalog:** the server's catalog only contains simulated connectors, and startup fails if anything else is registered.
- **Database:** a CHECK constraint (`ck_integrations_simulated`) refuses any row that is not marked simulated.
- **Settings:** every URL setting must be `https` on a reserved test host (`.example`, `.test`, `.invalid`).

Allowing real connectors needs the platform owner's approval and a migration that drops both `simulated` checks
(V7 and V10).

## 1. Modules and dependencies

```
integration (connector SPI, catalog, configuration, secrets, health, ingestion)
    ├──> telemetry (TelemetryService.store)            ← ingested events
    └──> alert (AlertService.raise)                     ← ingested alerts ──(AlertRaisedEvent, after commit)──┐
playbook (definitions, runs, executor, triggers) ──> integration (actions), alert (manual runs for an alert)  │
    ▲────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

- **Integrations first.** Playbook ACTION steps call connector actions through `IntegrationService.execute`, which
  audits every attempt at the connector boundary.
- **The alert module never depends on playbooks.** `AlertService.raise` publishes `AlertRaisedEvent`, and
  `PlaybookTriggers` reacts **after commit**, so a rolled-back alert never triggers anything. Each playbook start runs
  in its own transaction.
- **The simulators are gone.** The Batch 2 alert generator and the Batch 5 telemetry generator are replaced by
  `SimulatedConnectorRuntime`, which pushes synthetic records through the **real ingestion pipeline** (mapping,
  validation, telemetry, alerts, counters, history). It runs in the local profile only. Integrations in OUTAGE mode
  deliver nothing.

## 2. Integrations (V10)

The V3 `integrations` table becomes a configurable connector:

| Column | Purpose |
|---|---|
| `connector_type`, `category` | Catalog key (`SIM_EDR` …) and category (SIEM, EDR, FIREWALL, IDENTITY, EMAIL, THREAT_INTEL, LOG_SOURCE) |
| `config` (JSONB) | Non-secret settings, validated against the type's field list |
| `secret_ciphertext`, `secret_fields` | AES-256-GCM encrypted secrets; only their names are ever returned |
| `ingest_token_hash`, `ingest_token_hint` | SHA-256 of the ingest token (shown once) and its first 8 characters |
| `enabled`, `status`, `health_*`, `consecutive_failures` | Lifecycle and the latest health check |
| `events_ingested`, `alerts_ingested`, `last_event_at` | Counters, updated with SQL by ingestion |

The V10 migration also:
- maps the existing seeded connectors to their simulated types;
- turns CLOUD, NETWORK and DNS sources into LOG_SOURCE connectors;
- adds `integration_health_checks` (history) and `integration_ingest_batches` (one row per push or pull, with up to
  20 rejection reasons).

Health and counters are written with SQL, so scheduled checks and ingestion never bump `version` and cannot make an
administrator's save fail as a concurrent change.

**Connector catalog** (SIMULATED):

| Type | Ingests | Actions |
|---|---|---|
| `SIM_SIEM` | alerts | — |
| `SIM_EDR` | process events, alerts | isolate host, release host, kill process |
| `SIM_FIREWALL` | connection logs, alerts | block IP, unblock IP |
| `SIM_IDP` | sign-ins, alerts | disable account, revoke sessions |
| `SIM_EMAIL` | alerts | quarantine sender |
| `SIM_THREAT_INTEL` | — | look up indicator (deterministic verdict and score) |
| `SIM_LOG_SOURCE` | events in the platform's own field names (`event.type`, `host.name` …), alerts | — |

**Settings every connector has:**
- `baseUrl` (reserved test hosts only);
- `apiKey` (secret, optional);
- `failureMode`: NONE, TRANSIENT (the first attempt of every action times out and health is DEGRADED) or OUTAGE
  (every call fails and health is DOWN). It exists to exercise retries and failure handling;
- `latencyMs`.

**Secrets:**
- Encrypted before they reach the database, with a key from `CONNECTOR_SECRET_KEY` (environment variable, at least 32
  characters, optional).
- The integration id is bound as associated data, so a ciphertext copied to another row does not decrypt.
- Without a key the platform runs normally but refuses to store secrets (`SECRET_STORAGE_UNAVAILABLE`).
- Secrets are never returned, never logged and never audited. Audit rows name the secrets that changed, never their
  values.

**Ingestion:** `POST /api/v1/ingest/events` with `X-Ingest-Token`. This route is machine-to-machine, not a user JWT.
- At most 500 records per request, in the connector's own format.
- Each record is mapped and validated on its own: addresses are normalised and checked, ports and byte counts
  checked, timestamps must fall within the last 7 days, and only known fields are accepted.
- Invalid records are rejected with their index and a reason; the rest are stored.
- Records with `"kind": "alert"` become alerts with their connector as source and `integration_id`.
- A wrong token gets 401 and a disabled integration 409.

**Health:**
- `POST …/health-checks` checks one connector now and is audited.
- Every enabled connector is checked every 5 minutes (local profile). These checks are not audited, but the history
  is kept.

## 3. Playbooks (V11)

A playbook is an ordered list of up to 20 steps.

| Step | What it does |
|---|---|
| ACTION | A connector action of one of the tenant's integrations. Parameters can use `{{alert.*}}` or `{{input.*}}` variables. Up to 5 attempts, with a retry delay that doubles each time. `onFailure`: STOP (default) or CONTINUE |
| APPROVAL | The run waits until someone with `playbooks.approve` who **did not start the run** approves (continue) or rejects (the run ends REJECTED) |
| NOTIFY | A message with variables, recorded as SIMULATED; nothing is sent |

**Variables** come from a fixed list: `alert.reference`, `alert.title`, `alert.severity`, `alert.source`,
`alert.sourceIp`, `alert.destinationIp`, plus `input.<name>` for values given when a run starts. Templates are only
substituted, never evaluated. A variable without a value fails the step permanently, and the reason is recorded.

**Validation:** definitions are checked against the tenant's integrations: the action must exist, required
parameters must be filled, there must be no unknown parameters or variables, and step keys must be unique. They are
checked again on activation.

**Lifecycle:** `DRAFT → ACTIVE ⇄ DISABLED`. An ACTIVE playbook is read-only (disable it to edit) and needs at least
one step.

**Triggers:**
- **MANUAL:** started with `playbooks.run`, optionally for an alert and with inputs.
- **ALERT:** starts for new alerts at or above a minimum severity, optionally only from some sources or with a word in
  the title, at most `maxRunsPerHour` times per hour (1–100).

**Runs:**
- A run keeps a snapshot of the steps and the variables, the state of every step, and **every attempt** in
  `playbook_step_attempts`: success, retryable or not, the message, and timing.
- Run statuses: `RUNNING`, `WAITING_APPROVAL`, `RETRY_WAIT`, `SUCCEEDED`, `FAILED`, `REJECTED`, `CANCELLED`.
- **Retries:** a transient failure with attempts left puts the step in RETRY_WAIT with `next_attempt_at`. The
  scheduler (every 10 s, local profile) resumes due runs, each in its own transaction.
- **Failure handling:**
  - a permanent failure, or the last attempt, fails the step;
  - the run then stops (FAILED) or, with CONTINUE, goes on, and a SUCCEEDED run then notes the steps that failed;
  - **Retry** resumes a FAILED run from the step that stopped it, with a fresh set of attempts, and the attempt
    history is kept;
  - **Cancel** ends a run that has not finished.
- **Audit:** `PLAYBOOK_RUN_STARTED`, `_APPROVAL_REQUESTED`, `_STEP_APPROVED`, `_STEP_REJECTED`, `_RUN_SUCCEEDED`,
  `_RUN_FAILED`, `_RUN_CANCELLED`, `_RUN_RETRIED` and `PLAYBOOK_CREATED`, `_UPDATED`, `_ACTIVATED`, `_DISABLED`.
  Every connector call is also audited as `INTEGRATION_ACTION_EXECUTED`. Automatic runs have no actor.

## 4. Permissions

| Role | integrations.read | integrations.manage | playbooks.read | playbooks.manage | playbooks.run | playbooks.approve (V2) |
|---|---|---|---|---|---|---|
| Platform Owner | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| SOC Manager | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Tier 1 Analyst | | | ✓ | | | |
| Tier 2 Responder | ✓ | | ✓ | | ✓ | |
| Threat Hunter | | | ✓ | | | |
| Detection Engineer | ✓ | | | | | |
| Threat Intel Analyst | | | | | | |
| Auditor | ✓ | | ✓ | | | |

Tier 2 starts runs and a manager approves them. Whoever started a run can never approve it (`SELF_APPROVAL`), even
with the permission.

## 5. API

| Area | Endpoints |
|---|---|
| Integrations | `GET /integrations/catalog`, `GET/POST /integrations`, `GET/PATCH /integrations/{id}`, `POST …/enable`, `…/disable`, `GET/POST …/health-checks`, `GET …/ingestion`, `POST …/ingest-token`, `GET /integrations/actions` |
| Ingestion | `POST /ingest/events` (`X-Ingest-Token`) |
| Playbooks | `GET/POST /playbooks`, `GET/PATCH /playbooks/{id}`, `POST …/activate`, `…/disable`, `POST …/runs` |
| Runs | `GET /playbook-runs` (`playbookId`, `alertId`, `status`), `GET /playbook-runs/{id}`, `POST …/steps/{stepId}/approve`, `…/reject`, `POST …/cancel`, `…/retry` |

All paths are under `/api/v1`. Error codes:
- **Integrations:** `REAL_ENDPOINT_NOT_ALLOWED`, `UNKNOWN_CONNECTOR_TYPE`, `INVALID_CONFIGURATION`,
  `INTEGRATION_NAME_TAKEN`, `SECRET_STORAGE_UNAVAILABLE`, `INTEGRATION_DISABLED`, `INGESTION_NOT_SUPPORTED`,
  `INVALID_INGEST_TOKEN`, `BATCH_TOO_LARGE`.
- **Playbooks:** `INVALID_PLAYBOOK`, `PLAYBOOK_EMPTY`, `PLAYBOOK_NOT_ACTIVE`, `PLAYBOOK_NAME_TAKEN`, `SELF_APPROVAL`.
- **Shared:** `INVALID_TRANSITION`, `CONCURRENT_MODIFICATION`.

## 6. Angular

- **`features/integrations`:**
  - connector cards with health, the SIMULATED badge and counters;
  - add an integration: choose a type from the catalog, then a form generated from the type's fields, with secrets as
    password inputs that are never prefilled;
  - detail: test the connection, enable or disable, health history, ingestion batches with rejection reasons, the
    ingest token (shown once) with a `curl` example, the offered actions, and settings with secret status.
- **`features/playbooks`** ("Automation"):
  - list;
  - editor: trigger, conditions, steps with connector-action selection and parameters generated from the action, and
    retries, failure behaviour and ordering per step;
  - detail with a run form that asks for every `{{input.*}}` the steps use;
  - run list with a status filter;
  - run detail: steps, attempt history, approve or reject with a note, cancel and retry; it refreshes itself while
    the run is moving.

## 7. Not in scope (scheduled)

| Item | Plan |
|---|---|
| Real connectors (vendor APIs, syslog/agent collectors, external TI feeds) | Only after the platform owner approves; needs a migration dropping the `simulated` checks |
| Containment actions of incidents executed through EDR/firewall connectors (still SIMULATED in the incident module) | Later iteration |
| Scheduled/recurring playbooks, branching (conditions) and parallel steps | Later iteration of Phase 10 |
| Ingest rate limiting per token | Done in Batch 8 |
| Key rotation for `CONNECTOR_SECRET_KEY` | Open (SECURITY.md §7) |
| Scheduler locks for several API instances (engine, retries, connector runtime) | Done in Batch 8 (`JobLocks`) |

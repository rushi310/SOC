# CyberSOC Enterprise: Threat Hunting and Detection Engineering (Batch 5)

Phase 8 (Threat Hunting) and Phase 9 (Detection Engineering). Same architecture as Batches 3 and 4: Flyway migrations
(V7–V9), small JPA write models, SQL read models, tenant from the JWT, `@PreAuthorize` on every endpoint, audit rows
in the same transaction as every change, optimistic concurrency via `version`.

All telemetry is **synthetic**. A CHECK constraint (`ck_telemetry_events_simulated`) refuses any row that is not marked
simulated, until authorised integrations replace the generator in Phase 11.

## 1. Modules and dependencies

```
telemetry  (query language, event store, search)      attack (ATT&CK reference data)
    ▲   ▲                                                  ▲   ▲
    │   └────────────── detection ─────────────────────────┘   │
    │                    (rules, versions, tests, engine) ──> alert (AlertService.raise)
    └────────── hunting ──> detection (promote), investigation (open/link), alert (raise/link)
```

- **telemetry** (V7) is shared. Hunts and rules use the same parser, so a hunt's filter can become a rule unchanged.
- **detection** (V8) never calls hunting.
- **hunting** (V9) depends on detection, investigation and alert, but only through their services. It never writes
  their tables.
- **alerts**: the new `AlertService.raise(NewAlert)` is the only way other modules create alerts. It also writes the
  audit row; the actor is the user for hunts and null for the engine.

## 2. Data model

```
telemetry_events  (SIMULATED only; tenant, time, type, host, user, IPs, port, process, command line, DNS, sign-in…)
attack_tactics ──* attack_technique_tactics *── attack_techniques (technique ← sub-technique)      platform-wide

detection_rules (DET-000123) ──* detection_rule_versions   (immutable: a trigger refuses UPDATE/DELETE)
     │                       ──* detection_rule_techniques ──> attack_techniques
     │                       ──* detection_rule_test_cases (event JSON + expected match; apply to every version)
     │                       ──* detection_rule_tests      (one row per test run of one version)
     │                       ──* detection_alerts ──> alerts   (engine bookkeeping: group key, window, counts)
     └──* detection_rule_events (timeline)

hunts (HNT-000123) ──* hunt_techniques ──> attack_techniques
     ├──* hunt_runs (query as run, window, counts, snapshot of ≤ 100 result rows)
     ├──* hunt_alerts ──> alerts            (origin RAISED from an event, or LINKED)
     ├──* hunt_investigations ──> investigations
     ├──* hunt_rules ──> detection_rules    (rules promoted from the hunt)
     └──* hunt_events (timeline)
```

Every child table references `(tenant_id, parent_id)`, so a row can never point into another tenant. Telemetry is
purged after 30 days by the generator. A run's snapshot keeps its results readable after the purge.

## 3. Telemetry query language

The language is parsed by `QueryParser` and compiled by `SqlCompiler`; raw SQL is never accepted.

```
query     := filter ( '|' 'count' 'by' field ( ',' field )* )?
filter    := '*' | or            or := and ('or' and)*     and := not ('and' not)*
not       := 'not' not | '(' or ')' | field op value | field 'in' '(' values ')' | field 'exists'
op        := =  !=  >  >=  <  <=  contains  startswith  endswith  cidr
```

| Field type | Fields | Operators |
|---|---|---|
| text (case-insensitive) | `host.name`, `user.name`, `process.name`, `process.command_line`, `process.parent_name`, `file.path`, `file.hash`, `dns.query`, `network.protocol`, `auth.method`, `event.sensor` | `= != contains startswith endswith in exists` |
| enum | `event.type` (process, network, dns, authentication, file), `event.action` (allowed, blocked), `auth.outcome` (success, failure) | `= != in exists` |
| IP | `source.ip`, `destination.ip` (defanged input accepted) | `= != cidr in exists` |
| number | `destination.port`, `network.bytes_out` | `= != > >= < <= in exists` |

Safety rules:
- **Column names** come only from the `TelemetryField` whitelist.
- **Values** are always bound as parameters.
- **LIKE wildcards** in user text are escaped.
- **Limits per query:** at most 4 000 characters, 50 conditions, nesting depth 10, 50 values per list and 3 grouping
  fields.
- **Limits per run:** at most 31 days of data and 500 rows, with a statement timeout of 5 s.
- **Errors** report the position of the problem; the editor marks it in the query.
- **Missing values:** each condition is wrapped in `COALESCE(…, FALSE)`, so a missing value makes it false, and `not`
  behaves the same in SQL and in the in-memory `EventMatcher`. Rule test cases use that matcher, and an integration
  test checks that SQL and memory agree on the same events.

## 4. Detection rules

**Definition** (versioned): a filter query (no `| count by`), up to 3 grouping fields, a threshold (1–10 000 events), a
window (1–1 440 min) and a severity. "N matching events of one group within W minutes raise one alert."

**Lifecycle:** `DRAFT → ACTIVE ⇄ DISABLED → DEPRECATED`. Any state except DEPRECATED can be deprecated, and a
deprecated rule is read-only.

| Action | From | Needs | Notes |
|---|---|---|---|
| Save version N+1 | not deprecated | `detections.manage` | Immutable; the deployed version keeps running ("v N+1 not deployed") |
| Restore version k | not deprecated | `detections.manage` | Copies k into a new version; history is never rewritten |
| Run test | not deprecated | `detections.manage` | Cases in memory + backtest (1/7/30 days) with the version's grouping, threshold, window |
| Deploy | DRAFT, or ACTIVE/DISABLED with a newer version | `detections.deploy` | **Gate:** the latest test run of the latest version must have passed |
| Disable / Enable | ACTIVE / DISABLED | `detections.deploy` | Disabled rules are not evaluated |
| Deprecate | any but DEPRECATED | `detections.manage` | Final |

A test run **passes** when it has at least one case and every case passes. The database enforces the same rule.
Backtest numbers are shown as a noise estimate and are not part of the gate.

**Engine** (`DetectionEngine`, every 60 s in the local profile, off in tests):
- **Evaluation:** for each ACTIVE rule it runs the deployed version over `[now − window, now]`. Each group reaching the
  threshold raises one NEW alert (source "Detection rule", severity from the version, IPs from the group keys).
- **Suppression:** a group that already alerted within the window is skipped.
- **Flood guard:** at most 25 alerts per rule per run.
- **Isolation:** each rule runs in its own transaction, so one failing rule does not block the others.
- **Scaling:** with several API instances a lease lets one of them run the engine per interval (`JobLocks`, Batch 8).

**Coverage:**
- A technique is **covered** when an ACTIVE rule maps to it or to one of its sub-techniques.
- It is **planned** when only draft or disabled rules map to it.
- The ATT&CK data is a subset of the Enterprise matrix: 14 tactics and 82 techniques and sub-techniques, MITRE
  ATT&CK® identifiers and names.

## 5. Threat hunting

**Hunts:**
- A hunt is a title, a hypothesis, a query (aggregation allowed) and an ATT&CK mapping.
- It is `ACTIVE`, or `CONCLUDED` with an outcome (threat found, no findings, inconclusive) and a written conclusion.
- A concluded hunt is read-only until it is reopened.

**Actions on a hunt:**

| Action | Needs | Effect |
|---|---|---|
| Run | `hunts.manage` | Runs the current query over a window (default 7 days) and stores the run with its snapshot |
| Raise alert | `hunts.manage` | NEW alert from one event (source "Threat hunt", event time and IPs), linked as RAISED |
| Link / unlink alerts | `hunts.manage` | The alerts themselves are not changed |
| Open / link investigation | `hunts.manage` + `investigations.manage` | `InvestigationService.create` with the hypothesis; the hunt's alerts are linked |
| Promote to rule | `hunts.manage` + `detections.manage` | DRAFT rule: the filter becomes the query, `count by` becomes the grouping, the ATT&CK mapping is copied |
| Query console | `hunts.manage` or `detections.manage` | Ad-hoc search, audited (`TELEMETRY_SEARCHED`) |

**Dashboard:**
- active, concluded and threat-found hunt counts;
- runs over 7 days, alerts raised and investigations from hunts;
- telemetry volume over 14 days and by type over 24 h;
- recent runs;
- hunted techniques with the number of active rules, where 0 marks a detection gap.

## 6. Permissions (V7)

| Role | hunts.read | hunts.manage | detections.read | detections.manage | detections.deploy (V2) |
|---|---|---|---|---|---|
| Platform Owner | ✓ | ✓ | ✓ | ✓ | ✓ |
| SOC Manager | ✓ | ✓ | ✓ | | |
| Tier 1 Analyst | | | | | |
| Tier 2 Responder | ✓ | | ✓ | | |
| Threat Hunter | ✓ | ✓ | ✓ | ✓ | |
| Detection Engineer | ✓ | | ✓ | ✓ | ✓ |
| Threat Intel Analyst | ✓ | | ✓ | | |
| Auditor | ✓ | | ✓ | | |

Hunters author and test rules but cannot deploy them. Deploying stays with detection engineers and the platform owner,
and requires a passing test. A four-eyes approval for deployment was not added: the test gate is the control.

## 7. API

| Area | Endpoints |
|---|---|
| Telemetry | `GET /telemetry/fields`, `POST /telemetry/validate`, `POST /telemetry/search`, `GET /telemetry/events/{id}` |
| ATT&CK | `GET /attack/matrix` |
| Rules | `GET/POST /detections/rules`, `GET/PATCH /detections/rules/{id}`, `GET/POST …/versions`, `POST …/restore`, `GET/POST …/test-cases`, `DELETE …/test-cases/{caseId}`, `GET/POST …/tests`, `POST …/deploy`, `…/disable`, `…/enable`, `…/deprecate`, `GET …/alerts`, `GET …/timeline` |
| Coverage | `GET /detections/coverage` |
| Hunting | `GET /hunting/dashboard`, `GET/POST /hunting/hunts`, `GET/PATCH /hunting/hunts/{id}`, `POST …/conclude`, `…/reopen`, `GET/POST …/runs`, `GET …/runs/{runId}`, `GET/POST …/alerts`, `POST …/alerts/link`, `DELETE …/alerts/{alertId}`, `GET/POST …/investigations`, `POST …/investigations/link`, `DELETE …/investigations/{id}`, `GET …/rules`, `POST …/promote`, `GET …/timeline` |

All paths are under `/api/v1`. Errors use the usual Problem Details codes:
- `INVALID_QUERY`, with the position in the message;
- `INVALID_GROUPING`, `INVALID_TIME_RANGE`, `UNKNOWN_TECHNIQUE`, `INVALID_TEST_EVENT`;
- `TEST_REQUIRED`, `ALREADY_DEPLOYED`, `NO_CHANGES`, `RULE_NAME_TAKEN`;
- `INVALID_TRANSITION`, `CONCURRENT_MODIFICATION`.

## 8. Angular

**Shared module (`shared/telemetry`):** `TelemetrySharedModule`, imported by both features. It contains:
- the query editor, which validates as you type, marks the problem and has a field reference;
- the results view: expandable events with an optional action, or a group table;
- the ATT&CK technique picker;
- `TelemetryApiService`.

**`features/detection-engineering`:**
- rule list (filters, sort and paging in the URL; `?technique=` filter);
- create;
- rule workspace: definition and new version, Tests, Versions with restore, Alerts, Timeline; lifecycle buttons follow
  `allowedActions`, and the deploy gate shows its reason;
- ATT&CK coverage matrix.

**`features/threat-hunting`:** dashboard, hunt list, create (prefilled from the console), query console, and the hunt
workspace: Results (runs, snapshots, raise alert), Findings (alerts, investigations, rules) and Timeline.

## 9. Not in scope (scheduled)

| Item | Plan |
|---|---|
| Real telemetry sources and log ingestion | Phase 11 (Integrations) |
| Sigma/YARA import or export, regex operators, joins across event types | Later iteration of Phase 9 |
| Scheduled (recurring) hunts and hunt notebooks | Later iteration of Phase 8 |
| Engine lock for several API instances | Done in Batch 8 |
| Partitioning of telemetry; retention beyond the simulator's purge | Open |
| Alert page showing the rule or hunt that raised it (today in the alert description) | Phase 12 UI pass |

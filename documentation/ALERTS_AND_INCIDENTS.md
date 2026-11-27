# CyberSOC Enterprise: Alert Operations and Incident Management (Batch 3)

Phase 4 (Alert Operations) and Phase 5 (Incident Management). This document is the design that the
implementation follows: schema, state machines, API contracts, permissions and the Angular structure.

## 1. Dependencies and order

```
Batch 2 foundations (auth, RBAC, audit, tenant from JWT, V3 core tables, dashboard)
        │
        ▼
V4 migration ── alerts: disposition, resolution, incident link; alert_events
        │       incidents: classification, ownership, resolution; tasks, evidence, timeline, containment
        ▼
Phase 4 alert API ──► Phase 5 incident API (links alerts, so it depends on the alert module's service)
        │                        │
        ▼                        ▼
Angular alert queue + detail ──► Angular incident list, create (from selected alerts), detail workspace
```

Phase 5 depends on Phase 4: an incident links alerts and moves them to `ESCALATED`. The incident module talks to
alerts only through `AlertService` (never `AlertRepository`), keeping the modular-monolith boundary.

## 2. ER diagram (after V4)

```
tenants 1───* users
   │
   ├──* alerts ────────────────*──0..1 incidents          alerts.incident_id → incidents (same tenant, composite FK)
   │     │  assignee_id → users                            incidents.assignee_id → users (owner)
   │     └──* alert_events (history: status, assignment, disposition, comments, links)
   │
   └──* incidents
         ├──* incident_tasks        (assignee, status, due date)
         ├──* incident_evidence     (typed indicator / artefact reference, SHA-256 optional)
         ├──* incident_events       (timeline: every change, note, link, task, evidence, containment step)
         └──* containment_actions   (request → approve/reject → execute; requester ≠ approver)
```

Every new table carries `tenant_id`. Child rows reference their parent through a **composite foreign key**
`(tenant_id, parent_id) → parent (tenant_id, id)`, so the database itself rejects a row whose parent belongs to
another tenant, as a second line of defence behind the service checks.

### New / changed columns
| Table | Column | Notes |
|---|---|---|
| `alerts` | `disposition` | `TRUE_POSITIVE`, `BENIGN_POSITIVE`, `FALSE_POSITIVE`, `DUPLICATE`, `UNDETERMINED`; required iff `CLOSED` |
| `alerts` | `resolution_note` | Free text recorded at close |
| `alerts` | `incident_id` | The incident the alert was escalated into (at most one) |
| `incidents` | `category` | `MALWARE`, `PHISHING`, `UNAUTHORIZED_ACCESS`, `DATA_EXFILTRATION`, `DENIAL_OF_SERVICE`, `INSIDER_THREAT`, `POLICY_VIOLATION`, `OTHER`, `UNCLASSIFIED` |
| `incidents` | `created_by`, `resolution_summary`, `closed_at` | Summary required to close |

Existing closed rows (seed data) are backfilled by V4 with `UNDETERMINED` / an explicit "backfilled" note, so the
new check constraints hold for all data. **V1–V3 are not modified.**

## 3. Alert state machine

```
              start / assign-to-self
      ┌──────┐ ─────────────────────► ┌─────────────┐
      │ NEW  │                        │ IN_PROGRESS │
      └──────┘ ◄───────────────────── └─────────────┘
       │   │        (no way back)            │    │
       │   └──── escalate ───────┐  escalate │    │ close (disposition)
       │                         ▼           ▼    ▼
       │                      ┌───────────┐     ┌────────┐
       │                      │ ESCALATED │────►│ CLOSED │
       │                      └───────────┘close└────────┘
       └──────────── close (disposition) ────────►  │
                                                     │ reopen
                         IN_PROGRESS ◄───────────────┘
```

| From → To | Action | Rule |
|---|---|---|
| NEW → IN_PROGRESS | `start` | Unassigned alerts are assigned to the caller |
| NEW / IN_PROGRESS → ESCALATED | `escalate` | Note required; also happens automatically when linked to an incident |
| NEW / IN_PROGRESS / ESCALATED → CLOSED | `close` | `disposition` required; `closed_at` set |
| CLOSED → IN_PROGRESS | `reopen` | Reason required; disposition and `closed_at` cleared |
| any non-closed | `assign` / `unassign` | Assignee must be an ACTIVE user of the same tenant holding `alerts.assign` |

Any other transition returns `409 INVALID_TRANSITION`. Every state-changing request carries the `version` the client
last saw; a mismatch returns `409 CONCURRENT_MODIFICATION` (two analysts cannot silently overwrite each other).

## 4. Incident state machine (NIST SP 800-61 lifecycle)

```
OPEN ──► INVESTIGATING ──► CONTAINED ──► ERADICATED ──► RECOVERED ──► IN_REVIEW ──► CLOSED
              ▲   │             │                                        │   ▲          │
              │   └─────────────┼──── (no containment needed) ───────────┘   │          │
              │                 └──────── back to INVESTIGATING              │          │
              └───────────────────────── review found gaps ◄─────────────────┘          │
              └────────────────────────────────── reopen ◄──────────────────────────────┘
```

| From | Allowed next states |
|---|---|
| OPEN | INVESTIGATING |
| INVESTIGATING | CONTAINED, IN_REVIEW |
| CONTAINED | ERADICATED, INVESTIGATING |
| ERADICATED | RECOVERED |
| RECOVERED | IN_REVIEW |
| IN_REVIEW | CLOSED, INVESTIGATING |
| CLOSED | INVESTIGATING (reopen) |

Guards: `CLOSED` requires a `resolutionSummary`, no open tasks (`OPEN`/`IN_PROGRESS`) and no containment action still
`PENDING_APPROVAL` or `APPROVED`. Closing sets `resolved_at`/`closed_at` (feeding the dashboard's MTTR/SLA); reopening
clears them. SLA due time is set at creation from severity: CRITICAL 4 h, HIGH 24 h, MEDIUM 72 h, LOW 7 days.

### Containment approval workflow

```
request (incidents.contain) ──► PENDING_APPROVAL ──approve (containment.approve, not the requester)──► APPROVED
                                       │                                                                 │
                                       ├──reject (containment.approve) ──► REJECTED                      │ execute (incidents.contain)
                                       └──cancel (requester / incidents.contain) ──► CANCELLED           ▼
                                                                                                     EXECUTED
```

Four-eyes rule: the approver must differ from the requester, enforced in the service **and** by a CHECK constraint.
**Execution is SIMULATED** in this batch: no EDR/firewall/IdP connector exists yet (Phase 11). An executed action is
stored with `simulated = true` and the result text says so; the UI shows a SIMULATED badge.

## 5. API contracts (`/api/v1`, bearer JWT, tenant from the token)

Lists return `PageResponse { content, page, size, totalElements, totalPages }`. Errors are RFC 7807 with `code`.

### Alerts
| Method | Path | Permission | Body / query | Result |
|---|---|---|---|---|
| GET | `/alerts` | `alerts.read` | `q`, `severity` (multi), `status` (multi), `assignee` (`me`, `unassigned`, user id), `source`, `incidentId`, `from`, `to`, `sort` (`detectedAt`, `severity`, `status`, `riskScore`, `reference`, `title`, `,asc|desc`), `page`, `size` ≤ 100 | `PageResponse<AlertSummary>` |
| GET | `/alerts/{id}` | `alerts.read` | | `AlertDetail` |
| GET | `/alerts/{id}/events` | `alerts.read` | | `AlertEvent[]` newest first |
| POST | `/alerts/{id}/assign` | `alerts.assign` | `{ assigneeId \| null, version }` | `AlertDetail` |
| POST | `/alerts/{id}/start` | `alerts.assign` | `{ version }` | `AlertDetail` |
| POST | `/alerts/{id}/escalate` | `alerts.assign` | `{ note, version }` | `AlertDetail` |
| POST | `/alerts/{id}/close` | `alerts.close` | `{ disposition, note?, version }` | `AlertDetail` |
| POST | `/alerts/{id}/reopen` | `alerts.close` | `{ reason, version }` | `AlertDetail` |
| POST | `/alerts/{id}/comments` | `alerts.assign` | `{ text }` | `AlertEvent` (201) |

`AlertSummary`: `id, reference, title, severity, status, source, sourceIp, destinationIp, riskScore, assigneeId,
assigneeName, incidentId, incidentReference, detectedAt`. `AlertDetail` adds `description, disposition,
resolutionNote, occurredAt, closedAt, integrationName, version, allowedActions[]`.

### Incidents
| Method | Path | Permission | Body / query |
|---|---|---|---|
| GET | `/incidents` | `incidents.read` | `q`, `status`, `severity`, `category`, `assignee`, `sort` (`createdAt`, `severity`, `status`, `slaDueAt`, `reference`, `title`), `page`, `size` |
| POST | `/incidents` | `incidents.update` | `{ title, description?, severity, category, assigneeId?, alertIds[] }` → 201 `IncidentDetail` |
| GET | `/incidents/{id}` | `incidents.read` | → `IncidentDetail` (counts, allowedTransitions) |
| PATCH | `/incidents/{id}` | `incidents.update` | `{ title?, description?, severity?, category?, version }` (classification) |
| POST | `/incidents/{id}/assign` | `incidents.update` | `{ assigneeId \| null, version }` |
| POST | `/incidents/{id}/transition` | `incidents.update` | `{ status, note?, resolutionSummary?, version }` |
| GET / POST | `/incidents/{id}/alerts` | read / `incidents.update` | POST `{ alertIds[] }` links and escalates |
| DELETE | `/incidents/{id}/alerts/{alertId}` | `incidents.update` | unlink (alert returns to `IN_PROGRESS`) |
| GET / POST | `/incidents/{id}/tasks` | read / `incidents.update` | `{ title, description?, assigneeId?, dueAt? }` |
| PATCH | `/incidents/{id}/tasks/{taskId}` | `incidents.update` | `{ status?, assigneeId?, version }` |
| GET / POST | `/incidents/{id}/evidence` | read / `incidents.update` | `{ kind, label, value, sha256? }` |
| GET | `/incidents/{id}/timeline` | `incidents.read` | → `IncidentEvent[]` |
| POST | `/incidents/{id}/notes` | `incidents.update` | `{ text }` |
| GET / POST | `/incidents/{id}/containment-actions` | read / `incidents.contain` | `{ actionType, target, reason }` |
| POST | `/incidents/{id}/containment-actions/{aid}/approve` | `containment.approve` | `{ note? }` |
| POST | `/incidents/{id}/containment-actions/{aid}/reject` | `containment.approve` | `{ note }` |
| POST | `/incidents/{id}/containment-actions/{aid}/execute` | `incidents.contain` | (SIMULATED) |
| POST | `/incidents/{id}/containment-actions/{aid}/cancel` | `incidents.contain` | |

### Assignee directory
| GET | `/users/assignees?capability=ALERTS\|INCIDENTS` | `alerts.assign` / `incidents.update` | `[{ id, displayName }]` active users of the tenant holding the matching permission |

### Error codes added
`INVALID_TRANSITION` (409), `CONCURRENT_MODIFICATION` (409), `INVALID_ASSIGNEE` (422), `ALERT_ALREADY_LINKED` (409),
`INCIDENT_CLOSE_BLOCKED` (409), `SELF_APPROVAL_FORBIDDEN` (403), `CONTAINMENT_NOT_APPROVED` (409).
Resources of another tenant always answer `404 RESOURCE_NOT_FOUND` (their existence is not revealed).

## 6. Permission matrix

`containment.approve` is new (V4). Everything else reuses the V2 catalogue.

| Operation | Owner | Manager | Tier 1 | Tier 2 | Hunter | Det. Eng. | TI Analyst | Auditor |
|---|---|---|---|---|---|---|---|---|
| View alerts, detail, history (`alerts.read`) | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| Assign, start, escalate, comment (`alerts.assign`) | ✔ | ✔ | ✔ | ✔ | | | | |
| Close with disposition, reopen (`alerts.close`) | ✔ | ✔ | ✔ | ✔ | | | | |
| View incidents (`incidents.read`) | ✔ | ✔ | ✔ | ✔ | ✔ | | ✔ | ✔ |
| Create, classify, assign, transition, link alerts, tasks, evidence, notes (`incidents.update`) | ✔ | ✔ | | ✔ | | | | |
| Request / execute / cancel containment (`incidents.contain`) | ✔ | ✔ | | ✔ | | | | |
| Approve / reject containment (`containment.approve`) | ✔ | ✔ | | | | | | |

Every row is enforced by `@PreAuthorize` on the endpoint. Angular hides controls with `*appHasPermission`, which is UX
only. Every mutation writes an `audit_logs` row (`ALERT_*`, `INCIDENT_*`, `CONTAINMENT_*`) in the same transaction.

## 7. Backend structure

```
com.cybersoc.alert/        Alert (entity), AlertStatus, AlertDisposition, AlertEvent(+Repository), AlertRepository,
                           AlertQueryRepository (SQL read model: search/filter/sort/page), AlertService, AlertController, AlertDtos
com.cybersoc.incident/     Incident, IncidentStatus, IncidentCategory, IncidentTask, IncidentEvidence, IncidentEvent,
                           ContainmentAction (+ repositories), IncidentQueryRepository, IncidentService,
                           ContainmentService, IncidentController, IncidentDtos
com.cybersoc.user/         UserDirectoryService + AssigneeController (eligible assignees)
com.cybersoc.common/       SortSpec (whitelisted sort parsing), version check helper
```

## 8. Angular structure

```
core/services/assignee-directory.service.ts      shared by both features (features never import each other)
shared/pipes/enum-label.pipe.ts                  IN_PROGRESS → "In progress"
features/alerts/
  models/alert.models.ts                         typed DTOs + query + enums
  services/alerts-api.service.ts                 HttpClient wrapper (HttpParams built from the query)
  components/alert-list/                         server-side queue: filters ↔ URL query params, MatSort, MatPaginator,
                                                 row selection → "Create incident" (/incidents/new?alerts=…)
  components/alert-detail/                       detail, permission-aware actions, history timeline
features/incidents/
  models/incident.models.ts
  services/incidents-api.service.ts
  components/incident-list/                      server-side list with filters and SLA indicator
  components/incident-create/                    typed reactive form, prefilled alert ids
  components/incident-detail/                    workspace: header, lifecycle, classification, owner, tabs
  components/incident-alerts/ incident-tasks/ incident-evidence/ incident-containment/ incident-timeline/
```

Data flow: component → typed API service → `HttpClient` → interceptors (auth, errors) → API. List state lives in
the URL (`?q=…&severity=…&page=…`), so filters survive reloads and are shareable; `switchMap` cancels stale requests.

## 9. Implementation plan
1. V4 migration + seed adjustments (dispositions/resolutions for closed demo data, demo incident links).
2. Alert module: entity rules (state machine as code), read model, service with audit + history, controller, tests.
3. Assignee directory.
4. Incident module: entities, lifecycle rules, linking through AlertService, tasks, evidence, timeline,
   containment workflow, controller, tests.
5. Angular: shared pipe and directory service, alert queue + detail, incident list/create/detail, specs.
6. Full test suites, both builds, browser verification on a separate database, documentation.

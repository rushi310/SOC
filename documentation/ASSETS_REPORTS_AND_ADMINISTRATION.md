# CyberSOC Enterprise: Assets & Exposure, Reports & Administration (Batch 7)

Phase 12 (Asset & Exposure Management) and Phase 13 (Reports & Administration). Same architecture as earlier
batches: Flyway migrations V12–V15, small JPA write models or SQL writes with a version check, SQL read models, the
tenant taken from the JWT, `@PreAuthorize` on every endpoint, and an audit row in the same transaction as every change.

**Everything that would touch a real system is SIMULATED.** Discovery and vulnerability scans generate their results
deterministically from their input; nothing is probed. Database CHECK constraints refuse any discovery run or scan that
is not marked simulated, discovery only accepts private IPv4 ranges, and the demo catalogue uses invented `SYN-`
identifiers. The platform sends no e-mail: password links are handed over by an administrator.

## 1. Modules and dependencies

```
asset (inventory, links, discovery) ──> alert (AlertRaisedEvent, after commit: automatic links)
exposure (catalogue, exposures, scans, risk) ──> asset (summaries, alert counts, stored scores)
       ▲─────────── AssetChangedEvent (same transaction) ───────────┘
report (catalogue, engine, runs, dashboards) ──> SQL read model over alerts, incidents, exposures, assets, audit
admin (users, roles, tenants, system) ──> auth (password links), user, tenant
auth ──> tenant (TenantDirectory: suspended tenants cannot sign in or refresh)
```

- The **asset module never depends on exposure**. It publishes `AssetChangedEvent` when anything that moves risk
  changes (criticality, classification, internet exposure, links); `ExposureService` rescores in the same transaction.
- **Automatic links** listen to `AlertRaisedEvent` after the alert commits, in their own transaction, like playbook
  triggers: a failure never affects the alert.
- **Reports** are an SQL read model across domains (as the dashboard is), with every query tenant-filtered and bound.

## 2. Asset inventory (V12)

The V3 `assets` table becomes a managed inventory.

| Column | Purpose |
|---|---|
| `reference` | `AST-000123` |
| `hostname`, `ip_address` | Normalised with the shared `ObservableNormalizer` (lower-case host names; IPv4/IPv6 canonical), so assets match investigation observables and alert IPs |
| `asset_type` | ENDPOINT, SERVER, CLOUD, NETWORK, IDENTITY, APPLICATION |
| `criticality`, `environment`, `data_classification` | Business criticality; PRODUCTION/STAGING/DEVELOPMENT/CORPORATE; PUBLIC/INTERNAL/CONFIDENTIAL/RESTRICTED |
| `owner_id`, `owner_team`, `business_unit`, `location` | Ownership (the owner must be an active member of the tenant) |
| `internet_facing`, `tags` | Exposure flag; up to 20 lower-case tags |
| `source`, `first_seen_at`, `last_seen_at` | MANUAL or DISCOVERY; discovery updates last-seen with SQL |
| `risk_score` | 0–100, written by the exposure module with SQL (never bumps `version`) |
| `status`, `retired_at`, `version` | ACTIVE ⇄ RETIRED; optimistic concurrency |

**Links** (`asset_links`): one row links an asset to exactly one alert, incident or investigation (CHECK
`num_nonnulls = 1`, composite tenant foreign keys, unique per pair), MANUAL (with who and an optional note) or
AUTOMATIC (an alert whose source or destination IP is an active asset's IP).

- Links are only shown and created for record types the caller may read (`alerts.read`, `incidents.read`,
  `investigations.read`).
- The asset page also lists **suggestions**: alerts of the last 30 days naming its IP, and investigations that observed
  its host name or IP, not linked yet.
- Alert, incident and investigation pages show **Affected assets** (`GET /assets/related`): links, IP matches, assets
  linked through the incident's alerts, and investigation observables.

**History** (`asset_events`): CREATED, UPDATED (with the changed fields), RETIRED, REACTIVATED, LINKED, UNLINKED,
DISCOVERED, SEEN.

**Discovery** (SIMULATED): a run has a source (network scan, EDR inventory or cloud inventory) and a scope: a private
IPv4 range from /16 to /30, or a cloud account label. Public ranges are refused.

- Results are deterministic for the same input (seeded from a SHA-256 of source and scope).
- Hosts that match an existing asset (same host name or IP, or an active asset inside the range) update its last-seen
  time at once.
- New hosts wait for review: **accept** creates assets (source DISCOVERY, chosen criticality), **ignore** dismisses
  them. Results are locked during review, so two reviewers cannot accept the same host twice.

## 3. Exposure management (V13)

**Catalogue** (`vulnerabilities`): per tenant; identifiers `CVE-…` or synthetic `SYN-…`. With a CVSS score the
severity is always its CVSS v3 band (CHECK). Affected asset types drive the simulated scanner.

**Exposures**: a VULNERABILITY (catalogue entry), MISCONFIGURATION or EXPOSED_SERVICE (with its port) on one asset;
`EXP-…`. One live exposure per asset and vulnerability (partial unique index).

**Workflow**

```
OPEN ──start──▶ IN_REMEDIATION
 │└──────────────┴──▶ REMEDIATED (note) | FALSE_POSITIVE (note) | RISK_ACCEPTED (justification, until a date)
REMEDIATED | FALSE_POSITIVE | RISK_ACCEPTED ──reopen──▶ OPEN
RISK_ACCEPTED ──date passes (maintenance job)──▶ OPEN   (ACCEPTANCE_EXPIRED in the history, audited)
```

- A risk can be accepted for at most **90 days if critical**, a year otherwise.
- Assignees must hold `exposures.manage`.
- The due date follows severity from the first sighting: 7 / 30 / 90 / 180 days. Exposures past it are "overdue".
- Every change is versioned, written to `exposure_events` and audited (comments go to the history only).

**Risk scoring** (`RiskScoring`, pure and unit-tested; every score is returned with the factors that produced it):

```
exposure = clamp( round((base + exploited + internet) × criticality) + classification )
  base           CVSS × 10, or critical 95 / high 75 / medium 50 / low 25 without CVSS
  exploited      +15 known to be exploited          internet  +10 internet-facing asset
  criticality    × 1.0 / 0.85 / 0.7 / 0.5            classification  +5 restricted, +3 confidential

asset = clamp( highest live exposure + min(15, 3 × other live exposures) + min(15, 5 × open alerts of 30 days) )
  risk-accepted exposures do not count while the acceptance is valid; retired assets score 0
```

Scores are recomputed when an exposure changes, when an asset's inputs change (`AssetChangedEvent`) and hourly by the
maintenance job, which also expires acceptances (local profile; `cybersoc.exposures.maintenance.enabled`).

**Scans** (SIMULATED, `SimulatedScanner`): a catalogue entry affects an asset of a listed type when the first 16 bits
of `md5(hostname|id)` modulo 100 are below 12. The demo seed uses the same rule in SQL (an IT checks both agree).

- A rescan marks live findings as seen again.
- Remediated and false-positive findings are not reported again: the simulated fix holds.
- Scans are stored (`SCN-…`) and audited.

## 4. Reports and dashboards (V14)

**Report types** (server-side catalogue; each requires its data permission):

| Type | Permission | Key figures · series · table |
|---|---|---|
| ALERT_SUMMARY | `alerts.read` | totals, open, closed, escalated, true/false positives · by severity · by source |
| INCIDENT_SUMMARY | `incidents.read` | opened, open, closed, critical, mean time to resolve · by category · incident list |
| EXPOSURE_SUMMARY | `exposures.read` | open, past due, accepted, found, remediated, mean time to remediate · open by severity · riskiest assets |
| ASSET_INVENTORY | `assets.read` | active, critical, internet-facing, unowned, added, not seen · by type · assets by risk |
| SOC_PERFORMANCE | `dashboard.read` | MTTD, time to close alerts, incident SLA · closed per analyst · analyst workload |
| AUDIT_ACTIVITY | `audit.read` | events, failures, accounts, access denied, failed sign-ins · top actions · top accounts |

**Definitions** (`RPT-…`):

- Parameters: period of 1–365 days, severities (where the type supports them) and a row limit of up to 500.
- Schedule: NONE, DAILY, WEEKLY (ISO day) or MONTHLY (day 1–28), at a UTC hour. `next_run_at` is stored, and
  `ReportSchedule` (unit-tested) computes the next run strictly after now.
- Visibility: private (owner only; other users get 404) or shared (everyone who may read the type).
- Owners edit their own reports; holders of `reports.manage` can also edit shared ones.

**Runs** (`REP-…`) are immutable snapshots: key figures, series and a table of strings, so a stored run renders and
exports the same way forever. The newest 50 runs per report are kept.

**Scheduled runs**:

- The scheduler runs every minute (local profile). It locks due definitions with `FOR UPDATE SKIP LOCKED`.
- Each run is generated **for the owner**. The owner's `reports.read` and the type's permission are checked against
  the database, not a token. When the owner lost access, the run is stored as FAILED with the reason and audited as a
  failure, so no data leaks.

**Exports**: CSV (RFC 4180, UTF-8 with BOM) or JSON. Cells starting with `= + - @`, a tab or a carriage return are
prefixed with an apostrophe (formula injection), except negative numbers. Downloads send `Content-Disposition` and
`nosniff`. Every export is audited.

**Dashboards**: up to 12 widgets, each with a report type, a period, a view (key figures, bars or table) and a width.

- Data is computed live for the viewer.
- A widget whose type the viewer may not read comes back as `denied` and shows no data.
- Only the owner edits a dashboard; sharing works as for reports.

## 5. Administration (V15)

**Users**:

- Invite creates an **INVITED** user (cannot sign in) and returns a one-time **activation link**.
- An administrator can also issue a **reset link**, rename users, replace their roles, disable them (all sessions
  revoked), enable them, unlock them after failed sign-ins, and sign them out everywhere.
- Role changes take effect on the user's next request (Batch 8: security version, see SECURITY.md §3).

**Password links** (`password_tokens`):

- 256-bit random tokens. Only the SHA-256 is stored. They are single use, expire (activation 72 h, reset 24 h), and a
  new link revokes earlier ones.
- The token is never logged or audited. The link carries it in the URL **fragment** (`/reset-password#token=…`): it
  never reaches a server log or a Referer header, and the page removes it from the address bar at once.
- Inspection and use are POSTs, rate limited per IP like login, with one generic error for invalid, expired or used
  links.
- Setting a password activates an invited user, clears lockouts and revokes every session.
- Users can change their own password (current password required); their other sessions are signed out.

**Password policy** (`PasswordPolicy`, NIST style):

- Length from the tenant's minimum (12–64, default 12) up to 128 characters.
- At least four distinct characters.
- Must not contain the e-mail name.

**Privilege rules** (`GrantRules`): an administrator

- grants only roles whose permissions they hold, and builds custom roles only from permissions they hold;
- manages only users whose permissions they all hold (a SOC manager cannot disable the platform owner);
- cannot remove their own `users.manage` or disable themselves;
- cannot remove the last active platform owner of an organisation.

**Roles**:

- The eight system roles (`tenant_id` NULL) are read-only.
- Custom roles belong to one tenant and have codes `CUSTOM_…` (CHECK).
- A trigger on `user_roles` refuses assigning another tenant's role.
- A role in use cannot be deleted.

**Tenants**:

- `/tenant` gives every user their organisation's name and environment label (top bar, sidebar).
- `tenant.manage` edits name, environment label and the password minimum.
- `tenants.manage` (platform owner role) works **only from the platform operator tenant** (`tenants.operator`). It
  lists organisations (metadata only, never business data), creates one with an invited owner and an activation link,
  and suspends or reactivates it.
- Suspension revokes every session of that organisation. Sign-in and refresh are then refused, and the audit reason
  is `TENANT_SUSPENDED`. The operator tenant cannot be suspended (CHECK).

**System status** (`system.read`): API and Java version, profiles, uptime, PostgreSQL version and size, the last 40
Flyway migrations, background jobs and whether they are enabled, the caller's data volumes, and integration health.

**Audit log**:

- Search filters: free text (actor, action, target id, details), action, outcome, target type, from and to.
- `GET /audit-logs/actions` lists the actions used in the tenant.
- CSV export of up to 10,000 rows, formula-safe, itself audited as `AUDIT_EXPORTED`.

## 6. Permission matrix (new permissions)

| Permission | Owner | Manager | Tier 1 | Tier 2 | Hunter | Detection | Intel | Auditor |
|---|---|---|---|---|---|---|---|---|
| `assets.read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `assets.manage` | ✓ | ✓ | | ✓ | | | | |
| `exposures.read` | ✓ | ✓ | ✓ | ✓ | ✓ | | ✓ | ✓ |
| `exposures.manage` | ✓ | ✓ | | ✓ | | | | |
| `reports.read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `reports.manage` | ✓ | ✓ | | | | | | |
| `roles.manage` | ✓ | ✓ | | | | | | |
| `tenant.manage` | ✓ | | | | | | | |
| `tenants.manage` | ✓ (operator tenant only) | | | | | | | |
| `system.read` | ✓ | ✓ | | | | | | ✓ |

`users.manage` and `audit.read` are unchanged (V2).

## 7. API

| Resource | Endpoints |
|---|---|
| `/assets` | `GET` (q, type, criticality, environment, classification, status ACTIVE/RETIRED/ALL, ownerId, internetFacing, tag, sort, page, size) · `GET /facets` · `POST` · `GET|PUT /{id}` · `POST /{id}/retire|reactivate` · `GET /{id}/history` · `GET /{id}/relations` · `POST /{id}/links` · `DELETE /{id}/links/{linkId}` · `GET /related?alertId|incidentId|investigationId` |
| `/asset-discovery/runs` | `GET` · `POST` (SIMULATED) · `GET /{id}` · `POST /{id}/review` |
| `/exposures` | `GET` (q, status, severity, kind, assetId, vulnerabilityId, assignee me/unassigned/id, overdue, sort) · `GET /dashboard` · `POST` · `GET /{id}` · `GET /{id}/history` · `POST /{id}/start-remediation|remediate|false-positive|accept-risk|reopen|assign|comments` · `GET /assets/{assetId}/risk` |
| `/vulnerabilities` | `GET` · `POST` · `GET|PUT /{id}` |
| `/exposure-scans` | `GET` · `POST` (one asset or all; SIMULATED) |
| `/report-types`, `/reports` | `GET` · `POST` · `GET|PUT|DELETE /{id}` · `POST /{id}/runs` |
| `/report-runs` | `GET /{id}` · `GET /{id}/export?format=csv|json` |
| `/dashboards` | `GET` · `POST` · `GET|PUT|DELETE /{id}` · `GET /{id}/data` |
| `/auth` | `POST /password-reset/inspect` · `POST /password-reset` (public, rate limited) · `POST /password` (signed in) |
| `/tenant` | `GET` the caller's organisation |
| `/admin/users` | `GET` · `POST` (invite; link once) · `GET|PATCH /{id}` · `PUT /{id}/roles` · `POST /{id}/disable|enable|unlock|password-link|revoke-sessions` |
| `/admin/roles`, `/admin/permissions` | `GET` · `POST` · `GET|PUT|DELETE /{id}` |
| `/admin/tenant`, `/admin/tenants` | `GET|PUT` own settings · `GET|POST` organisations · `POST /{id}/suspend|reactivate` |
| `/admin/system` | `GET` |
| `/audit-logs` | `GET` (filters) · `GET /actions` · `GET /export` |

Errors follow the RFC 7807 contract (`code`): `HOSTNAME_TAKEN`, `INVALID_OWNER`, `ALREADY_LINKED`, `TARGET_NOT_FOUND`,
`INVALID_SCOPE`, `ALREADY_REVIEWED`, `EXPOSURE_EXISTS`, `INVALID_ACCEPTANCE`, `INVALID_SCHEDULE`, `REPORT_NAME_TAKEN`,
`INVALID_TOKEN`, `WEAK_PASSWORD`, `INVALID_PASSWORD`, `PRIVILEGE_ESCALATION`, `SELF_LOCKOUT`, `LAST_OWNER`,
`ROLE_IN_USE`, `SYSTEM_ROLE`, `EMAIL_TAKEN`, `SLUG_TAKEN`, `OPERATOR_TENANT`, plus the shared `CONCURRENT_MODIFICATION`
and `INVALID_TRANSITION`.

## 8. Angular

| Route | What |
|---|---|
| `/assets` | Inventory (facets, URL-driven filters, risk sort), asset form, asset detail (risk and factors, relations with suggestions, history), discovery runs and review |
| `/exposure` | Overview (SLA, acceptances, trend, riskiest assets, top vulnerabilities, scans), exposure queue, exposure detail with workflow, vulnerability catalogue |
| `/reports` | Reports, editor with schedules, report detail with runs, run viewer with CSV/JSON export, dashboards, dashboard editor |
| `/administration` | Users (invite, one-time links), user detail (roles, account actions, activity), roles and custom-role editor, organisation and organisations (operator), system, audit log; opens on the first tab the user may use |
| `/account`, `/reset-password` | Change your password; public page of activation and reset links |

- **Affected assets** card (`shared/assets`) on the alert, incident and investigation pages, only for `assets.read`.
- The top bar and sidebar show the organisation name and environment label instead of the former hard-coded
  "Production" and "Enterprise SOC" labels.

## 9. Not in scope (scheduled)

| Item | Plan |
|---|---|
| Real discovery, vulnerability scanners and feeds (CVE/NVD, CISA KEV) | Need an explicit decision and authorised feeds; the simulated contracts are the extension points |
| E-mail delivery of password links, scheduled reports and self-service "forgot password" | Needs an e-mail provider; links are handed over by an administrator |
| PDF exports, charts beyond bars | Not built |
| Immediate effect of role changes | Done in Batch 8 (security version in the token, checked per request) |
| Login rate limiter and report scheduler across several API instances | Done in Batch 8 (shared counters and job leases in PostgreSQL) |
| Prod initial bundle 728 kB (> 500 kB budget) | Done in Batch 8 (482 kB) |

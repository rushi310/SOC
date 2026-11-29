# CyberSOC Enterprise: API reference

> Generated from the running API (`/v3/api-docs`, local profile) and the controllers' `@PreAuthorize` rules.
> Machine-readable spec: [api/openapi.json](api/openapi.json) (OpenAPI 3.1.0). Contracts, workflows and error codes:
> [API_SPEC.md](API_SPEC.md). Interactive docs: http://localhost:8080/swagger-ui.html (local profile only).

All endpoints are under `/api/v1`, JSON in and out, errors as RFC 7807 Problem Details with `code` and `traceId`.
Authentication: `Authorization: Bearer <access token>` unless marked public. Tenant: always taken from the token.

255 operations on 195 paths.

## Administration (24)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/admin/permissions` |  | `roles.manage` or `users.manage` |
| GET | `/admin/roles` |  | `roles.manage` or `users.manage` |
| POST | `/admin/roles` |  | `roles.manage` |
| DELETE | `/admin/roles/{id}` |  | `roles.manage` |
| GET | `/admin/roles/{id}` |  | `roles.manage` or `users.manage` |
| PUT | `/admin/roles/{id}` |  | `roles.manage` |
| GET | `/admin/system` | Version, database, migrations, background jobs and data volumes of the caller's organisation | `system.read` |
| GET | `/admin/tenant` |  | `tenant.manage` |
| PUT | `/admin/tenant` |  | `tenant.manage` |
| GET | `/admin/tenants` | Every organisation (metadata only; platform operator organisation only) | `tenants.manage` |
| POST | `/admin/tenants` | Create an organisation and invite its platform owner (activation link shown once) | `tenants.manage` |
| POST | `/admin/tenants/{id}/reactivate` |  | `tenants.manage` |
| POST | `/admin/tenants/{id}/suspend` | Suspend an organisation: its users are signed out and cannot sign in | `tenants.manage` |
| GET | `/admin/users` |  | `users.manage` |
| POST | `/admin/users` | Invite a user; the response carries a one-time activation link (shown once, never stored) | `users.manage` |
| GET | `/admin/users/{id}` |  | `users.manage` |
| PATCH | `/admin/users/{id}` |  | `users.manage` |
| POST | `/admin/users/{id}/disable` | Disable an account and sign it out everywhere | `users.manage` |
| POST | `/admin/users/{id}/enable` |  | `users.manage` |
| POST | `/admin/users/{id}/password-link` | Issue a one-time activation or reset link (replaces earlier links; shown once) | `users.manage` |
| POST | `/admin/users/{id}/revoke-sessions` |  | `users.manage` |
| PUT | `/admin/users/{id}/roles` | Replace a user's roles (only roles whose permissions you hold; applies at the user's next token refresh) | `users.manage` |
| POST | `/admin/users/{id}/unlock` |  | `users.manage` |
| GET | `/tenant` | The caller's organisation (name and environment label for the top bar) | any signed-in user |

## Alerts (9)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/alerts` | Search the alert queue (server-side filtering, sorting and paging) | `alerts.read` |
| GET | `/alerts/{id}` |  | `alerts.read` |
| POST | `/alerts/{id}/assign` | Assign, reassign (assigneeId) or unassign (assigneeId = null) | `alerts.assign` |
| POST | `/alerts/{id}/close` | Close with a disposition | `alerts.close` |
| POST | `/alerts/{id}/comments` |  | `alerts.assign` |
| POST | `/alerts/{id}/escalate` |  | `alerts.assign` |
| GET | `/alerts/{id}/events` | Alert history, newest first | `alerts.read` |
| POST | `/alerts/{id}/reopen` |  | `alerts.close` |
| POST | `/alerts/{id}/start` |  | `alerts.assign` |

## Assets (16)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/asset-discovery/runs` |  | `assets.read` |
| POST | `/asset-discovery/runs` | Run a SIMULATED discovery over a private range or cloud account (nothing is scanned) | `assets.manage` |
| GET | `/asset-discovery/runs/{runId}` |  | `assets.read` |
| POST | `/asset-discovery/runs/{runId}/review` | Accept (create assets) or ignore new hosts of a run | `assets.manage` |
| GET | `/assets` | Search the inventory (text matches host name, reference, IP prefix, tag or owner team) | `assets.read` |
| POST | `/assets` |  | `assets.manage` |
| GET | `/assets/facets` | Inventory totals by type, criticality and environment | `assets.read` |
| GET | `/assets/related` | Assets related to one alert, incident or investigation (exactly one id) | `assets.read` |
| GET | `/assets/{id}` |  | `assets.read` |
| PUT | `/assets/{id}` | Replace the editable attributes (send the version you loaded) | `assets.manage` |
| GET | `/assets/{id}/history` |  | `assets.read` |
| POST | `/assets/{id}/links` | Link the asset to an alert, incident or investigation by its reference | `assets.manage` |
| DELETE | `/assets/{id}/links/{linkId}` |  | `assets.manage` |
| POST | `/assets/{id}/reactivate` |  | `assets.manage` |
| GET | `/assets/{id}/relations` | Linked alerts, incidents and investigations, and unlinked records that name the asset | `assets.read` |
| POST | `/assets/{id}/retire` |  | `assets.manage` |

## Audit (3)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/audit-logs` | Audit events for the caller's tenant, newest first; q matches actor, action, target id or details | `audit.read` |
| GET | `/audit-logs/actions` | The actions recorded for the caller's tenant (filter choices) | `audit.read` |
| GET | `/audit-logs/export` | CSV of the matching events (newest 10,000), formula-safe; the export itself is audited | `audit.read` |

## Authentication (8)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/auth/csrf` | Issue the XSRF-TOKEN cookie used by refresh and logout | public |
| POST | `/auth/login` | Sign in with email and password | public |
| POST | `/auth/logout` | Revoke the refresh session and clear the cookie (requires X-XSRF-TOKEN) | public (CSRF + refresh cookie) |
| GET | `/auth/me` | Current user profile | any signed-in user |
| POST | `/auth/password` | Change your own password; your other sessions are signed out | any signed-in user |
| POST | `/auth/password-reset` | Set a password with a one-time activation or reset link; signs the account out everywhere | public |
| POST | `/auth/password-reset/inspect` | Who a one-time password link is for (the token travels in the body, not the URL) | public |
| POST | `/auth/refresh` | Rotate the refresh cookie and get a new access token (requires X-XSRF-TOKEN) | public (CSRF + refresh cookie) |

## Dashboard (7)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/dashboard/alert-trend` | Alerts per UTC day (zero-filled) | `dashboard.read` |
| GET | `/dashboard/analyst-workload` | Open alerts and incidents per analyst | `dashboard.read` |
| GET | `/dashboard/integration-health` | Connector status (all connectors are simulated in this release) | `dashboard.read` |
| GET | `/dashboard/live-alerts` | Newest alerts; pass `since` (ISO-8601) to poll only for new ones | `dashboard.read` |
| GET | `/dashboard/recent-incidents` | Most recently created incidents | `dashboard.read` |
| GET | `/dashboard/severity-distribution` | Alerts per severity over the last N hours | `dashboard.read` |
| GET | `/dashboard/summary` | KPIs: alerts, incidents, assets, MTTD, MTTR, SLA compliance | `dashboard.read` |

## Detection engineering (19)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/detections/coverage` | ATT&CK coverage of the tenant's detection rules | `detections.read` |
| GET | `/detections/rules` | Search detection rules (server-side filtering, sorting and paging) | `detections.read` |
| POST | `/detections/rules` | Create a DRAFT rule (version 1); the query is validated | `detections.manage` |
| GET | `/detections/rules/{id}` |  | `detections.read` |
| PATCH | `/detections/rules/{id}` | Update name, description or ATT&CK mapping (does not create a version) | `detections.manage` |
| GET | `/detections/rules/{id}/alerts` | Alerts raised by this rule, newest first | `detections.read` |
| POST | `/detections/rules/{id}/deploy` | Deploy the latest version (it must have a passing test run) | `detections.deploy` |
| POST | `/detections/rules/{id}/deprecate` | Retire a rule; it becomes read-only | `detections.manage` |
| POST | `/detections/rules/{id}/disable` |  | `detections.deploy` |
| POST | `/detections/rules/{id}/enable` |  | `detections.deploy` |
| POST | `/detections/rules/{id}/restore` | Copy an earlier version into a new version | `detections.manage` |
| GET | `/detections/rules/{id}/test-cases` |  | `detections.read` |
| POST | `/detections/rules/{id}/test-cases` | Add a synthetic event and whether the rule should match it | `detections.manage` |
| DELETE | `/detections/rules/{id}/test-cases/{caseId}` |  | `detections.manage` |
| GET | `/detections/rules/{id}/tests` |  | `detections.read` |
| POST | `/detections/rules/{id}/tests` | Test a version: test cases plus a backtest over synthetic telemetry | `detections.manage` |
| GET | `/detections/rules/{id}/timeline` |  | `detections.read` |
| GET | `/detections/rules/{id}/versions` |  | `detections.read` |
| POST | `/detections/rules/{id}/versions` | Save a new immutable version of the definition | `detections.manage` |

## Exposure management (19)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/exposure-scans` |  | `exposures.read` |
| POST | `/exposure-scans` | Run a SIMULATED scan of one asset or every active asset (nothing is probed) | `exposures.manage` |
| GET | `/exposures` | Search exposures; assignee is me, unassigned or a user id | `exposures.read` |
| POST | `/exposures` |  | `exposures.manage` |
| GET | `/exposures/assets/{assetId}/risk` | An asset's risk score, the factors behind it and its live exposures | `exposures.read` |
| GET | `/exposures/dashboard` |  | `exposures.read` |
| GET | `/exposures/{id}` |  | `exposures.read` |
| POST | `/exposures/{id}/accept-risk` | Accept the risk until a date (at most 90 days for critical exposures, one year otherwise) | `exposures.manage` |
| POST | `/exposures/{id}/assign` |  | `exposures.manage` |
| POST | `/exposures/{id}/comments` |  | `exposures.manage` |
| POST | `/exposures/{id}/false-positive` |  | `exposures.manage` |
| GET | `/exposures/{id}/history` |  | `exposures.read` |
| POST | `/exposures/{id}/remediate` |  | `exposures.manage` |
| POST | `/exposures/{id}/reopen` |  | `exposures.manage` |
| POST | `/exposures/{id}/start-remediation` |  | `exposures.manage` |
| GET | `/vulnerabilities` |  | `exposures.read` |
| POST | `/vulnerabilities` |  | `exposures.manage` |
| GET | `/vulnerabilities/{id}` |  | `exposures.read` |
| PUT | `/vulnerabilities/{id}` |  | `exposures.manage` |

## Incidents (22)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/incidents` | Search incidents (server-side filtering, sorting and paging) | `incidents.read` |
| POST | `/incidents` | Open an incident, optionally from one or more alerts | `incidents.update` |
| GET | `/incidents/{id}` |  | `incidents.read` |
| PATCH | `/incidents/{id}` | Update title, description, severity or category | `incidents.update` |
| GET | `/incidents/{id}/alerts` |  | `incidents.read` |
| POST | `/incidents/{id}/alerts` | Link alerts (they become ESCALATED) | `incidents.update` |
| DELETE | `/incidents/{id}/alerts/{alertId}` |  | `incidents.update` |
| POST | `/incidents/{id}/assign` | Set or clear the incident owner | `incidents.update` |
| GET | `/incidents/{id}/containment-actions` |  | `incidents.read` |
| POST | `/incidents/{id}/containment-actions` | Request a containment action (needs approval by someone else) | `incidents.contain` |
| POST | `/incidents/{id}/containment-actions/{actionId}/approve` |  | `containment.approve` |
| POST | `/incidents/{id}/containment-actions/{actionId}/cancel` |  | `incidents.contain` |
| POST | `/incidents/{id}/containment-actions/{actionId}/execute` | Execute an approved action (SIMULATED: no external system is changed) | `incidents.contain` |
| POST | `/incidents/{id}/containment-actions/{actionId}/reject` |  | `containment.approve` |
| GET | `/incidents/{id}/evidence` |  | `incidents.read` |
| POST | `/incidents/{id}/evidence` |  | `incidents.update` |
| POST | `/incidents/{id}/notes` |  | `incidents.update` |
| GET | `/incidents/{id}/tasks` |  | `incidents.read` |
| POST | `/incidents/{id}/tasks` |  | `incidents.update` |
| PATCH | `/incidents/{id}/tasks/{taskId}` |  | `incidents.update` |
| GET | `/incidents/{id}/timeline` | Every change, note and containment step, newest first | `incidents.read` |
| POST | `/incidents/{id}/transition` | Move along the lifecycle (allowed targets are listed in allowedTransitions) | `incidents.update` |

## Ingestion (1)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| POST | `/ingest/events` | Push records in the connector's format; invalid records are rejected one by one with a reason | public (ingest token) |

## Integrations (12)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/integrations` |  | `integrations.read` |
| POST | `/integrations` | Configure a connector; settings are validated, secrets encrypted, health checked | `integrations.manage` |
| GET | `/integrations/actions` | Connector actions playbook steps can use | `integrations.read` or `playbooks.read` |
| GET | `/integrations/catalog` | Connector types the server offers (all SIMULATED), with settings and actions | `integrations.read` |
| GET | `/integrations/{id}` |  | `integrations.read` |
| PATCH | `/integrations/{id}` | Change name, settings or secrets (a secret set to "" is removed) | `integrations.manage` |
| POST | `/integrations/{id}/disable` |  | `integrations.manage` |
| POST | `/integrations/{id}/enable` |  | `integrations.manage` |
| GET | `/integrations/{id}/health-checks` |  | `integrations.read` |
| POST | `/integrations/{id}/health-checks` | Test the connection now (SIMULATED: no real system is contacted) | `integrations.manage` |
| POST | `/integrations/{id}/ingest-token` | Create or replace the ingest token; it is shown once | `integrations.manage` |
| GET | `/integrations/{id}/ingestion` | Recent ingestion batches with rejected records and reasons | `integrations.read` |

## Investigations (27)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/investigations` | Search investigations (server-side filtering, sorting and paging) | `investigations.read` |
| POST | `/investigations` | Open an investigation, optionally linked to alerts and incidents | `investigations.manage` |
| GET | `/investigations/{id}` |  | `investigations.read` |
| PATCH | `/investigations/{id}` | Update title, hypothesis or priority | `investigations.manage` |
| GET | `/investigations/{id}/alerts` |  | `investigations.read` |
| POST | `/investigations/{id}/alerts` | Link alerts (the alerts themselves are not changed) | `investigations.manage` |
| DELETE | `/investigations/{id}/alerts/{alertId}` |  | `investigations.manage` |
| POST | `/investigations/{id}/assign` | Set or clear the owner | `investigations.manage` |
| GET | `/investigations/{id}/evidence` |  | `investigations.read` |
| POST | `/investigations/{id}/evidence` |  | `investigations.manage` |
| GET | `/investigations/{id}/incidents` |  | `investigations.read` |
| POST | `/investigations/{id}/incidents` |  | `investigations.manage` |
| DELETE | `/investigations/{id}/incidents/{incidentId}` |  | `investigations.manage` |
| GET | `/investigations/{id}/indicators` |  | `investigations.read` |
| POST | `/investigations/{id}/indicators` |  | `investigations.manage` |
| DELETE | `/investigations/{id}/indicators/{indicatorId}` |  | `investigations.manage` |
| GET | `/investigations/{id}/notes` |  | `investigations.read` |
| POST | `/investigations/{id}/notes` |  | `investigations.manage` |
| GET | `/investigations/{id}/observables` |  | `investigations.read` |
| POST | `/investigations/{id}/observables` | Record an observable; the value is validated, refanged and normalised | `investigations.manage` |
| DELETE | `/investigations/{id}/observables/{observableId}` | Remove an observable and its relationships | `investigations.manage` |
| POST | `/investigations/{id}/observables/{observableId}/promote` | Turn an observable into a threat-intel indicator (or reuse the existing one) and link it | `investigations.manage` or `intel.manage` |
| GET | `/investigations/{id}/relationships` |  | `investigations.read` |
| POST | `/investigations/{id}/relationships` |  | `investigations.manage` |
| DELETE | `/investigations/{id}/relationships/{relationshipId}` |  | `investigations.manage` |
| GET | `/investigations/{id}/timeline` | Every change, link, finding and note, newest first | `investigations.read` |
| POST | `/investigations/{id}/transition` | Move along the lifecycle; concluding requires a verdict and a conclusion | `investigations.manage` |

## MITRE ATT&CK (1)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/attack/matrix` | Tactics with their techniques (a subset of the Enterprise matrix) | `hunts.read` or `detections.read` |

## Playbooks (13)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/playbook-runs` | Runs, newest first; filter by playbook, alert or status | `playbooks.read` |
| GET | `/playbook-runs/{runId}` | A run with every step and every attempt | `playbooks.read` |
| POST | `/playbook-runs/{runId}/cancel` |  | `playbooks.run` |
| POST | `/playbook-runs/{runId}/retry` | Resume a FAILED run from the step that stopped it | `playbooks.run` |
| POST | `/playbook-runs/{runId}/steps/{stepId}/approve` | Approve a waiting approval step (not by the person who started the run) | `playbooks.approve` |
| POST | `/playbook-runs/{runId}/steps/{stepId}/reject` |  | `playbooks.approve` |
| GET | `/playbooks` |  | `playbooks.read` |
| POST | `/playbooks` | Create a DRAFT playbook; steps are validated against the tenant's integrations | `playbooks.manage` |
| GET | `/playbooks/{id}` |  | `playbooks.read` |
| PATCH | `/playbooks/{id}` | Edit a DRAFT or DISABLED playbook | `playbooks.manage` |
| POST | `/playbooks/{id}/activate` |  | `playbooks.manage` |
| POST | `/playbooks/{id}/disable` |  | `playbooks.manage` |
| POST | `/playbooks/{id}/runs` | Start a run of an ACTIVE playbook, optionally for an alert and with inputs | `playbooks.run` |

## Reports (15)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/dashboards` |  | `reports.read` |
| POST | `/dashboards` |  | `reports.manage` |
| DELETE | `/dashboards/{id}` |  | `reports.manage` |
| GET | `/dashboards/{id}` |  | `reports.read` |
| PUT | `/dashboards/{id}` |  | `reports.manage` |
| GET | `/dashboards/{id}/data` | Live data of every widget (widgets the caller may not read are marked denied) | `reports.read` |
| GET | `/report-runs/{runId}` |  | `reports.read` |
| GET | `/report-runs/{runId}/export` | Download a run as CSV (formula-safe) or JSON | `reports.read` |
| GET | `/report-types` | The report catalogue, with whether the caller may read each type's data | `reports.read` |
| GET | `/reports` | Shared reports and the caller's own, limited to types the caller may read | `reports.read` |
| POST | `/reports` |  | `reports.manage` |
| DELETE | `/reports/{id}` |  | `reports.manage` |
| GET | `/reports/{id}` |  | `reports.read` |
| PUT | `/reports/{id}` |  | `reports.manage` |
| POST | `/reports/{id}/runs` | Generate the report now and store a snapshot | `reports.read` |

## System (1)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/system/info` | API name, version and environment | public |

## Telemetry (4)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/telemetry/events/{id}` |  | `hunts.read` or `detections.read` |
| GET | `/telemetry/fields` | Fields of the query language, their types, operators and allowed values | `hunts.read` or `detections.read` |
| POST | `/telemetry/search` | Run an ad-hoc query over synthetic telemetry (default: last 7 days; at most 31 days) | `hunts.manage` or `detections.manage` |
| POST | `/telemetry/validate` | Check a query without running it; problems come back with their position | `hunts.read` or `detections.read` |

## Threat Intelligence (32)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/intel/actors` |  | `intel.read` |
| POST | `/intel/actors` |  | `intel.manage` |
| GET | `/intel/actors/{id}` |  | `intel.read` |
| PATCH | `/intel/actors/{id}` |  | `intel.manage` |
| GET | `/intel/alerts/{alertId}/indicators` | Indicators relevant to an alert (linked, or matching its source/destination IP) | `intel.read` |
| GET | `/intel/campaigns` |  | `intel.read` |
| POST | `/intel/campaigns` |  | `intel.manage` |
| GET | `/intel/campaigns/{id}` |  | `intel.read` |
| PATCH | `/intel/campaigns/{id}` |  | `intel.manage` |
| GET | `/intel/indicators` | Search indicators (server-side filtering, sorting and paging) | `intel.read` |
| POST | `/intel/indicators` | Create an indicator; the value is validated, refanged and normalised (409 if it exists) | `intel.manage` |
| GET | `/intel/indicators/lookup` | Find the indicator for a value (defanged values are accepted); 404 if none | `intel.read` |
| GET | `/intel/indicators/{id}` |  | `intel.read` |
| PATCH | `/intel/indicators/{id}` | Replace TLP, description, tags, attribution and expiry | `intel.manage` |
| GET | `/intel/indicators/{id}/alerts` | Linked alerts, plus alerts whose source or destination IP matches an IP indicator | `intel.read` |
| POST | `/intel/indicators/{id}/alerts` |  | `intel.manage` |
| DELETE | `/intel/indicators/{id}/alerts/{alertId}` |  | `intel.manage` |
| POST | `/intel/indicators/{id}/enrich` | Run enrichment now (all providers are SIMULATED until external integrations exist) | `intel.manage` |
| GET | `/intel/indicators/{id}/enrichments` |  | `intel.read` |
| GET | `/intel/indicators/{id}/investigations` |  | `intel.read` |
| GET | `/intel/indicators/{id}/reports` |  | `intel.read` |
| POST | `/intel/indicators/{id}/score` | Pin an analyst score, or go back to the enrichment score | `intel.manage` |
| POST | `/intel/indicators/{id}/status` |  | `intel.manage` |
| GET | `/intel/providers` | Enrichment providers and whether they are simulated | `intel.read` |
| GET | `/intel/reports` | Search reports (drafts only for people with intel.manage) | `intel.read` |
| POST | `/intel/reports` |  | `intel.manage` |
| GET | `/intel/reports/{id}` |  | `intel.read` |
| PATCH | `/intel/reports/{id}` | Edit a draft (published reports are final) | `intel.manage` |
| GET | `/intel/reports/{id}/indicators` |  | `intel.read` |
| POST | `/intel/reports/{id}/indicators` |  | `intel.manage` |
| DELETE | `/intel/reports/{id}/indicators/{indicatorId}` |  | `intel.manage` |
| POST | `/intel/reports/{id}/publish` |  | `intel.manage` |

## Threat hunting (21)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/hunting/dashboard` | Hunting activity, telemetry volume (SIMULATED) and hunted ATT&CK techniques | `hunts.read` |
| GET | `/hunting/hunts` | Search saved hunts (server-side filtering, sorting and paging) | `hunts.read` |
| POST | `/hunting/hunts` | Save a hunt: a hypothesis with a telemetry query (validated) | `hunts.manage` |
| GET | `/hunting/hunts/{id}` |  | `hunts.read` |
| PATCH | `/hunting/hunts/{id}` | Update title, hypothesis, query or ATT&CK mapping | `hunts.manage` |
| GET | `/hunting/hunts/{id}/alerts` |  | `hunts.read` |
| POST | `/hunting/hunts/{id}/alerts` | Raise a NEW alert from a telemetry event found by the hunt | `hunts.manage` |
| POST | `/hunting/hunts/{id}/alerts/link` | Link existing alerts (the alerts themselves are not changed) | `hunts.manage` |
| DELETE | `/hunting/hunts/{id}/alerts/{alertId}` |  | `hunts.manage` |
| POST | `/hunting/hunts/{id}/conclude` | Record the outcome; a concluded hunt is read-only until reopened | `hunts.manage` |
| GET | `/hunting/hunts/{id}/investigations` |  | `hunts.read` |
| POST | `/hunting/hunts/{id}/investigations` | Open an investigation from the hunt (hypothesis copied, the hunt's alerts linked) | `investigations.manage` |
| POST | `/hunting/hunts/{id}/investigations/link` |  | `investigations.manage` |
| DELETE | `/hunting/hunts/{id}/investigations/{investigationId}` |  | `investigations.manage` |
| POST | `/hunting/hunts/{id}/promote` | Turn the hunt into a DRAFT detection rule (grouping and ATT&CK mapping carried over) | `detections.manage` |
| POST | `/hunting/hunts/{id}/reopen` |  | `hunts.manage` |
| GET | `/hunting/hunts/{id}/rules` |  | `hunts.read` |
| GET | `/hunting/hunts/{id}/runs` |  | `hunts.read` |
| POST | `/hunting/hunts/{id}/runs` | Run the hunt over a window (default: last 7 days) and keep a result snapshot | `hunts.manage` |
| GET | `/hunting/hunts/{id}/runs/{runId}` |  | `hunts.read` |
| GET | `/hunting/hunts/{id}/timeline` |  | `hunts.read` |

## Users (1)

| Method | Path | Purpose | Permission |
|---|---|---|---|
| GET | `/users/assignees` | Active users of the caller's tenant who can be assigned alerts, incident or investigation work | the work permission of the requested `capability` (ALERTS: `alerts.assign`, INCIDENTS: `incidents.update`, INVESTIGATIONS: `investigations.manage`, ASSET_OWNERS: `assets.manage`, EXPOSURES: `exposures.manage`) |

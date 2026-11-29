# CyberSOC Enterprise: API Specification (v1)

Base path `/api/v1`. JSON. Every endpoint with its permission: [API_REFERENCE.md](API_REFERENCE.md). Machine-readable: [api/openapi.json](api/openapi.json).
Live OpenAPI docs: `http://localhost:8080/swagger-ui.html` (local profile).

## Conventions
- **Auth:** `Authorization: Bearer <access JWT>` on every protected endpoint.
- **Success:** the DTO directly; lists use `PageResponse { content, page, size, totalElements, totalPages }`.
- **Errors:** RFC 7807 `application/problem+json` with `code`, `traceId` and optional `errors[]`.
- **Trace:** every response carries `X-Request-Id`.

| Status | `code` values (main ones; each feature document lists its own) |
|---|---|
| 400 | `VALIDATION_FAILED`, `MALFORMED_REQUEST`, `INVALID_SORT`, `INVALID_FILTER`, `DISPOSITION_REQUIRED`, `RESOLUTION_REQUIRED`, `INVALID_CONFIGURATION`, `REAL_ENDPOINT_NOT_ALLOWED`, `INVALID_PLAYBOOK`, `INVALID_SCHEDULE`, `INVALID_ACCEPTANCE`, `INVALID_SCOPE`, `INVALID_TOKEN` (password links), `INVALID_PASSWORD`, `WEAK_PASSWORD` |
| 401 | `UNAUTHENTICATED` (also revoked access), `TOKEN_EXPIRED`, `INVALID_CREDENTIALS`, `INVALID_REFRESH_TOKEN`, `INVALID_INGEST_TOKEN` |
| 403 | `FORBIDDEN`, `CSRF_REJECTED`, `SELF_APPROVAL_FORBIDDEN`, `PRIVILEGE_ESCALATION` |
| 404 | `RESOURCE_NOT_FOUND` (also other tenants' records), `TARGET_NOT_FOUND`, `HTTP_404` |
| 409 | `CONCURRENT_MODIFICATION`, `INVALID_TRANSITION`, `ALREADY_LINKED`, `INCIDENT_CLOSE_BLOCKED`, `CONTAINMENT_NOT_APPROVED`, `INTEGRATION_DISABLED`, `TEST_REQUIRED`, `SELF_APPROVAL`, `SELF_LOCKOUT`, `LAST_OWNER`, `ROLE_IN_USE`, `SYSTEM_ROLE`, `OPERATOR_TENANT`, `*_TAKEN`, `*_EXISTS` |
| 413 | `PAYLOAD_TOO_LARGE` |
| 422 | `INVALID_ASSIGNEE`, `INVALID_ASSET`, `INVALID_OWNER`, `INVALID_ROLE` |
| 429 | `RATE_LIMITED` (sign-in, password links, ingestion) |
| 500 | `INTERNAL_ERROR` |

## Authentication: `/api/v1/auth`

| Method | Path | Auth | CSRF | Description |
|---|---|---|---|---|
| GET | `/auth/csrf` | none | n/a | Issues the `XSRF-TOKEN` cookie (readable by JS) |
| POST | `/auth/login` | none | no | Email + password → access token + refresh cookie. Rate-limited per IP |
| POST | `/auth/refresh` | refresh cookie | **yes** | Rotates the refresh cookie, returns a new access token |
| POST | `/auth/logout` | refresh cookie | **yes** | Revokes the refresh session, clears the cookie. `204` |
| GET | `/auth/me` | bearer | n/a | Current user profile |

**Login request**
```json
{ "email": "tier1@cybersoc.example", "password": "…" }
```
**Login / refresh response** `200`
```json
{
  "accessToken": "eyJ…", "tokenType": "Bearer", "expiresIn": 900,
  "user": {
    "id": "…", "tenantId": "…", "email": "tier1@cybersoc.example", "displayName": "Jordan Kim",
    "roles": ["TIER1_ANALYST"], "permissions": ["alerts.assign", "alerts.close", "alerts.read", "dashboard.read", "…"]
  }
}
```
plus `Set-Cookie: cs_refresh=<opaque>; Path=/api/v1/auth; HttpOnly; Secure; SameSite=Strict; Max-Age=604800`.

**Failure behaviour**
- Wrong password, unknown email, disabled or locked account → the same `401 INVALID_CREDENTIALS`
  ("Invalid email or password."), so attackers cannot discover which accounts exist. The real reason is in `audit_logs`.
- 5 consecutive failures lock the account for 15 minutes. More than 10 login attempts per minute from one IP → `429 RATE_LIMITED`.
- Refresh with a missing, expired or revoked cookie → `401 INVALID_REFRESH_TOKEN` and the cookie is cleared.

**Access token claims:** `iss=cybersoc-api`, `sub`=user id, `tid`=tenant id, `email`, `name`, `roles[]`, `perms[]`, `sv` (security version), `iat`, `exp` (15 min).
HS256, signed with `JWT_SECRET` (≥ 32 bytes, environment only in prod). RS256 tokens with a configured key are accepted too, but not
issued; `GET /.well-known/jwks.json` (internal, outside `/api`) publishes the public keys. See [JWT_KEYS.md](JWT_KEYS.md).

## Audit: `/api/v1/audit-logs`
| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/audit-logs?page=0&size=20` | `audit.read` | Tenant's audit events, newest first (`size` ≤ 100); `outcome` = `SUCCESS`, `FAILURE` or `REQUESTED` (recorded, unconfirmed; see [PLAYBOOK_EXECUTION](PLAYBOOK_EXECUTION.md#reading-the-audit-trail)) |

## Dashboard: `/api/v1/dashboard` (all require `dashboard.read`)

| Method | Path | Query | Response |
|---|---|---|---|
| GET | `/dashboard/summary` | none | KPIs (below) |
| GET | `/dashboard/alert-trend` | `days` 1–30 (default 7) | `[{ date, total, critical }]`, one row per UTC day, zero-filled |
| GET | `/dashboard/severity-distribution` | `hours` 1–720 (default 24) | `[{ severity, count }]`, always 4 rows, CRITICAL→LOW |
| GET | `/dashboard/analyst-workload` | none | `[{ userId, displayName, openAlerts, openIncidents }]` (top 10) |
| GET | `/dashboard/integration-health` | none | `[{ id, name, category, vendor, status, simulated, lastEventAt, alertsLast24h }]` |
| GET | `/dashboard/recent-incidents` | `limit` 1–20 (default 5) | `[{ id, reference, title, severity, status, assigneeName, createdAt }]` |
| GET | `/dashboard/live-alerts` | `since` ISO-8601 (optional), `limit` 1–50 (default 10) | `[{ id, reference, title, severity, source, sourceIp, destinationIp, detectedAt }]` newest first |

**Summary response**
```json
{
  "totalAlerts":    { "value": 61, "previous": 58, "changePercent": 5.2 },
  "criticalAlerts": { "value": 4,  "previous": 6,  "changePercent": -33.3 },
  "openIncidents": 17, "incidentsOpenedLast24h": 2,
  "monitoredAssets": 1284,
  "mttdMinutes": 6.4, "mttrMinutes": 812.0, "slaCompliancePercent": 87.5,
  "generatedAt": "2026-11-26T14:00:00Z"
}
```
`changePercent` is `null` when the previous value is 0. `mttdMinutes`, `mttrMinutes` and `slaCompliancePercent` are `null` when there is no data.

## Alerts, incidents and containment (Batch 3)

Full contracts, state machines and the permission matrix: [ALERTS_AND_INCIDENTS.md](ALERTS_AND_INCIDENTS.md#5-api-contracts-apiv1-bearer-jwt-tenant-from-the-token).

| Resource | Endpoints |
|---|---|
| `/alerts` | `GET` search (q, severity, status, assignee, source, incidentId, from, to, sort, page, size) · `GET /{id}` · `GET /{id}/events` · `POST /{id}/assign|start|escalate|close|reopen|comments` |
| `/incidents` | `GET` search · `POST` create · `GET|PATCH /{id}` · `POST /{id}/assign|transition|notes` · `GET|POST /{id}/alerts` · `DELETE /{id}/alerts/{alertId}` · `GET|POST /{id}/tasks` · `PATCH /{id}/tasks/{taskId}` · `GET|POST /{id}/evidence` · `GET /{id}/timeline` |
| `/incidents/{id}/containment-actions` | `GET` · `POST` request · `POST /{aid}/approve|reject|execute|cancel` |
| `/users/assignees` | `GET ?capability=ALERTS|INCIDENTS|INVESTIGATIONS` |

## Investigations and threat intelligence (Batch 4)

Full contracts, lifecycle, scoring rules and the permission matrix:
[INVESTIGATIONS_AND_THREAT_INTEL.md](INVESTIGATIONS_AND_THREAT_INTEL.md#5-api-apiv1-bearer-jwt).

| Resource | Endpoints |
|---|---|
| `/investigations` | `GET` search · `POST` create · `GET|PATCH /{id}` · `POST /{id}/assign|transition` · `GET|POST /{id}/alerts|incidents|indicators` · `DELETE` a link · `GET|POST /{id}/observables` · `DELETE /{id}/observables/{oid}` · `POST /{id}/observables/{oid}/promote` · `GET|POST /{id}/relationships` · `DELETE /{id}/relationships/{rid}` · `GET|POST /{id}/evidence|notes` · `GET /{id}/timeline` |
| `/intel/indicators` | `GET` search · `POST` · `GET /lookup` · `GET|PATCH /{id}` · `POST /{id}/score|status|enrich` · `GET /{id}/enrichments|investigations|reports` · `GET|POST /{id}/alerts` · `DELETE /{id}/alerts/{alertId}` |
| `/intel/alerts/{alertId}/indicators` | `GET` linked and IP-matching indicators |
| `/intel/actors`, `/intel/campaigns` | `GET` · `POST` · `GET|PATCH /{id}` |
| `/intel/reports` | `GET` · `POST` · `GET|PATCH /{id}` · `POST /{id}/publish` · `GET|POST /{id}/indicators` · `DELETE /{id}/indicators/{indicatorId}` |
| `/intel/providers` | `GET` enrichment providers (all SIMULATED) |

**Concurrency:** state-changing alert, incident, investigation, intel, rule, hunt, integration and playbook requests carry the `version` the client last read. A stale version
returns `409 CONCURRENT_MODIFICATION` instead of overwriting a colleague's change.

## Threat hunting and detection engineering (Batch 5)

Full contracts, query language, rule lifecycle and the permission matrix:
[HUNTING_AND_DETECTION.md](HUNTING_AND_DETECTION.md#7-api).

| Resource | Endpoints |
|---|---|
| `/telemetry` | `GET /fields` · `POST /validate` (errors with position) · `POST /search` (audited; ≤ 31 days, ≤ 500 rows) · `GET /events/{id}` |
| `/attack/matrix` | `GET` tactics with techniques and sub-techniques |
| `/detections/rules` | `GET` search · `POST` · `GET|PATCH /{id}` · `GET|POST /{id}/versions` · `POST /{id}/restore` · `GET|POST /{id}/test-cases` · `DELETE /{id}/test-cases/{caseId}` · `GET|POST /{id}/tests` · `POST /{id}/deploy|disable|enable|deprecate` · `GET /{id}/alerts|timeline` |
| `/detections/coverage` | `GET` ATT&CK coverage of the tenant's rules |
| `/hunting` | `GET /dashboard` · `GET|POST /hunts` · `GET|PATCH /hunts/{id}` · `POST /hunts/{id}/conclude|reopen|promote` · `GET|POST /hunts/{id}/runs` · `GET /hunts/{id}/runs/{runId}` · `GET|POST /hunts/{id}/alerts` · `POST /hunts/{id}/alerts/link` · `DELETE /hunts/{id}/alerts/{alertId}` · `GET|POST /hunts/{id}/investigations` · `POST /hunts/{id}/investigations/link` · `DELETE /hunts/{id}/investigations/{investigationId}` · `GET /hunts/{id}/rules|timeline` |

## Integrations and playbooks (Batch 6)

Full contracts, connector catalog, playbook model and the permission matrix:
[AUTOMATION_AND_INTEGRATIONS.md](AUTOMATION_AND_INTEGRATIONS.md#5-api).

| Resource | Endpoints |
|---|---|
| `/integrations` | `GET /catalog` · `GET` · `POST` · `GET|PATCH /{id}` (secrets write-only) · `POST /{id}/enable|disable` · `GET|POST /{id}/health-checks` · `GET /{id}/ingestion` · `POST /{id}/ingest-token` (shown once) · `GET /actions` |
| `/ingest/events` | `POST` with `X-Ingest-Token` (machine-to-machine, no JWT); ≤ 500 records; `202` with stored/raised/rejected counts and reasons |
| `/playbooks` | `GET` · `POST` · `GET|PATCH /{id}` · `POST /{id}/activate|disable` · `POST /{id}/runs` |
| `/playbook-runs` | `GET` (`playbookId`, `alertId`, `status`) · `GET /{id}` · `POST /{id}/steps/{stepId}/approve|reject` · `POST /{id}/cancel|retry` |

## Assets, exposure, reports and administration (Batch 7)

Full contracts, workflows, risk formula, report catalogue and the permission matrix:
[ASSETS_REPORTS_AND_ADMINISTRATION.md](ASSETS_REPORTS_AND_ADMINISTRATION.md#7-api).

| Resource | Endpoints |
|---|---|
| `/assets` | `GET` search · `GET /facets` · `POST` · `GET|PUT /{id}` · `POST /{id}/retire|reactivate` · `GET /{id}/history|relations` · `POST /{id}/links` · `DELETE /{id}/links/{linkId}` · `GET /related` |
| `/asset-discovery/runs` | `GET` · `POST` (SIMULATED) · `GET /{id}` · `POST /{id}/review` |
| `/exposures`, `/vulnerabilities`, `/exposure-scans` | queue, dashboard, workflow actions, history, asset risk · catalogue · SIMULATED scans |
| `/report-types`, `/reports`, `/report-runs`, `/dashboards` | catalogue · definitions and generation · snapshots and CSV/JSON export · dashboards and live data |
| `/auth/password-reset[/inspect]`, `/auth/password` | one-time links (public, rate limited) · change your password |
| `/tenant`, `/admin/**`, `/audit-logs` | organisation · users, roles, permissions, settings, tenants, system · audit search, actions, export |

## System
| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/system/info` | none | API name, version, environment |
| GET | `/livez`, `/readyz` (no `/api/v1` prefix) | none | Probes on the main port |
| GET | `/actuator/health`, `/actuator/info` | none | Port 8081 in `prod` |
| GET | `/actuator/prometheus` | token on the main port; open on the internal management port | Metrics |

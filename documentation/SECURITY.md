# CyberSOC Enterprise: Security Design

> Status: final (Batch 9). RBAC: §3. Tenant isolation: §3.1. Known limitations: §7. Review findings: §8.

## 1. Threat model in one table

| Threat | Control | Where |
|---|---|---|
| Password database leak | BCrypt cost 12, unique salt per user; plaintext never stored or logged (`LoginRequest.toString()` masks it) | `SecurityConfig.passwordEncoder`, `AuthDtos` |
| Online password guessing (one account) | 5 consecutive failures → 15 min lockout; row lock (`SELECT … FOR UPDATE`) so parallel guesses cannot race the counter | `User.registerFailedLogin`, `UserRepository.findForLogin` |
| Password spraying (many accounts, one client) | 10 sign-in / password-link attempts per minute per client IP → `429`, counted in PostgreSQL so the limit holds across replicas; the client IP is the TCP peer or `X-Forwarded-For` from a trusted proxy only | `LoginRateLimiter`, `DatabaseRateLimitStore`, `application-prod.yml` |
| Spoofed client IP (`X-Forwarded-For`) | prod uses Tomcat's RemoteIpValve (`forward-headers-strategy: native`): the header is honoured only from private proxy addresses; Nginx replaces any client-supplied value | `application-prod.yml`, `nginx/proxy-api.conf` |
| Flooding ingestion with tokens | 120 requests / minute per ingest token (hashed), checked before the token lookup | `IngestController` |
| Oversized request bodies | 1 MB (5 MB for ingestion) checked from `Content-Length` and while streaming → `413` | `RequestSizeLimitFilter` |
| BCrypt's 72-byte input limit | New passwords: at most 64 characters and 72 UTF-8 bytes, so no two passwords collide through truncation | `PasswordPolicy` |
| Account enumeration | Same `401 INVALID_CREDENTIALS` for unknown, wrong, disabled and locked; a dummy BCrypt compare equalises timing | `AuthService.login` |
| XSS stealing credentials | Access token held only in memory (not web storage); refresh token in an `HttpOnly` cookie JavaScript cannot read | `AuthService` (Angular), `RefreshCookies` |
| Stolen refresh token | Rotation on every use; reuse of a rotated token revokes the whole login family; only the SHA-256 hash is stored; 7-day idle and 30-day absolute expiry | `AuthService.refresh`, `RefreshSession` |
| CSRF on cookie-authenticated endpoints | `SameSite=Strict` + `Path=/api/v1/auth` cookie, plus double-submit CSRF token (`XSRF-TOKEN` cookie → `X-XSRF-TOKEN` header) on `/auth/refresh` and `/auth/logout` | `SecurityConfig` |
| CSRF on the rest of the API | Not applicable: authenticated by the `Authorization` header, which browsers never attach automatically | |
| Forged or tampered JWT | HS256 signature, or RS256 with exactly the key its `kid` names ([JWT_KEYS.md](JWT_KEYS.md)); algorithm bound to the kind of key, `none` refused; issuer, expiry (30 s skew), required `tid` and `sv` claims validated on every request; the user must belong to the token's tenant | `JwtConfig.jwtDecoder`, `AccessTokenDecoder` |
| Revoked access still working until the token expires | Every token carries `users.security_version`; role and role-permission changes, disabling, password change or reset, sign-out, sign-out everywhere, refresh-token theft and tenant suspension bump it, and older tokens are refused at once (≤ 5 s on other replicas) | `SessionGuard`, `JwtConfig.SessionStateValidator` |
| Signing-key rotation signing everyone out | `JWT_SECRET_PREVIOUS` is accepted for verification during the rollover; new tokens use `JWT_SECRET` | `JwtConfig` |
| Privilege escalation | Default-deny filter chain + `@PreAuthorize` permission checks on every protected operation; Angular guards are UX only | `SecurityConfig`, controllers |
| Cross-tenant data access | Tenant id comes only from the verified JWT (`CurrentUser.tenantId`) and is a bound parameter in every query | `CurrentUserProvider`, `DashboardQueryRepository`, `AuditLogController`, alert/incident repositories |
| Cross-tenant links (e.g. an alert of tenant A in an incident of tenant B) | Service lookups are tenant-scoped (another tenant's record is 404); V4 composite FKs `(tenant_id, parent_id)` make the database refuse such rows too | V4, `AlertService`, `IncidentService` |
| Lost updates between analysts | Clients send the `version` they read; mismatch → `409 CONCURRENT_MODIFICATION` | `Conflicts.requireVersion` |
| Unauthorised or self-approved containment | Separate permission `containment.approve`; approver ≠ requester enforced in code and by a CHECK constraint; only approved actions execute | `ContainmentAction`, V4 |
| Assigning work to the wrong person | Assignee must be ACTIVE, same tenant, and hold the work permission (read from the database, not a token) | `UserDirectoryService` |
| SQL injection via sort/search | Sort fields mapped through a server-side whitelist; search values bound and LIKE wildcards escaped | `SortSpec`, query repositories |
| SQL injection | JPA / named parameters only; no user input concatenated into SQL | repositories |
| Information leakage in errors | RFC 7807 bodies with a generic message for 500s; stack traces and messages never returned | `GlobalExceptionHandler`, `server.error.*` |
| Open redirect after login | `returnUrl` accepted only if it is an internal path (`/…`, not `//…`, `/\…`) | `LoginComponent.returnUrl` |
| Cross-origin abuse | CORS allow-list empty by default (same-origin via dev proxy / Nginx) | `SecurityConfig.corsConfigurationSource` |
| Clickjacking / sniffing / referrer leaks / XSS impact | API: `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Permissions-Policy`, COOP/CORP, HSTS over HTTPS. SPA (Nginx): CSP with `script-src 'self'` (no inline scripts), same headers | `SecurityConfig`, `nginx/security-headers.conf` |
| Metrics or internals exposed | Actuator and Prometheus only on the management port 8081 (no ingress route); Swagger off in prod; Nginx answers 404 for `/actuator`, `/swagger-ui`, `/v3/api-docs` | `application-prod.yml`, `SecurityConfig`, Nginx |
| Tampering with the audit trail | `audit_logs` is append-only in the database: UPDATE, DELETE and TRUNCATE are refused by trigger (only the `ON DELETE SET NULL` of the actor reference is allowed) | V16 |
| Log injection | `X-Request-Id` accepted only if it matches `[A-Za-z0-9-]{8,64}` | `CorrelationIdFilter` |
| Secrets in Git | No profile has secret defaults: `JWT_SECRET` from the environment; DB password and demo password from the git-ignored `.env` (local) or the environment; startup fails fast when one is missing. No password or password hash is committed (the seed hashes `DEMO_USER_PASSWORD` at migration time) | `application*.yml`, `R__02_demo_users.sql` |

## 2. Token lifecycle

```
Browser (Angular)                         API                                   PostgreSQL
─────────────────                         ───                                   ──────────
POST /auth/login {email,pw} ───────────▶  verify BCrypt, lockout, rate limit
                                          new family F, token R1 ─────────────▶ refresh_sessions(hash(R1), F)
◀── 200 {accessToken A1, user}            Set-Cookie cs_refresh=R1 (HttpOnly, SameSite=Strict, Path=/api/v1/auth)
A1 kept in memory only

GET /dashboard/summary  Authorization: Bearer A1 ──▶ JWT verified, perms → @PreAuthorize

(15 min later) GET … → 401 TOKEN_EXPIRED
AuthInterceptor → POST /auth/refresh  cookie R1 + X-XSRF-TOKEN ──▶ lock row hash(R1)
                                          R1 → ROTATED (replaced_by R2) ────────▶ insert hash(R2), same F
◀── 200 {accessToken A2}  Set-Cookie R2
retry original request with A2

Attacker replays R1 later ───────────────▶ R1 already ROTATED, outside 10 s grace
                                          → revoke ALL of family F (REUSE_DETECTED), audit
◀── 401 INVALID_REFRESH_TOKEN             legitimate R2 is dead too → user signs in again
```

**Grace window (10 s):** two browser tabs refreshing at the same moment both send R1. The second sees R1 rotated
seconds ago and gets a plain 401 without burning the family; the browser cookie jar already holds R2.

**Page reload:** the in-memory access token is lost by design. `APP_INITIALIZER` calls `/auth/refresh`; the
HttpOnly cookie restores the session silently, or the app starts signed out.

## 3. Authorization model
- **Roles** (8 system roles) bundle **permissions** (35); users get permissions only through roles. Organisations can add custom roles (`CUSTOM_…`) of their own; a trigger refuses assigning another tenant's role. Matrix: [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md#role--permission-matrix).
- Permissions travel in the JWT `perms` claim, so authorization needs no role lookup per request. Since Batch 8
  each token also carries the user's security version (`sv`); `SessionGuard` compares it, the user's status and the
  tenant's status with the database (cached per user for 5 s, dropped on commit by the replica that made a change).
  A role change, disable, password change, sign-out or suspension therefore takes effect on the **next request**; the
  browser refreshes once and receives a token with the current permissions, or is signed out.
- Backend: `@PreAuthorize("hasAuthority('dashboard.read')")`. A denial returns `403 FORBIDDEN` (Problem Details) and
  writes an `AUTHZ_ACCESS_DENIED` audit row.
- Frontend: `AuthGuard` (signed in?), `PermissionGuard` (route `data.permissions`), `*appHasPermission` (hide controls).
  These only shape the UI; the API makes the decision.

The full role × permission matrix is in [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md#role--permission-matrix); the permission
each endpoint needs is in [API_REFERENCE.md](API_REFERENCE.md).

### 3.1 Tenant isolation
| Layer | Control |
|---|---|
| Identity | The tenant id comes only from the verified token (`tid`), never from a path, query or body. `SessionGuard` refuses a token whose user does not belong to its tenant |
| Queries | Every business query binds `tenant_id`; another tenant's record answers 404, never 403, so ids cannot be probed |
| Database | Composite `(tenant_id, id)` foreign keys refuse rows that link two tenants; a trigger refuses assigning another tenant's custom role |
| Administration | Only the operator organisation manages organisations, and it sees tenant metadata, never business data. Suspension ends access on the next request |
| Tests | `TenantIsolationIT` (16 endpoints) and isolation cases in each feature's integration tests |

**Not used:** PostgreSQL row-level security. Isolation depends on every query carrying its tenant predicate, plus the
foreign keys; a forgotten predicate in a new read query would not be stopped by the database.

## 4. Audit log
Append-only `audit_logs` rows for alert operations (`ALERT_ASSIGNED`, `ALERT_REASSIGNED`, `ALERT_STATUS_CHANGED`,
`ALERT_CLOSED`, `ALERT_REOPENED`, `ALERT_COMMENTED`, `ALERT_LINKED_TO_INCIDENT`, `ALERT_UNLINKED_FROM_INCIDENT`), incidents
(`INCIDENT_CREATED`, `_UPDATED`, `_ASSIGNED`, `_STATUS_CHANGED`, `_ALERTS_LINKED`, `_ALERT_UNLINKED`, `_TASK_CREATED`,
`_TASK_UPDATED`, `_EVIDENCE_ADDED`, `_NOTE_ADDED`), containment (`CONTAINMENT_REQUESTED`, `_APPROVED`, `_REJECTED`,
`_EXECUTED`, `_CANCELLED`), each written in the same transaction as the change, and for: `AUTH_LOGIN` (success/failure + reason), `AUTH_ACCOUNT_LOCKED`, `AUTH_LOGOUT`,
`AUTH_REFRESH_TOKEN_REUSE`, `AUTHZ_ACCESS_DENIED`. Batch 4 adds `INVESTIGATION_*`, `INDICATOR_*`, `THREAT_ACTOR_*`,
`CAMPAIGN_*` and `INTEL_REPORT_*` (list in [INVESTIGATIONS_AND_THREAT_INTEL.md](INVESTIGATIONS_AND_THREAT_INTEL.md#6-permission-matrix)).
Batch 5 adds `DETECTION_RULE_*`, `DETECTION_TEST_CASE_*`, `HUNT_*`, `TELEMETRY_SEARCHED` (every ad-hoc query, with its text) and
`ALERT_RAISED` (alerts from hunts carry the user; alerts from the detection engine have no actor).
Batch 6 adds `INTEGRATION_*` (configuration, enable/disable, health check, token rotation, and every connector action
attempt as `INTEGRATION_ACTION_EXECUTED`) and `PLAYBOOK_*` (definitions, run start/end, approvals, cancel, retry).
Batch 7 adds `ASSET_*`, `ASSET_DISCOVERY_*`, `EXPOSURE_*`, `VULNERABILITY_*`, `EXPOSURE_SCAN_RUN`, `REPORT_*` (including every generation and export), `DASHBOARD_*`, `USER_*`, `ROLE_*`, `TENANT_*`, `AUTH_ACCOUNT_ACTIVATED`, `AUTH_PASSWORD_RESET`, `AUTH_PASSWORD_CHANGED` and `AUDIT_EXPORTED`. Automatic asset links are recorded in the asset history, not the audit log.
Secret values never appear in audit details: only the names of the secrets that changed. Password-link tokens are never audited or logged.
Long values (request paths, user agents) are cut to their column size so an audit row is never lost; the full path of
a denied request is kept in `details.path`. Each row carries tenant, actor, IP, user agent and the request
`traceId`. Readable via `GET /api/v1/audit-logs` (`audit.read`), tenant-scoped, with filters and a bounded, formula-safe CSV export (itself audited); the Administration → Audit log page uses it.

## 5. Secrets and local configuration
| Value | Local development | Tests | Production |
|---|---|---|---|
| Database password | `POSTGRES_PASSWORD` in git-ignored `infrastructure/docker/.env` (read by Compose and imported by the `local` profile); `DB_PASSWORD` env var overrides | Testcontainers generates its own | `DB_PASSWORD` env var / secret store |
| Connector secrets key | Optional `CONNECTOR_SECRET_KEY` env var (≥ 32 chars); without it secrets cannot be stored | Dedicated test-only key in `src/test/resources` | `CONNECTOR_SECRET_KEY` env var / secret store |
| Integration ingest tokens | Created in the UI, shown once; only the SHA-256 is stored | Generated per test | Same |
| JWT signing key | `JWT_SECRET` environment variable, ≥ 32 random bytes | Dedicated test-only key in `src/test/resources` (never packaged in the jar) | `JWT_SECRET` env var / secret store |
| Demo user password | `DEMO_USER_PASSWORD` in `.env`; the seed stores only `crypt(…, gen_salt('bf', 12))` | Random per run (`${random.uuid}`) | `prod`: not applicable. `prod,demo`: `DEMO_USER_PASSWORD` env var |
| Test fixture passwords | n/a | Generated per run (`AbstractIntegrationTest.PASSWORD`, login spec) | n/a |

`.env.example` holds placeholders only. Both `.env` paths are in `.gitignore`. Before each commit the working tree
is scanned for keys, tokens, password assignments and BCrypt hashes.

### Telemetry queries
Hunts, rules and the console use one query language. Field names map to columns through a whitelist, values are
bound parameters, LIKE wildcards are escaped, and each query is bounded: 4 000 characters, 50 conditions, 31 days,
500 rows, and a 5 s statement timeout. Every ad-hoc search is audited. Deploying a rule needs `detections.deploy`
and a passing test of the exact version being deployed.

### Integrations and automation
Connector secrets are encrypted with AES-256-GCM (key from `CONNECTOR_SECRET_KEY`, the integration id bound as
associated data) and are write-only. Ingest tokens are 256-bit random values, shown once, stored as SHA-256 and sent in
`X-Ingest-Token`; the ingest route accepts no user JWT and maps every record through a validating mapper. Playbook
approvals are four-eyes (the starter can never approve), templates are substituted but never evaluated, and alert
triggers fire after commit within an hourly limit per playbook.

### Administration and passwords
- **Password links** (activation of invited users, resets issued by an administrator): 256-bit random tokens stored only
  as SHA-256, single use, 72 h / 24 h, superseding earlier links, never logged or audited. The link carries the token in
  the URL fragment, so it never reaches a server or a Referer header, and the page removes it from the address bar.
  Inspection and use are rate limited per IP with one generic error. Setting a password revokes every session.
- **Password policy**: the tenant's minimum length (12–64), at most 64 characters and 72 bytes, at least four distinct characters,
  never the e-mail name. Changing your own password requires the current one and signs out your other sessions.
- **No privilege escalation**: administrators grant only permissions they hold (roles and custom roles), manage only
  users whose permissions they all hold, cannot remove their own user administration or disable themselves, and cannot
  remove an organisation's last platform owner.
- **Tenants**: platform administration works only from the operator tenant and exposes tenant metadata, never business
  data. A suspended tenant's sessions are revoked, and its sign-ins and refreshes are refused (`TENANT_SUSPENDED`).
- **Reports** are generated only for holders of the report type's data permission; scheduled runs check the owner's
  current roles in the database and fail closed. CSV exports neutralise spreadsheet formulas.

## 6. Simulated components
| Component | Why simulated | Replaced in |
|---|---|---|
| **Every connector** (catalog of `SIM_*` types; `integrations.simulated`, enforced by a CHECK; URLs restricted to reserved test hosts) and the `SimulatedConnectorRuntime` that feeds the ingestion pipeline (`local` and `prod,demo` only; replaces the Batch 2/5 generators) | Real connectors need the platform owner's approval | After approval |
| Playbook **connector actions and notifications** (results start with "SIMULATED"; attempts stored with `simulated = true`) | Same; the workflow (approvals, retries, history) is real | After approval |
| Containment **execution** (`containment_actions.simulated = true`; result text starts with "SIMULATED") | No EDR/firewall/IdP connector; the approval workflow itself is real | After approval |
| Indicator **enrichment** (providers `SIM-*`; results stored with `simulated = true`, summaries start with "SIMULATED") | No authorised external intelligence feeds; scoring and history are real | After approval |
| **Telemetry** (ingested from simulated connectors, seed `R__07`; `telemetry_events.simulated`, enforced by a CHECK) | No authorised log sources; the query language, hunts, rules and engine are real | After approval |
| Asset **discovery** and vulnerability **scans** (`simulated` columns enforced by CHECKs; private ranges only; deterministic results) and the synthetic `SYN-` catalogue | No authorised scanners or feeds; inventory, workflow and risk scoring are real | After approval |
| Delivery of password links and scheduled reports (handed over or stored; nothing is e-mailed) | No e-mail provider | After a provider is chosen |
| Demo users and data (`db/seed`, `@cybersoc.example`, `@northwind.example`) | Synthetic demo data; loaded in `local`, `test` and `prod,demo`, never in plain `prod` | n/a |

## 7. Open items
| Item | Why open | Plan |
|---|---|---|
| Angular 14 is out of support: `npm audit --omit=dev` reports 4 high and 6 moderate advisories (2026-11-29). Several concern features this app does not use (SSR transfer cache, hydration, i18n), others (template sanitisation, XSRF token handling) have not been ruled out | The fix is a major upgrade (`npm audit` proposes Angular 22) | Upgrade Angular stepwise; until then the `npm audit` step makes CI's frontend job fail |
| Container images carry known OS-package vulnerabilities: web 3 critical / 37 high, API 7 critical / 76 high (Trivy, fix available). Java libraries: none since the Spring Boot 4.1.3 upgrade (Phase 18) | Base images are pinned to old tags | Move to current base images, rebuild, rescan (TESTING.md) |
| In `legacy` execution mode (an explicit rollback, not the default) a failing playbook run can lose the audit of actions it already executed | Actions run inside the run's transaction | Use the default `isolated` mode ([PLAYBOOK_EXECUTION.md](PLAYBOOK_EXECUTION.md)) |
| CodeQL, dependency review and ZAP have never run; no external penetration test | Workflows need a push | Run and triage |
| Append-only audit is enforced by a trigger; the application role owns the tables, so someone with its credentials could drop the trigger | One database role | Separate owner and runtime roles; ship audit rows to external storage |
| Tenant isolation without row-level security (§3.1) | Application-level predicates and foreign keys only | Add RLS as defence in depth |
| MFA (TOTP / WebAuthn) | Not built yet; sign-in is password + lockout + rate limits | Before real production use |
| Self-service "forgot password" by e-mail | No e-mail provider (admin-issued links and invitations exist) | After a provider is chosen |
| Google Fonts loaded from Google (CSP allows `fonts.googleapis.com` / `fonts.gstatic.com`) | Fonts are not self-hosted | Self-host Inter and Material Icons, then tighten the CSP |
| `style-src 'unsafe-inline'` in the SPA CSP | Angular component styles and the inlined font CSS | Nonce-based styles need Angular 16+ (`ngCspNonce`) |
| Rotation of `CONNECTOR_SECRET_KEY` (re-encrypting stored connector secrets) | Connectors are simulated; few secrets | Before real integrations |
| Several replicas share PostgreSQL for rate limits; very high request rates would need Redis or the ingress | Fine at SOC scale (one indexed upsert per sign-in) | Measure first |
| Real external integrations, scanners and feeds | Deliberately SIMULATED (DB CHECK constraints, no egress in NetworkPolicy) | Explicit decision required |

## 8. Batch 8 security review

Scope: authentication, sessions, authorization, tenant isolation, API validation, audit logging, configuration and
the deployment path. Method: code review of every security-relevant class and configuration, an endpoint sweep test
over every mapped route (255 operations on 195 paths), targeted ITs, and black-box checks against the production-like container stack.

| # | Finding | Severity | Fix |
|---|---|---|---|
| 1 | `forward-headers-strategy: framework` in prod trusted `X-Forwarded-For` from **any** client: anyone could choose their IP for the sign-in rate limit and the audit log | High | `native` (RemoteIpValve: trusted proxies only); Nginx replaces the header. Verified: 12 sign-ins with rotating forged headers were all counted against the real peer and refused from the 11th |
| 2 | Access tokens stayed valid up to 15 minutes after a role change, disable, password change, sign-out or suspension | High | Security version in the token, checked per request (`SessionGuard`) |
| 3 | Login, password-link and (absent) ingest rate limits were per instance; background jobs would run on every replica | Medium | Shared counters (`rate_limit_buckets`), job leases (`scheduler_locks`), ingest limit per token |
| 4 | Behind Nginx every browser POST failed with `403 Invalid CORS request` (Host without port, port reset by the proxy valve) — found by the E2E run against the containers | High (availability) | Nginx forwards `Host`/`X-Forwarded-Host`/`X-Forwarded-Port`; Tomcat honours the port header from trusted proxies |
| 5 | JSON bodies were unbounded (Spring limits only forms and multipart) | Medium | `RequestSizeLimitFilter` (413) |
| 6 | Passwords up to 128 characters, but BCrypt reads only 72 bytes | Low | Policy: ≤ 64 characters and ≤ 72 bytes |
| 7 | `audit_logs` append-only by convention only | Medium | Database trigger |
| 8 | No CSP on the API or the SPA; Prometheus unreachable (needed a JWT) or, if opened, public | Medium | Headers in `SecurityConfig` and Nginx; management port 8081 |
| 9 | Rotating `JWT_SECRET` signed everyone out | Low | `JWT_SECRET_PREVIOUS` |
| 10 | A fresh `prod` database had no way to create the first administrator | Medium (operability) | One-time bootstrap with an activation link (`PlatformBootstrap`) |

Confirmed sound (no change): tenant id only from the verified token and bound in every query (the sweep plus the
16-endpoint isolation IT); `@PreAuthorize` on every protected endpoint (the sweep proves 401 without a token on all
non-public routes and 403 for a user without permissions on every GET); refresh rotation with reuse detection;
CSRF on the cookie endpoints; sort and search whitelisting; validation and Problem Details without internals;
one-time links hashed and carried in the URL fragment; privilege rules for administrators.

# CyberSOC Enterprise: Development Roadmap

Work runs in **batches of two related phases**. Each batch ends with all tests passing, both Angular builds,
updated docs, a completion report and a stop for review.

| Batch | Phases | Scope | Status |
|---|---|---|---|
| 1 | 0 + 1 (+1.1) | Audit, architecture, foundation; monorepo migration, Bootstrap removal | ✅ Approved |
| 2 | 2 + 3 | Authentication & RBAC; dashboard backend integration | ✅ Done (awaiting review) |
| 3 | 4 + 5 | Alert Operations (server-side queue, details, assignment, status workflow, escalation); Incident Management (lifecycle, tasks, evidence, containment approval) | Next |
| 4 | 6 + 7 | Investigation Workspace; Threat Intelligence | |
| 5 | 8 + 9 | Threat Hunting; Detection Engineering | |
| 6 | 10 + 11 | Automation & Playbooks; Integrations (replaces the simulated telemetry generator) | |
| 7 | 12 + 13 | Assets & Exposure; Reports & Administration (incl. password reset, user/role admin, audit UI) | |
| 8 | 14 + 15 | Testing & security hardening; Docker, CI/CD, Kubernetes, AWS, monitoring | |
| 9 | 16 | Documentation & portfolio | |

## Phase 1: what was delivered

### Frontend
- Fixed `alert-list.component.ts` (uncommitted work had syntax errors that broke `ng build`); it now uses
  `MatTableDataSource` with a combined filter predicate, paginator, sort, and loading/empty/error states.
- Replaced the light `indigo-pink` prebuilt theme with a custom dark Material theme and CSS design tokens.
- Switched the font to Inter. The page title is now "CyberSOC Enterprise".
- `environment.apiBaseUrl` (`/api/v1`) and `proxy.conf.json` (dev proxy → `localhost:8080`).
- `CoreModule`: `HttpClientModule`, `HttpErrorInterceptor`, guard against double import.
- Tests: interceptor (4), alert list (4); two stale CLI specs fixed. **29/29 pass.**

### Backend (`cybersoc-api`)
- Spring Boot 3.5.16 / Java 21 / Maven wrapper.
- Web, Validation, JPA, Actuator + Prometheus, Flyway (PostgreSQL), Springdoc 2.8.
- `GlobalExceptionHandler` (RFC 7807 + code/traceId/errors), `CorrelationIdFilter`, `PageResponse`,
  `GET /api/v1/system/info`, OpenAPI metadata.
- Flyway `V1__create_tenants.sql`; local-only seed `R__demo_tenant.sql`.
- Profiles `local` (default) and `prod` (no secret defaults, Swagger off).
- Tests: 11 unit/MockMvc tests (`mvn test`) + 5 Testcontainers integration tests (`mvn verify`).

### Infrastructure
- `infrastructure/docker/docker-compose.yml`: PostgreSQL 16, bound to 127.0.0.1, health-checked, password from git-ignored `.env`.

## Phase 1.1: housekeeping

### Monorepo migration
1. Backup to `E:\Project\_backups\cybersoc-angular-2026-11-26\`: `git bundle --all` (restore-tested with `git clone` + `fsck`),
   a tar of the full working tree including `.git`, and SHA-256 checksums of all 140 source files.
2. Moved `.git` from `cybersoc/cybersoc-angular/` to `enterprise-platform/` (no source files moved on disk).
3. Re-prefixed all 138 index entries with `cybersoc/cybersoc-angular/` via `git update-index --index-info`.
4. Committed `e281848` with renames only (138 × R100). Uncommitted work stayed uncommitted.
5. Verified: `git log --follow` crosses the move, remote/branch tracking unchanged, `fsck` clean,
   checksums of all 140 files identical before and after.

**Restore if ever needed:** `git clone <backup>/cybersoc-angular-all.bundle restored`, or extract the tar.

### Bootstrap removal
- Verified no dependency: only `package.json` and `angular.json` referenced it; no other npm package depends on it;
  of the 89 CSS classes used in templates/TS, only `nav-item` and `active` overlap with Bootstrap, and Bootstrap
  styles those only inside compound selectors the app does not use.
- Replaced the Reboot rules the UI implicitly used with an explicit "Base" section in `styles.scss`.
- Headless-Chrome screenshots (dashboard, alerts at 1440px; alerts at 390px) before and after: no visual change.

### Known UI gaps found during verification (pre-existing; scheduled)
| Gap | Planned in |
|---|---|
| Sidebar does not collapse below 768px; content is clipped on mobile | ✅ Fixed in Batch 2 (off-canvas drawer) |
| Breadcrumb is hard-coded to "Command Center" on every page | ✅ Fixed in Batch 2 (route `data.breadcrumb`) |
| Severity Distribution card has no styles (empty SCSS); "alerts288" is missing a space | ✅ Fixed in Batch 2 |
| "Live" indicator dot overlaps its label | ✅ Fixed in Batch 2 |
| Mock alerts share one timestamp, so the sort order among them is arbitrary | Phase 4 (real data) |
| Prod budget warnings: initial bundle 639 kB > 500 kB; alert-list SCSS 2.29 kB > 2 kB | Phase 4 (shared table styles) / Phase 14 |

### Verification checklist
All commands are run from the `enterprise-platform/` root; see [README](../README.md) for the full run guide.

- [ ] `cd infrastructure/docker && cp .env.example .env`, fill in `POSTGRES_PASSWORD`, then `docker compose up -d --wait` → `docker compose ps` shows **healthy**
- [ ] `cd cybersoc/cybersoc-api && ./mvnw spring-boot:run` → log shows `Successfully applied 1 migration`
- [ ] `curl -i localhost:8080/api/v1/system/info` → 200 + `X-Request-Id` header
- [ ] `curl -i localhost:8080/api/v1/nope` → 404 `application/problem+json` with `"code":"HTTP_404"`
- [ ] http://localhost:8080/swagger-ui.html loads
- [ ] `cd cybersoc/cybersoc-angular && npm start` → http://localhost:4200/alerts: dark table, filters work, paging works
- [ ] In the browser devtools console: `fetch('/api/v1/system/info').then(r => r.json())` returns the API info (proxy works)
- [ ] `npx ng test --watch=false` → 29 SUCCESS; `./mvnw verify` → all green (needs Docker)

---

## Batch 2: Phase 2 (Authentication & RBAC) + Phase 3 (Dashboard backend integration)

### Dependency between the phases
Phase 3's APIs need an authenticated caller (permission `dashboard.read`) and a tenant from the JWT, so Phase 2 was
built first. The dashboard also needed data tables that Phases 4–5 own; V3 creates their **core** columns with full
constraints, and Phases 4/5/11/12 extend them with further migrations.

### Delivered
| Area | What |
|---|---|
| Schema | V2 identity & access (users, roles, permissions, refresh_sessions, audit_logs + role/permission catalogue); V3 integrations, alerts, incidents, assets |
| Seed (local/test only) | 12 synthetic users across all 8 roles; 8 simulated connectors; ~1,300 assets; ~1,800 alerts and 60 incidents over 30 days |
| Auth API | login, refresh (rotating, reuse detection), logout, csrf, me; lockout; per-IP rate limit; audit |
| RBAC | 13 permissions in the JWT; `@PreAuthorize` on every protected endpoint; 403 Problem Details + audit |
| Audit API | `GET /api/v1/audit-logs` (audit.read, tenant-scoped) |
| Dashboard API | summary (KPIs, MTTD, MTTR, SLA), alert-trend, severity-distribution, analyst-workload, integration-health, recent-incidents, live-alerts |
| Simulated telemetry | `SimulatedTelemetryGenerator` (local profile only): a synthetic alert every 20 s, labelled SIMULATED |
| Angular auth | Login page, AuthService (in-memory token, single-flight refresh, session restore), AuthInterceptor, AuthGuard, PermissionGuard, `*appHasPermission`, forbidden page, sign-out |
| Angular dashboard | All 7 widgets on real APIs with loading/empty/error states, shared Refresh, live feed polling |
| Layout | Breadcrumb from route data, signed-in user + role, mobile drawer |

### Batch 2 verification (browser)
1. Local secrets set up as in the README (`.env` + `JWT_SECRET`), then `docker compose up -d --wait` (infrastructure/docker), `./mvnw spring-boot:run` (cybersoc-api), `npm start` (cybersoc-angular).
2. Open http://localhost:4200/dashboard → redirected to `/login?returnUrl=%2Fdashboard`.
3. Wrong password for `tier1@cybersoc.example` → "Invalid email or password."
4. Sign in as `manager@cybersoc.example` with your `DEMO_USER_PASSWORD` → dashboard with live numbers; Live feed adds a row about every 20 s.
5. DevTools → Application: Local/Session Storage empty; cookie `cs_refresh` marked HttpOnly; `document.cookie` does not contain it.
6. Reload the page → still signed in (session restored from the cookie).
7. Profile menu → Sign out → login page "You have been signed out."
8. Sign in as `detection@cybersoc.example` → sidebar shows only Command Center, Alert Operations, Threat Intelligence; visit `/incidents` → Access denied.
9. DevTools → device toolbar 390 px → hamburger opens the drawer; tap outside closes it.
10. Swagger: http://localhost:8080/swagger-ui.html → `POST /auth/login` → copy `accessToken` → Authorize → call `/dashboard/summary`.

### Known issues / not in scope
| Item | Plan |
|---|---|
| Alert queue (`/alerts`) still shows the 4 mock alerts | Batch 3 / Phase 4 switches it to the alerts API |
| Environment selector in the topbar is display-only | Phase 13 |
| Forgot/reset password, registration, activation | Phase 13 (needs e-mail delivery) |
| In-memory login rate limiter (per instance) | Phase 15 |
| Prod initial bundle 690 kB (> 500 kB budget); alert-list SCSS 2.29 kB (> 2 kB) | Phase 4 (shared table styles) / Phase 14 |
| Demo data ages: "last 24 h" KPIs rely on the simulator once seed data is older than a day | `docker compose down -v` re-seeds fresh data |

# CyberSOC Enterprise: Development Roadmap

Each phase ends with passing tests, a verification checklist and a stop for review.

| Phase | Scope | Status |
|---|---|---|
| 0 | Audit, architecture, roadmap | ✅ Done |
| 1 | Foundation: fix broken build, dark Material theme, env config, HTTP error interceptor, Spring Boot skeleton, Flyway, Problem Details, Docker Compose PostgreSQL | ✅ Done (awaiting review) |
| 1.1 | Pre-Phase-2 housekeeping: monorepo migration, Bootstrap removal, run guide, full test pass | ✅ Done (awaiting review) |
| 2 | Auth & RBAC: users/roles/permissions tables, BCrypt, JWT access + rotating refresh token (HttpOnly cookie), login page, AuthInterceptor (401 → refresh), AuthGuard + PermissionGuard, `@PreAuthorize`, audit_logs, rate-limited login | Next |
| 3 | Dashboard APIs: KPI, trend, severity, MTTD/MTTR, analyst workload, integration health; replace mocks; live feed via SSE | |
| 4 | Alert Operations: alerts + alert_events schema, server-side search/filter/sort/paging, details page, assign/bulk-assign, status workflow, escalation | |
| 5 | Incident Response: lifecycle state machine, tasks, evidence, approval workflow for containment, audit history | |
| 6 | Investigations: observables, notes, timeline, entity graph | |
| 7 | Threat Intelligence: indicators, actors, campaigns, IOC lifecycle | |
| 8 | Threat Hunting: query library, executions, history, hunt → investigation | |
| 9 | Detection Engineering: rules, versions, test, approval, deploy, FP tracking | |
| 10 | Playbooks: steps, triggers, approvals, execution log, retry/rollback (simulated actions only) | |
| 11 | Integrations: simulated connectors, health, webhooks | |
| 12 | Assets & Exposure: inventory, criticality, CVEs, remediation | |
| 13 | Reports & Administration: CSV/PDF export, users/roles/tenants, policies | |
| 14 | Testing & security hardening: coverage targets, OWASP checks, headers, rate limits | |
| 15 | Docker images, Nginx, GitHub Actions, Kubernetes, Terraform/AWS, Prometheus/Grafana | |
| 16 | Documentation & portfolio | |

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
| Sidebar does not collapse below 768px; content is clipped on mobile | Phase 2 (layout work alongside the login shell) |
| Breadcrumb is hard-coded to "Command Center" on every page | Phase 2 (route `data.breadcrumb`) |
| Severity Distribution card has no styles (empty SCSS); "alerts288" is missing a space | Phase 3 |
| "Live" indicator dot overlaps its label | Phase 3 |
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

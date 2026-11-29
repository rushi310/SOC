# CyberSOC Enterprise: Development Roadmap

Work runs in **batches of two related phases**. Each batch ends with all tests passing, both Angular builds,
updated docs, a completion report and a stop for review.

| Batch | Phases | Scope | Status |
|---|---|---|---|
| 1 | 0 + 1 (+1.1) | Audit, architecture, foundation; monorepo migration, Bootstrap removal | ✅ Approved |
| 2 | 2 + 3 | Authentication & RBAC; dashboard backend integration | ✅ Approved, committed |
| 3 | 4 + 5 | Alert Operations (server-side queue, details, assignment, status workflow, escalation); Incident Management (lifecycle, tasks, evidence, containment approval) | ✅ Approved, committed |
| 4 | 6 + 7 | Investigation Workspace (links, observables, relationships, evidence, notes, verdicts); Threat Intelligence (IOCs, scoring, simulated enrichment, actors, campaigns, reports) | ✅ Approved, committed |
| 5 | 8 + 9 | Threat Hunting (saved hunts, runs with snapshots, findings → alerts/investigations/rules, dashboard); Detection Engineering (versioned rules, tests and backtests, deploy gate, engine, ATT&CK coverage) | ✅ Approved, committed |
| 6 | 10 + 11 | Automation & Playbooks (steps, approvals, retries, history, alert triggers); Integrations (simulated connector framework, secrets, health, ingestion; replaces the generators) | ✅ Approved, committed |
| 7 | 12 + 13 | Asset inventory, discovery (simulated), exposure and risk; Reports, schedules, exports, dashboards; user, role, tenant and system administration, password links, audit UI | ✅ Approved, committed |
| 8 | 14 + 15 | Security review and hardening (immediate revocation, multi-instance jobs and rate limits, proxy trust, headers, limits), bundle size, E2E/performance/security tests; Docker images, production compose, CI/CD, Kubernetes, Terraform/AWS, monitoring | ✅ Approved, committed |
| 9 | 16 | Documentation verified against the code, diagrams, ERD, API reference, guides, screenshots, portfolio; fix of three jobs that never ran | ✅ Approved, committed |
| | 17 | Microservices architecture audit ([report](MICROSERVICES_AUDIT.md)) | ✅ Approved |
| | 18 | Foundations in the monolith: Spring Boot 4.1.3, boundary tests, outbox, API contract tests, security design | ✅ Approved, committed |
| | 19 (19.1–19.5) | Playbook readiness: safe execution outside transactions, ledger, recovery, safety classes, suspension, emergency stop ([design](PLAYBOOK_EXECUTION.md)); Review A approved | ✅ Approved |
| | 19.6 | `isolated` is the default; health checks and enrichment outside transactions; audit reading; faster recovery | ✅ Approved |
| | 19.7 | RS256 accepted (HS256 still issued), JWKS, key ids, rotation, revocation | ✅ Done (Review B) |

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
| Environment selector in the topbar is display-only | Done in Batch 7: organisation name and environment label from the tenant settings |
| Forgot/reset password, registration, activation | Batch 7: invitations and admin-issued one-time links; self-service by e-mail still needs a provider |
| In-memory login rate limiter (per instance) | Done in Batch 8 (shared in PostgreSQL) |
| Prod initial bundle 690 kB (> 500 kB budget) | Done in Batch 8 (482 kB) |
| Demo data ages: "last 24 h" KPIs rely on the simulator once seed data is older than a day | `docker compose down -v` re-seeds fresh data |

---

## Phase 19 (19.1–19.5): playbook readiness

| Area | What |
|---|---|
| Reproduced first | 7 of 9 required behaviours failed on the Phase 18 code. Double execution by simultaneous approvals or retries, expected in the plan, did **not** occur (an implicit flush locked the row); by the worker it did |
| 19.2 | Explicit run locks; suspended tenants: no ingestion, detection, automation, scheduled reports or health checks |
| 19.3–19.5 | `isolated` mode: gateway outside transactions, V18 ledger, worker and recovery, safety classes, independent decisions, emergency stop. Outbox only enqueues |
| Found while testing | A run stopped at a *continue on failure* step could not be retried (fixed); 5-minute job leases delayed recovery after a crash (now 30 s and 1 min) |
| Verified | Both modes; API killed six times under load; upgrade and rollback on disposable databases; unknown-outcome decision in the unchanged UI |

## Phase 18: foundations for microservices (inside the monolith)

| Area | What |
|---|---|
| Upgrade | Spring Boot 3.5.16 → 4.1.3 (Framework 7, Security 7.1, Jackson 3, Hibernate 7.4, Flyway 12, Tomcat 11), springdoc 3.1.1, Testcontainers 2. Jackson 2 defaults kept; `type: about:blank` restored in error bodies |
| API contract | Recorded on 3.5.16 **before** the upgrade, compared after it |
| Boundaries | `ModuleBoundariesTest`, `TableOwnershipTest`: new cross-domain dependencies fail the build. `CsvExport` moved to `common` (removed the audit/report cycle) |
| Outbox | [OUTBOX.md](OUTBOX.md), V17, off by default |
| Security | [SECURITY_MIGRATION.md](SECURITY_MIGRATION.md): design only |
| Verified | 237 unit, 221 integration, 228 Angular, E2E 28/28 (outbox off; on, twice) on a disposable stack; upgrade from a 3.5.16 database: 66 tables byte-identical, Flyway history unchanged except the added V17 |
| Not done on purpose | Gateway, Kafka, Redis, any extraction; the playbook connector call inside its transaction (gate for Playbook extraction) |

## Batch 9: Phase 16 (Final documentation and portfolio)

### Delivered
| Area | What |
|---|---|
| README | Rewritten: status and limits first, features, screenshots, architecture, demo, tests, documentation index |
| Diagrams | Mermaid system, module and request diagrams; ERD of all 71 tables generated from the migrated schema; every diagram rendered |
| API | [API_REFERENCE.md](API_REFERENCE.md) (255 operations with permissions) and [openapi.json](api/openapi.json), generated from the running API |
| Guides | [Installation](guides/INSTALLATION.md), [local development](guides/LOCAL_DEVELOPMENT.md), [Docker](guides/DOCKER.md); DEPLOYMENT revised |
| Portfolio | [Case study](portfolio/CASE_STUDY.md), [summary](portfolio/PROJECT_SUMMARY.md), [resume bullets](portfolio/RESUME_BULLETS.md) |
| Accuracy review | Scripted checks of links, tables, identifiers, 272 documented endpoints and configuration keys; RBAC matrix, migrations, error codes and boundary claims corrected |

### Found and fixed
| Problem | Fix |
|---|---|
| Since Batch 8, exposure maintenance, the simulated-telemetry purge and the rate-limit purge never ran (lease minimum above its maximum), so asset risk stayed 0 | Durations corrected, `JobLocks` tolerates the mistake, regression tests run the real job |
| `cybersoc.simulator.interval` was not read by any code (the simulator ran every 15 s, not 20 s) | `interval-ms: 20000` |
| System page tiles overflowed; two E2E checks were timing-dependent | Style; targeted wait and rate-limit retry |

### Verification
1. Follow the [Docker guide](guides/DOCKER.md) and the five-minute demo in the README.
2. **Administration → System:** Exposure maintenance shows a last run shortly after start; **Assets** shows risk above 0.
3. Read [TESTING.md → scans](TESTING.md#scans-run-locally-batch-9) and [SECURITY.md §7](SECURITY.md#7-open-items) for what is **not** passing.

## Batch 8: Phase 14 (Testing & Security Hardening) + Phase 15 (DevOps & Deployment)

Security review and its findings: [SECURITY.md §8](SECURITY.md#8-batch-8-security-review). Deployment, configuration,
CI/CD and runbook: [DEPLOYMENT.md](DEPLOYMENT.md). Tests: [TESTING.md](TESTING.md).

### Delivered
| Area | What |
|---|---|
| Sessions | Security version in every access token: role and role-permission changes, disable, password change/reset, logout, sign-out everywhere, refresh-token theft and tenant suspension end access on the next request |
| Multi-instance | Job leases for all eight background jobs (three of them never ran until the Batch 9 fix, see below); sign-in, password-link and ingest rate limits shared in PostgreSQL; last run per job on the System page |
| Hardening | Trusted-proxy-only `X-Forwarded-For` (was spoofable in prod), request body limits, BCrypt 72-byte rule, append-only audit trigger, API CSP / Permissions-Policy / COOP / CORP / HSTS, metrics on a management port, JWT key rotation, first-owner bootstrap for `prod` |
| Performance | Trigram and IP-prefix indexes so queue searches can use indexes for every OR branch; initial bundle 729 → 482 kB (transfer 168 → 120 kB) |
| Tests | Endpoint security sweep, hardening ITs, rotation unit tests, browser E2E suite (28 checks), k6 performance smoke |
| Containers | API and web images (non-root, read-only, health checks), Nginx with CSP and safe proxy headers, `docker-compose.prod.yml`, `prod,demo` profile |
| CI/CD | `ci.yml` (backend, frontend, infrastructure lint, images + Trivy, E2E + k6 on the compose stack), `security.yml` (CodeQL, Gitleaks, Trivy, dependency review, ZAP), `deploy.yml` (GHCR with SBOM/provenance, staging, production behind approval, OIDC) |
| Kubernetes / AWS | Kustomize base + staging/production overlays, monitoring component, `deploy.sh`; Terraform modules (VPC, EKS, RDS, secrets, GitHub OIDC) and two environments. Validated, not applied |

### Batch 8 verification
1. `./mvnw verify` (cybersoc-api) and `npx ng test --watch=false`, `npx ng build` (cybersoc-angular): the production
   build reports an initial total of about 482 kB and no budget warning.
2. Local stack as before: sign in as `tier1@cybersoc.example` in one browser; as `owner@cybersoc.example` in another,
   **Administration → Users → tier1 → Sign out everywhere**. Click anything in the first browser: it is back on the
   sign-in page at once (no 15-minute wait). Changing tier1's roles likewise changes the sidebar on the next action.
3. **Administration → System**: each background job shows its last run and the instance that ran it.
4. Production-like stack (DEPLOYMENT.md §4) with `SPRING_PROFILES_ACTIVE=prod,demo`: open http://localhost:8088,
   sign in with the demo accounts; DevTools → Network shows the CSP on the document and `default-src 'none'` on API
   responses; http://localhost:8088/actuator/prometheus is 404. Then `npm run e2e` (TESTING.md).
5. Same stack with `SPRING_PROFILES_ACTIVE=prod` and `BOOTSTRAP_OWNER_EMAIL` on a new volume: the API log prints a
   one-time activation link; no demo account exists.
6. Read the workflows in `.github/workflows/`; nothing deploys until the repository variables in DEPLOYMENT.md §8 are set.

### Known issues / not in scope
See [SECURITY.md §7](SECURITY.md#7-open-items). The Kubernetes and Terraform code has not been applied to a cloud
account, and the GitHub workflows have not run yet (they need a push).

## Batch 7: Phase 12 (Assets & Exposure) + Phase 13 (Reports & Administration)

Design (modules, data model, risk formula, workflows, report catalogue, password links, privilege rules, permission
matrix, API, Angular): [ASSETS_REPORTS_AND_ADMINISTRATION.md](ASSETS_REPORTS_AND_ADMINISTRATION.md).

### Delivered
| Area | What |
|---|---|
| Schema | V12: managed asset inventory (reference, ownership, classification, environment, exposure, tags, risk, version), links to alerts/incidents/investigations, history, SIMULATED discovery runs and results; V13: vulnerability catalogue, exposures with workflow, history and SIMULATED scans; V14: report definitions with schedules, run snapshots, dashboards; V15: invited users, password tokens, tenant-scoped custom roles (trigger-guarded), tenant settings, operator flag and suspension; ten new permissions |
| Assets | Search, facets, create/edit/retire/reactivate, history, links (manual, automatic from alert IPs, suggestions), "Affected assets" on alert/incident/investigation pages, discovery over private ranges with review |
| Exposure | Catalogue (CVSS bands), exposures and remediation workflow (assign, remediate, false positive, bounded risk acceptance with expiry, reopen), SLA due dates, explainable risk scores for exposures and assets, SIMULATED scans, dashboard |
| Reports | Six report types gated by their data permission, snapshots, CSV (formula-safe) and JSON exports, UTC schedules run for the owner with their current access, dashboards with live widgets |
| Administration | Users (invite, one-time activation/reset links, roles, disable/enable, unlock, sign out everywhere), own password change, password policy, privilege-escalation rules, custom roles, organisation settings, platform tenants (operator only; suspension blocks sign-in), system status, audit log search and export |
| Angular | Assets, Exposure, Reports, Administration, account and set-password pages; organisation and environment in the top bar and sidebar; placeholders removed |
| Audit and isolation | Every change, generation, export, link issue and suspension is audited; a cross-feature IT checks 16 new endpoints return 404 across tenants |

### Batch 7 verification (browser)
1. Start everything as in the README. The first start applies V12–V15 and the `R__12`–`R__15` seeds. About 20 s
   later the maintenance job scores every asset, and within a minute *Daily critical alerts* runs on its schedule.
2. Sign in as `manager@cybersoc.example` → **Assets**: facets and the risk-sorted inventory; the top bar shows
   *Enterprise SOC (Demo) · Demo*. Search `fin-ws` → *fin-ws-042*: risk with factors, the beaconing investigation,
   its alerts and incident, suggestions and history.
3. **Discovery** → *DSC-…* → select *printer-fin-01* → **Add 1 to inventory**. Start a run over `8.8.8.0/24`: refused
   (private ranges only).
4. **Exposure** → **Scan all assets (simulated)**: findings are seen again, with no duplicates. Open the
   *web-portal-01* remote-code-execution exposure → **Accept risk** for 120 days: refused (critical exposures: at most
   90 days); 20 days: accepted. Open an alert linked to fin-ws-042: **Affected assets** lists the workstation.
5. **Reports** → *Weekly SOC performance* → **Generate now** → **CSV**. **Dashboards** → *SOC manager overview*. As
   `tier1@cybersoc.example`, the audit widget says there is no access and *Audit activity review* (private) is not
   listed.
6. Sign in as `owner@cybersoc.example` → **Administration → Users → Invite user** → copy the activation link → sign
   out and open it → set a password → sign in as the new user; the link does not work twice. **Your account** changes
   the password.
7. **Organisation**: settings and both organisations. Suspend *Northwind Labs (Demo)* → `owner@northwind.example`
   (demo password) cannot sign in; reactivate. Signed in as the Northwind owner you only ever see Northwind's three
   assets and alerts.
8. **System**: migrations up to 15 and the background jobs. **Audit log** → action *TENANT_SUSPENDED* → expand the row.
   As `auditor@cybersoc.example`, Administration opens on System and `/administration/users` is denied.

### Known issues / not in scope
See [ASSETS_REPORTS_AND_ADMINISTRATION.md §9](ASSETS_REPORTS_AND_ADMINISTRATION.md#9-not-in-scope-scheduled).

## Batch 6: Phase 10 (Automation & Playbooks) + Phase 11 (Integrations)

Design (modules, connector catalog, secrets, ingestion, playbook model, retries, permission matrix, API, Angular):
[AUTOMATION_AND_INTEGRATIONS.md](AUTOMATION_AND_INTEGRATIONS.md).

### Delivered
| Area | What |
|---|---|
| Schema | V10: `integrations` becomes a configurable connector (type, settings, encrypted secrets, hashed ingest token, health and counters; **only simulated rows accepted**), health-check history, ingestion batches, permissions `integrations.read/manage`; V11: playbooks, runs, run steps, attempt history, permissions `playbooks.read/manage/run` |
| Connector framework | SPI + catalog of SIMULATED SIEM, EDR, firewall, IdP, e-mail, threat-intel and log-source connectors: settings schema, health checks, response actions, record mapping; failure modes (transient, outage) to exercise retries |
| Secure configuration | Settings validated per type, URLs restricted to reserved test hosts, secrets AES-256-GCM encrypted (`CONNECTOR_SECRET_KEY`) and write-only, ingest tokens shown once and stored as SHA-256 |
| Ingestion | `POST /ingest/events` with `X-Ingest-Token`: per-record validation and rejection reasons, events to telemetry, alerts through `AlertService.raise`; history and counters; the simulated connector runtime uses the same pipeline (replaces the Batch 2/5 generators) |
| Playbooks | ACTION / APPROVAL / NOTIFY steps with variables; manual or alert-triggered (severity, sources, title, hourly limit); four-eyes approvals; retries with exponential backoff; stop or continue on failure; cancel; retry from the failed step; full attempt history |
| Angular | Integrations (cards, add from catalog, detail with health, ingestion, token, settings) and Automation (playbooks, editor, run form, runs, run detail with approvals and history); placeholders removed; sidebar entries |
| Audit | Every configuration change, health check, token rotation, connector action attempt, run event and decision |

### Batch 6 verification (browser)
1. Start everything as in the README (optionally with `CONNECTOR_SECRET_KEY` set to store connector secrets). The
   first start applies V10, V11 and the `R__10`/`R__11` seeds; within seconds the simulated connectors ingest data.
2. Sign in as `manager@cybersoc.example` → **Integrations**: nine SIMULATED connectors; *DNS Security* is Down
   (simulated outage), *Cloud Audit Trail* Degraded. **Add integration** → EDR → URL `https://edr.vendor.com` is
   refused; `https://edr.lab.example` and an API key → saved and Healthy; the key is never shown again.
3. **Ingestion** → **Create ingest token** (shown once) → push records with the `curl` example: invalid records
   appear with their reason. Set *Simulated failure mode* to Outage → **Test connection** → Down.
4. Sign in as `tier2@cybersoc.example` → **Automation** → *Disable compromised account* → fill *input.user* and
   *input.host* → **Start run**: it waits for approval, without an Approve button for Tier 2.
5. As `manager@cybersoc.example` open the run → **Approve**: all steps succeed (SIMULATED). **Runs**: the seeded
   runs show a retried transient failure, a waiting approval and a failed run with **Retry from the failed step**.
6. Push a CRITICAL firewall alert whose title contains "malicious" (Perimeter Firewall ingest token): *Contain
   malicious outbound IP* starts automatically and waits for approval.
7. As `tier1@cybersoc.example`: Automation is readable, Integrations is not in the sidebar and `/integrations` →
   Access denied.

### Known issues / not in scope
See [AUTOMATION_AND_INTEGRATIONS.md §7](AUTOMATION_AND_INTEGRATIONS.md#7-not-in-scope-scheduled).

## Batch 5: Phase 8 (Threat Hunting) + Phase 9 (Detection Engineering)

Design (modules, data model, query language, rule lifecycle, engine, permission matrix, API, Angular structure):
[HUNTING_AND_DETECTION.md](HUNTING_AND_DETECTION.md).

### Delivered
| Area | What |
|---|---|
| Schema | V7: synthetic `telemetry_events` (only simulated rows accepted), MITRE ATT&CK® subset (14 tactics, 82 techniques), permissions `hunts.read`, `hunts.manage`, `detections.read`, `detections.manage`; V8: rules, immutable versions (trigger), techniques, test cases, test runs, engine alerts, timeline; V9: hunts, runs with snapshots, links to alerts/investigations/rules, timeline |
| Query language | Whitelisted fields, typed values, parameterised SQL, size/time/row limits, statement timeout, errors with positions; the same semantics in SQL and in memory (rule test cases) |
| Detection API | Search, create, details/ATT&CK mapping, versions and restore, test cases, test runs with backtest, deploy (gated on a passing test of the latest version), disable/enable/deprecate, raised alerts, timeline, coverage |
| Detection engine | Every 60 s (local): deployed versions over their window, one alert per group over the threshold, suppression within the window, flood guard; alerts through `AlertService.raise` |
| Hunting API | Search, create, update, run (snapshot), conclude/reopen, raise an alert from an event, link alerts and investigations, open an investigation, promote to a draft rule, dashboard, timeline, audited ad-hoc search |
| Telemetry | SIMULATED event generator (local profile) with occasional suspicious patterns and 30-day purge; 14-day seed with planted activity matching the Batch 4 story |
| Angular | Shared query editor, results view and technique picker; Detection Engineering (rules, workspace, coverage matrix) and Threat Hunting (dashboard, hunts, workspace, query console); placeholders removed; sidebar entries |
| Audit | Every rule and hunt change, every ad-hoc search and every raised alert writes an audit row in the same transaction |

### Batch 5 verification (browser)
1. Start everything as in the README; the first start applies V7–V9 and the `R__07`–`R__09` seeds. Within a minute
   the engine raises an alert from the seeded beaconing (rule *DNS lookup of a known C2 domain*).
2. Sign in as `detection@cybersoc.example` → **Detection Engineering**: six rules in every state. Open *Rundll32
   loading a DLL from a temp folder*: no deploy button, "not been tested yet". **Tests**: add a case
   (`event.type = process`, `process.name = rundll32.exe`, `process.command_line = …\Temp\a.dll`) → **Run test** →
   Passed, with a backtest → **Deploy version 1** appears.
3. **Definition → Edit as version 2**: type `host.nam = x` → the editor marks the unknown field. Fix it and save:
   "v2 not deployed" until version 2 is tested and deployed.
4. Open *LSASS memory dump* (tested draft) → **Deploy version 1** → Active. **ATT&CK coverage**: covered and planned
   cells; a cell opens the rules for that technique.
5. Sign in as `hunter@cybersoc.example` → **Threat Hunting**: dashboard tiles, SIMULATED telemetry chart, "no active
   detection" gaps. Open *Office applications spawning PowerShell* → **Run hunt** → **Raise alert** on an event → the
   alert appears under **Findings**. **Open investigation** and **Promote to rule** link to the new INV/DET records.
6. **Query console**: `event.type = authentication and auth.outcome = failure | count by source.ip` (last 30 days)
   → 203.0.113.77 on top → **Save as hunt**.
7. Sign in as `tier2@cybersoc.example`: hunts and rules are readable, no create buttons. As `tier1@…`:
   `/threat-hunting` → Access denied; neither section is in the sidebar.

### Known issues / not in scope
See [HUNTING_AND_DETECTION.md §9](HUNTING_AND_DETECTION.md#9-not-in-scope-scheduled).

## Batch 4: Phase 6 (Investigation Workspace) + Phase 7 (Threat Intelligence)

Design (data model, lifecycle, scoring, API, permission matrix, Angular structure):
[INVESTIGATIONS_AND_THREAT_INTEL.md](INVESTIGATIONS_AND_THREAT_INTEL.md).

### Delivered
| Area | What |
|---|---|
| Schema | V5: investigations and their workspace tables; V6: actors, campaigns, indicators, enrichment history, intel reports, indicator ↔ alert/investigation/report links; composite tenant FKs throughout; permissions `investigations.manage`, `intel.manage` |
| Investigation API | Search, create (optionally from alerts/incidents), lifecycle with verdict, owner, links to alerts/incidents/indicators, normalised observables, typed relationships, evidence, notes, timeline; read-only once concluded |
| Threat intel API | Indicator CRUD with refanging/normalisation and duplicate detection, analyst vs enrichment scoring (pinned analyst scores), status and TLP, **SIMULATED** enrichment providers with history, IP sightings in alerts, actors, campaigns, draft → published reports |
| Cross-links | Promote an observable to an indicator; observables show the matching indicator's verdict; alert page shows linked and IP-matching indicators |
| Audit | Every change writes an audit row in the same transaction; access-denied rows for long paths are no longer lost (fix) |
| Angular | Investigation list, create, workspace (links, observables + relationship map, evidence, notes, timeline); Threat Intelligence section (indicators, actors, campaigns, reports); placeholders removed |
| UI fix | Inline "add" forms no longer show their emptied required fields in red after a successful submit (field errors appear once touched; `TOUCHED_ERROR_STATE` in each workspace module) |

### Batch 4 verification (browser)
1. Start everything as in the README; the first start applies V5, V6 and the `R__05`/`R__06` seeds.
2. Sign in as `hunter@cybersoc.example` → **Investigations** → *Beaconing from finance workstation*: links, observables
   (IOC badges on the C2 IP and domain), relationship map, evidence, notes, timeline.
3. **Observables**: add `hxxp://bad[.]example/x` as a URL: it is stored as `http://bad.example/x`. There is no
   "Promote to IOC" button for the hunter (no `intel.manage`).
4. Sign in as `intel@cybersoc.example`, open the same investigation → **Promote to IOC** on the new URL → it now
   shows an IOC badge and appears under Links → Indicators.
5. **Threat Intelligence → Indicators** → open `192.0.2.200` → **Enrich now**: two results labelled SIMULATED, the
   score and confidence are set. Open `203.0.113.45` (analyst score) → **Enrich now** keeps the pinned score.
6. **Reports**: the draft is visible to the intel analyst; sign in as `tier2@cybersoc.example`: only the published
   report is listed, and it is read-only.
7. Sign in as `tier1@cybersoc.example` → `/investigations` → Access denied; Threat Intelligence is readable.

### Known issues / not in scope
See [INVESTIGATIONS_AND_THREAT_INTEL.md §8](INVESTIGATIONS_AND_THREAT_INTEL.md#8-not-in-scope-scheduled).

## Batch 3: Phase 4 (Alert Operations) + Phase 5 (Incident Management)

Design (ER diagram, state machines, API contracts, permission matrix, Angular structure):
[ALERTS_AND_INCIDENTS.md](ALERTS_AND_INCIDENTS.md).

### Dependency between the phases
Phase 5 links alerts into incidents and escalates them, so the alert module (and its `AlertService`) came first.
The incident module changes alerts only through that service, never through the alert tables.

### Delivered
| Area | What |
|---|---|
| Schema (V4) | Alert disposition/resolution/incident link; `alert_events`; incident category/owner/resolution; `incident_tasks`, `incident_evidence`, `incident_events`, `containment_actions`; tenant-consistent composite FKs; permission `containment.approve`; existing closed rows backfilled |
| Alert API | Server-side search (reference, title, IP), multi-value filters, whitelisted sorting, paging; detail with `allowedActions`; assign/reassign/unassign, start, escalate, close with disposition, reopen, comments; history; optimistic concurrency via `version` |
| Incident API | Create (optionally from alerts), classify, owner, NIST lifecycle with guards, link/unlink alerts, tasks, evidence, notes, timeline |
| Containment | Request → approve/reject (four-eyes, different person with `containment.approve`) → execute (**SIMULATED**) / cancel; pending actions block closing |
| Audit | Every alert and incident mutation writes an audit row in the same transaction as the change |
| Assignee directory | `GET /users/assignees?capability=ALERTS|INCIDENTS`: active users of the tenant holding the permission |
| Angular alerts | Mock queue removed. URL-driven server-side queue (filters, sort, paging, selection → "Create incident"), alert detail with permission-aware actions and history |
| Angular incidents | List with SLA indicator, create form (prefilled alerts), workspace with lifecycle, classification, owner and tabs: alerts, tasks, evidence, containment, timeline |

### Batch 3 verification (browser)
1. Set up local secrets and start everything as in the README. The first start applies V4 and the `R__04` seed to your database.
2. Sign in as `tier1@cybersoc.example` → **Alert Operations**: real alerts, open statuses by default. Change filters: the URL changes; reload keeps them.
3. Open a NEW alert → **Start triage** (assigned to you, history shows it) → choose a disposition → **Close alert** → **Reopen** is offered.
4. Sign out; sign in as `tier2@cybersoc.example`. Tick two alerts → **Create incident (2)** → fill title, severity, category → **Open incident**.
5. In the workspace: **Move to Investigating** → Confirm. **Tasks**: add a task. **Containment**: request *Isolate host*: it shows **Pending approval** and the SIMULATED banner; there is no Approve button for Tier 2.
6. Sign in as `manager@cybersoc.example`, open the incident → **Containment** → **Approve** (the button is disabled on your own requests).
7. As Tier 2 again: **Execute** → result text starts with "SIMULATED". **Timeline** lists request, approval and execution.
8. Try closing the incident from *In review* while a task is open → "Cannot close: 1 open task(s)…".
9. Sign in as `detection@cybersoc.example` → `/incidents` → Access denied.
10. Resize to 390 px: filters stack; the table scrolls inside its card.

### Known issues / not in scope
| Item | Plan |
|---|---|
| Containment execution is SIMULATED (no EDR/firewall/IdP connector) | Phase 11 (Integrations) |
| Evidence stores references and indicators, not binary file uploads | Open (needs object storage) |
| No bulk actions on the alert queue (bulk assign/close) | Later iteration of Phase 4 if needed |
| Alert/incident lists use `ILIKE` search (fine at demo scale); full-text/trigram indexes not added yet | Trigram indexes added in Batch 8 |
| Commit `06cc80c` (Batch 2) seeds demo users with the literal password `${demo_password}` on a **new** database: Flyway does not substitute placeholders inside PostgreSQL dollar quotes. Fixed in Batch 3 (`R__02` uses a plain literal) and guarded by `AuthenticationIT` | Fixed; existing databases were never affected |

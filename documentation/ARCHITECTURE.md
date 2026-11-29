# CyberSOC Enterprise: Architecture

> Status: final (Batch 9). Diagrams: [§1](#1-system-overview) and [ERD.md](ERD.md).

## 1. System overview

**Containers and data flow**
```mermaid
flowchart LR
    user["Analyst browser<br/>Angular 14 SPA"] -->|"HTTPS"| web["Nginx: cybersoc-web<br/>static files, CSP, /api proxy"]
    web -->|"/api/v1 JSON + JWT"| api["cybersoc-api<br/>Spring Boot 4.1, Java 21<br/>modular monolith, 1..N replicas"]
    push["Push connector (simulated)"] -->|"X-Ingest-Token"| web
    api -->|"JDBC"| db[("PostgreSQL 16<br/>Flyway V1-V18, 76 tables")]
    subgraph inside["Inside the API"]
        jobs["Background jobs under leases:<br/>detection, playbooks, reports, exposure, health"]
        sim["SIMULATED connectors, scanners, enrichment"]
    end
    api --- inside
    prom["Prometheus (optional)"] -.->|"8081, internal only"| api
```
In development the Angular CLI proxy takes Nginx's place. On Kubernetes (manifests only, never deployed) the ingress
routes `/api` directly to the API.

**Backend modules**
```mermaid
flowchart TB
    subgraph ops["Operations"]
        alert --> incident
        alert --> investigation
        incident --> investigation
    end
    subgraph intelgrp["Intelligence"]
        intel
        telemetry --> detection
        telemetry --> hunting
        attack --> detection
    end
    subgraph auto["Automation"]
        integration --> telemetry
        playbook
    end
    subgraph posture["Posture"]
        asset -->|"AssetChangedEvent"| exposure
    end
    subgraph plat["Platform"]
        auth
        user
        accesscontrol
        admin
        tenant
        report
        dashboard
        audit
    end
    detection -->|"raises"| alert
    hunting -->|"raises"| alert
    integration -->|"ingests"| alert
    alert -->|"AlertRaisedEvent"| playbook
    alert -->|"AlertRaisedEvent"| asset
    plat -.->|"security and common used by all"| ops
```

**A request, and how access is revoked**
```mermaid
sequenceDiagram
    participant B as Browser
    participant A as API
    participant D as PostgreSQL
    B->>A: GET /alerts, Bearer JWT (tid, perms, sv)
    A->>A: verify signature, issuer, expiry
    A->>D: SessionGuard: security_version, user and tenant status (cached 5 s)
    alt sv current, user and tenant active
        A->>A: PreAuthorize alerts.read
        A->>D: SELECT ... WHERE tenant_id = tid
        A-->>B: 200
    else role changed, disabled, signed out, suspended
        A-->>B: 401
        B->>A: POST /auth/refresh (HttpOnly cookie + CSRF)
        A-->>B: new token with current permissions, or 401 and sign-in
    end
```

**Why a modular monolith?** One deployable unit is easier to build, test, secure and operate
for a small team. Each business domain (alert, incident, ...) is its own package with its own
controller/service/repository/DTOs. Modules call each other's services or react to domain events. The boundaries are
a convention, not enforced by the build, and have known exceptions: `auth` and `admin` share the `user` and refresh
session repositories, most modules use the `AuditLog.Outcome` enum, and SQL read models (dashboard, reports, asset
relations) join other modules' tables. Extracting a domain would start by removing those.

## 2. Repository layout

A single Git repository (monorepo) rooted at `enterprise-platform/`, remote `github.com/rushi310/SOC`.

```
enterprise-platform/          ← Git root
├── cybersoc/
│   ├── cybersoc-angular/     Angular 14 SPA
│   └── cybersoc-api/         Spring Boot API
├── infrastructure/
│   ├── docker/               docker-compose.yml (local PostgreSQL), docker-compose.prod.yml
│   ├── kubernetes/           kustomize base and overlays (validated, not applied)
│   └── terraform/            AWS foundation (validated, not applied)
├── performance/k6/           load smoke test
├── .github/workflows/        CI, security, deploy (not run yet)
├── documentation/            this folder
├── .gitattributes            LF for mvnw, *.sh, Dockerfile, YAML
├── .gitignore                root rules; excludes /peoplecore/ (separate repository)
└── README.md                 how to run and test everything
```

**History:** the repository originally lived in `cybersoc/cybersoc-angular/`. Commit `e281848` moved the
Git root up and re-prefixed every path (138 pure renames, no content changes), so
`git log --follow <path>` still shows the earlier commits. A full backup (git bundle + tar) was taken first.

## 3. Frontend (cybersoc-angular)

| Layer | Responsibility | Rule |
|---|---|---|
| `core/` | Singletons: HttpClient, interceptors, auth (Phase 2), guards | Imported **only** by AppModule (enforced in the constructor) |
| `shared/` | Reusable components, pipes, directives (`SharedModule`); `ShellUiModule` is its Material-free part | Imported by feature modules; the shell imports only `ShellUiModule` |
| `layout/` | Shell: sidebar, topbar, main layout | Hosts `<router-outlet>` for features |
| `features/*` | One lazy-loaded NgModule per domain (15) | Features do not import each other (one exception: `playbooks` reuses the `integrations` API models) |

**HTTP flow**
`Component → FeatureService (typed) → HttpClient → XSRF → HttpErrorInterceptor → AuthInterceptor → API`

- `AuthInterceptor` adds `Authorization: Bearer` to `/api/v1/**` only (never other origins, never `/auth/*`), and on a
  401 refreshes once and retries. If the refresh fails it ends the session and redirects to `/login?reason=expired`.
- `HttpErrorInterceptor` converts every remaining failure into a typed `ApiError { status, code, message, fieldErrors, traceId }`.
  Components show messages; they never parse raw HTTP errors.
- Angular's built-in XSRF interceptor copies the `XSRF-TOKEN` cookie into `X-XSRF-TOKEN` on POSTs (needed by refresh/logout).

**Session:** `AuthService` keeps the access token in memory; `APP_INITIALIZER` restores the session from the
HttpOnly refresh cookie before the first navigation. Full design: [SECURITY.md](SECURITY.md).

**Routing:** `/login` (lazy `AuthModule`) is public. Everything else sits under `MainLayoutComponent` with
`AuthGuard`; each feature route declares `data.permissions` (checked by `PermissionGuard`) and `data.breadcrumb`.

**Data-driven widgets:** each widget derives `state$: Observable<LoadState<T>>` (`loading | ready | error`) from
`DashboardService.refresh$` with `switchMap`, rendered via `async` pipe and `OnPush`: no manual subscriptions,
no leaks, and the Refresh button reloads everything.

**Theming:** design tokens live as CSS custom properties in `src/styles.scss` (`--cs-bg`, `--cs-surface`,
`--cs-accent`, severity colours). Angular Material uses a custom dark theme built from the same palette.
There is no CSS framework besides Angular Material: Bootstrap was removed, and the few global base rules
the UI relied on (border-box sizing, heading/paragraph margins, form-control fonts) are declared
explicitly in the "Base" section of `styles.scss`.

## 4. Backend (cybersoc-api)

```
com.cybersoc
├── CybersocApiApplication
├── config/            OpenAPI (bearer scheme), Clock + scheduling, RequiredConfigurationCheck (fail-fast secrets)
├── security/          SecurityConfig (filter chain, CSRF, CORS), JwtConfig, SecurityProperties,
│                      CurrentUser(Provider), Permissions, SessionGuard (token revocation), RateLimiter + stores,
│                      LoginRateLimiter, 401/403 Problem handlers
├── common/
│   ├── api/           PageResponse
│   ├── exception/     BusinessException, ResourceNotFoundException, ProblemDetailFactory, GlobalExceptionHandler
│   ├── web/           CorrelationIdFilter, RequestSizeLimitFilter
│   ├── scheduling/    JobLocks (cluster-wide job leases)
│   └── system/        SystemInfoController (GET /api/v1/system/info)
├── auth/              AuthController, AuthService, TokenService, RefreshSession(+Repository), RefreshCookies, dto/
├── user/              User entity, UserRepository, UserDirectoryService + AssigneeController (eligible assignees)
├── accesscontrol/     Role, Permission entities
├── audit/             AuditLog, AuditService, AuditLogController
├── alert/             Alert (state machine), AlertEvent, AlertService, AlertQueryRepository (search read model), AlertController
├── incident/          Incident, IncidentTask, IncidentEvidence, IncidentEvent, ContainmentAction, IncidentService,
│                      ContainmentService, IncidentJournal (timeline + audit), IncidentQueryRepository, IncidentController
├── dashboard/         DashboardController, DashboardService, DashboardQueryRepository (SQL read model), DTOs
├── investigation/, intel/                  Batch 4 (see INVESTIGATIONS_AND_THREAT_INTEL.md)
├── telemetry/, attack/, detection/, hunting/   Batch 5 (see HUNTING_AND_DETECTION.md)
├── integration/       Integration, IntegrationService, IngestionService, SecretCipher, IntegrationController,
│   │                  IngestController (X-Ingest-Token), health scheduler
│   ├── connector/     Connector SPI, ConnectorCatalog, SimulatedConnector(s) (SIMULATED only)
│   └── simulator/     SimulatedConnectorRuntime (local and demo profiles; feeds the ingestion pipeline)
├── playbook/          Playbook, PlaybookRun, PlaybookRunStep, PlaybookDefinition (validation, templates),
│                      PlaybookExecutor (steps, approvals, retries), PlaybookService, PlaybookTriggers, PlaybookController
├── asset/             Asset, AssetService (inventory, links, history), AssetAlertLinker (after commit), AssetDiscoveryService,
│                      DiscoverySimulator (SIMULATED), AssetQueryRepository, AssetController        ── Batch 7
├── exposure/          Exposure (workflow), Vulnerability, ExposureService (scans, rescoring), RiskScoring, SimulatedScanner,
│                      ExposureMaintenance, ExposureQueryRepository, ExposureController
├── report/            ReportType (catalogue), ReportEngine (SQL read model), ReportService (runs, schedules, exports,
│                      dashboards), ReportSchedule, CsvExport, ReportRepository, ReportController (+ scheduler)
├── tenant/            TenantDirectory (tenant state for other modules)
└── admin/             AdminUserService, AdminRoleService, TenantAdminService (organisation, platform, system), GrantRules,
                       AdminRepository, AdminController, PlatformBootstrap (first owner in prod); auth/PasswordService + PasswordPolicy (one-time links)
                       See ASSETS_REPORTS_AND_ADMINISTRATION.md
```

Modules depend on `common` and `security`, and talk to each other mainly through services (for example `auth` calls
`AuditService`) and events (`AssetChangedEvent`, `AlertRaisedEvent`). Exceptions: see the note on boundaries in §1.

**Read vs write models:** write paths (users, sessions, audit) use JPA entities. The dashboard is a read model:
aggregate SQL (`FILTER`, `generate_series` zero-filling) through `NamedParameterJdbcTemplate` with bound parameters,
returning DTO records directly.

### API conventions
- Base path `/api/v1/`. Plural nouns (`/alerts`, `/incidents`). Actions as sub-resources (`POST /alerts/{id}/escalate`).
- Success: the DTO directly. Lists: `PageResponse { content, page, size, totalElements, totalPages }`.
- Errors: **RFC 7807 Problem Details** (`application/problem+json`) plus `code`, `traceId` and `errors[]`.

```json
{
  "type": "about:blank", "title": "Bad Request", "status": 400,
  "detail": "One or more fields are invalid.",
  "code": "VALIDATION_FAILED", "traceId": "3f9c…",
  "errors": [{ "field": "severity", "message": "must not be null" }]
}
```

- 500 responses never include exception messages or stack traces. The `traceId` links the response to the server log line.

### Configuration and secrets
| Profile | Activated by | DB credentials | Seed data | Swagger |
|---|---|---|---|---|
| `local` | default | no defaults: git-ignored `infrastructure/docker/.env` (imported) or env vars; `JWT_SECRET` env var; non-Secure cookie (http) | yes (`db/seed`) + simulator | on |
| `test` | `@ActiveProfiles("test")` | Testcontainers; test JWT secret; Secure cookie asserted | yes, simulator off | on |
| `prod` | `SPRING_PROFILES_ACTIVE=prod` | **env vars only** (`DB_*`, `JWT_SECRET`), no defaults (fails fast) | no | off |
| `prod,demo` | `SPRING_PROFILES_ACTIVE=prod,demo` | as prod, plus `DEMO_USER_PASSWORD` | yes + simulators (synthetic data only) | off |

### Database
- Flyway owns the schema (`db/migration/V{n}__*.sql`); Hibernate runs with `ddl-auto=validate`.
- Synthetic demo data lives in `db/seed/R__*.sql` (repeatable, idempotent) and is applied only in `local`, `test` and `prod,demo`.
- Multi-tenancy: shared schema with a `tenant_id` column on every business table (see `V1__create_tenants.sql`).
  From Phase 2 the tenant comes from the authenticated JWT, never from a request parameter.

## 5. Observability (foundation)
- Every request gets an `X-Request-Id` (`CorrelationIdFilter`), which is logged as `[traceId]` and returned in error bodies.
- Probes: `/livez` and `/readyz` on the main port. Actuator (`/actuator/health`, `/info`, `/prometheus`) is on port 8081 in `prod`;
  in `local` it shares the main port and Prometheus needs a token.
- `prod` logs JSON (ECS). A ServiceMonitor and alert rules exist for Kubernetes (never deployed).

## 6. Key decisions log
| # | Decision | Reason |
|---|---|---|
| ADR-1 | Modular monolith | Lower operational cost; clean module boundaries keep extraction possible |
| ADR-2 | RFC 7807 errors | Industry standard, native in Spring 6, one predictable error shape |
| ADR-3 | Flyway, not Hibernate DDL | Reviewable, versioned, repeatable schema changes |
| ADR-4 | Seeds separated from migrations | Demo data must never reach production |
| ADR-5 | Shared-schema multi-tenancy (`tenant_id`) | Simplest isolation model that scales to many tenants; enforced in the service layer |
| ADR-6 | Dev proxy instead of CORS in development | Same-origin in dev and prod (Nginx); CORS stays strict |
| ADR-7 | No Lombok | Java 21 records cover DTOs; fewer build-time surprises for a learning project |
| ADR-8 | Monorepo at `enterprise-platform/` | Frontend, API, infra and docs change together (e.g. an API contract plus its Angular model) in one commit/PR; one CI pipeline |
| ADR-9 | Remove Bootstrap 4 | No template used it; its global Reboot conflicted with Material; prod CSS went 226 kB → 84 kB |
| ADR-10 | `.gitattributes` forces LF for `mvnw`, `*.sh`, YAML | Developers use `core.autocrlf=true` on Windows; CRLF scripts fail inside Linux containers/CI |
| ADR-11 | Spring Security OAuth2 resource server for JWT validation (HS256) | Battle-tested validation instead of a hand-written filter; HS256 fits one issuer/verifier. Since 19.7 RS256 is accepted (not issued) for later services that verify with a public key ([JWT_KEYS.md](JWT_KEYS.md)) |
| ADR-12 | Access token in memory + rotating refresh token in HttpOnly cookie | XSS cannot read a long-lived credential; reload restores the session silently; rotation + reuse detection limits a stolen refresh token |
| ADR-13 | CSRF enforced only on cookie-authenticated endpoints | Bearer-header endpoints are not CSRF-able; keeps the API simple for non-browser clients |
| ADR-14 | Permissions embedded in the JWT | No DB lookup per request; trade-off: role changes apply within 15 min |
| ADR-15 | Dashboard as an SQL read model | Aggregations are clearer and faster in SQL than in JPA; still tenant-scoped and parameterised |
| ADR-16 | Live feed by polling with a `since` cursor (10 s), not SSE/WebSocket | `EventSource` cannot send the Authorization header; tokens in URLs leak into logs; polling is enough at SOC dashboard cadence |
| ADR-17 | Core alert/incident/asset/integration tables created in Phase 3 | The dashboard needs them; later phases extend them by migration instead of throwaway mock tables |
| ADR-19 | Lists (alert queue, incidents) as SQL read models; changes through small JPA write models | One query with joined names, whitelisted ORDER BY, no N+1; entities map only the columns operations change |
| ADR-20 | Client-supplied `version` on every state change | Two analysts acting on one alert get a 409 instead of silently overwriting each other |
| ADR-21 | Composite tenant foreign keys on V4 tables | The database itself refuses cross-tenant links, behind the service checks |
| ADR-22 | Separate `containment.approve` permission and four-eyes CHECK | Destructive actions need a second person; enforced in code and data |
| ADR-23 | List filters live in the URL | Shareable, reload-safe views; the route drives requests and `switchMap` cancels stale ones |
| ADR-24 | One shared `ObservableNormalizer` for observables and indicators | Defanged, mixed-case or differently written values are stored once and match each other across modules |
| ADR-25 | Enrichment behind an `EnrichmentProvider` interface, simulated providers only | Scoring, history and UI are real today; authorised feeds plug in later without touching callers |
| ADR-26 | Analyst scores are pinned; enrichment never overwrites them | A human assessment outranks automated feeds until the analyst releases it |
| ADR-27 | Investigations depend on the intel module, never the reverse | No cycle: investigations call `IndicatorService` to link/promote; intel only reads the link table for display |
| ADR-28 | A small whitelisted query language instead of raw SQL or an external engine | Hunters and rules get expressive filters; users can never shape the SQL; one parser serves hunts, rules, validation and test cases |
| ADR-29 | Rule definitions are immutable versions; deploy is gated on a passing test of that version | Every alert traces to the exact logic that raised it; rollback is "restore as a new version"; untested logic never goes live |
| ADR-30 | The detection engine creates alerts only through `AlertService.raise` | One write path for alerts (and their audit rows), whatever produces them |
| ADR-31 | Hunting depends on detection, investigations and alerts; nothing depends on hunting | No cycles; a hunt's query becomes a rule without translation because both use the same language |
| ADR-32 | One connector SPI with a server-side catalog; only simulated connectors, enforced by the catalog, a DB CHECK and test-host-only URLs | Configuration can never reach a real system without an explicit, reviewed change |
| ADR-33 | Connector secrets encrypted at the application layer (AES-GCM, id-bound) and write-only; ingest tokens hashed | A database dump exposes no usable secret; a token is useless after rotation |
| ADR-34 | The simulators are replaced by a connector runtime that pushes through the real ingestion pipeline | The demo exercises the same mapping, validation, counters and alert path as production pushes |
| ADR-35 | Playbook triggers listen to `AlertRaisedEvent` after commit; runs snapshot their steps; every attempt is stored | Alerts never depend on automation; history shows exactly what ran, with every retry |
| ADR-36 | Assets publish `AssetChangedEvent`; the exposure module rescores in the same transaction | Risk always follows the inputs it depends on, and assets never depend on exposure (no cycle) |
| ADR-37 | Risk scores are stored, explained and written with SQL | Sortable inventory and queues; every score shows its factors; background rescoring never turns an analyst's save into a version conflict |
| ADR-38 | Discovery and scans are deterministic simulations behind real contracts (CHECK `simulated`, private ranges only) | Repeatable demos and tests; real scanners can replace the simulators without touching callers |
| ADR-39 | Reports are immutable snapshots from a server-side catalogue gated by each type's data permission; scheduled runs check the owner's roles in the database | Reports never widen access; history and exports stay reproducible |
| ADR-40 | Password links instead of e-mail: hashed, single-use, expiring tokens carried in the URL fragment | Activation and resets work without an e-mail provider, and the token never reaches logs or Referer headers |
| ADR-41 | Administrators can only grant and manage what they hold; platform administration only from the operator tenant | Administration cannot be used for privilege escalation or cross-tenant access |
| ADR-42 | Access tokens carry `users.security_version`; every request checks it, the user's status and the tenant's status (5 s per-user cache, evicted on commit) | Revocation (roles, disable, password, sign-out, suspension) takes effect on the next request without giving up permission claims in the token |
| ADR-43 | Multi-instance coordination in PostgreSQL: job leases (`scheduler_locks`), shared rate-limit windows (UNLOGGED `rate_limit_buckets`) | Replicas need no Redis or ShedLock dependency; the database is already required; rows keep `SKIP LOCKED` for overlap safety |
| ADR-44 | The shell (layout, top bar, access-denied page) uses no Angular Material; Material loads with lazy features | Initial bundle 729 kB → 482 kB; the budget error is now 550 kB so regressions fail the build |
| ADR-45 | Containers: non-root, read-only root FS, health checks; Nginx replaces `X-Forwarded-For` and forwards the public host and port; the API trusts forwarded headers only from private proxies | Clients cannot choose their IP; Spring's CORS origin check works behind the proxy |
| ADR-46 | Kustomize base + overlays, External Secrets, NetworkPolicy default deny, images deployed by digest; Terraform modules for VPC, EKS, RDS, secrets and the GitHub OIDC role | Reviewable, environment-specific deployment without a secret in Git or long-lived cloud keys |
| ADR-47 | `prod,demo` profile for deployed demo environments | Production hardening with synthetic data and simulated connectors; `prod` alone has no seed and bootstraps its first owner |
| ADR-18 | Dev proxy keeps the browser `Host` (`changeOrigin: false`) | With `changeOrigin: true`, Spring saw same-origin POSTs as cross-origin and rejected them (403); mirrors how Nginx forwards `Host` |

# CyberSOC Enterprise: Testing

## Commands
```bash
# Frontend: Jasmine + Karma in headless Chrome
cd cybersoc/cybersoc-angular && npx ng test --watch=false --browsers=ChromeHeadless

# Backend: unit + MockMvc slice tests (no Docker needed)
cd cybersoc/cybersoc-api && ./mvnw test

# Backend: everything incl. Testcontainers integration tests (Docker must be running)
cd cybersoc/cybersoc-api && ./mvnw verify
```

## Current suite (Batch 4)
| Layer | Count | Notes |
|---|---|---|
| Angular specs | 153 | auth service (single-flight refresh, session restore, logout), auth interceptor (bearer scope, refresh+retry, no loops), guards, permission directive, login form (validation, open-redirect protection, error states), layout (drawer, breadcrumb, role-filtered nav), dashboard service and every widget (data mapping, loading/error/empty, polling cursor, no leaked timers); alert/incident API contracts, URL-driven queue state, permission-aware actions, version conflicts, close/approval guards, quiet reloads, per-user assignee cache; investigation and intel API contracts, query parsing, conclude guards, relationship map layout, reference/value linking, promote rules, simulated-enrichment labelling, pinned scores, report publish/read-only rules, alert intel card |
| Backend unit / slice (`*Test`) | 138 | AuthService rules with a fixed clock (lockout, rotation, grace window, reuse), domain rules, rate limiter, config validation, dashboard maths, error contract (`GlobalExceptionHandlerTest`), alert and incident state machines, containment four-eyes, sort whitelist; observable normalisation (refang, IPv6, IDN, URLs, hashes), investigation lifecycle, indicator scoring, pinned scores, report publishing, deterministic simulated providers |
| Backend integration (`*IT`) | 118 | Real PostgreSQL 16 via Testcontainers: migrations and constraints, login/refresh/logout over HTTP with cookies and CSRF, token tampering/expiry/foreign issuer, RBAC matrix for every role, audit rows, tenant isolation, dashboard aggregates on a hand-built data set, alert queue (filters, sort, paging, search escaping) and triage with history/audit, incident lifecycle, linking, tasks, evidence, containment approvals, RBAC per role, cross-tenant 404s, seeded demo login; investigations (lifecycle, links, observables, relationships, RBAC, isolation, DB constraints), threat intel (normalisation, duplicates, enrichment, scoring, sightings, actors, campaigns, reports, promotion, RBAC, isolation, DB constraints, audit of long denied paths) |

## Conventions
- **Integration tests own their data.** `AbstractIntegrationTest.newTenant()` / `newUser()` create isolated fixtures,
  so tests never depend on seed data or on each other, and lockout tests cannot lock another test's user.
  One deliberate exception: `AuthenticationIT.seededDemoUsersSignInWithTheConfiguredDemoPassword` checks the seed
  itself, with a demo password generated per run (`AbstractIntegrationTest.DEMO_PASSWORD`).
- **One container, one context.** All `*IT` classes share a singleton PostgreSQL container and Spring's cached context.
- **Time is injected.** Services take a `java.time.Clock`; unit tests pin it instead of sleeping.
- **Unique client IPs per login** in ITs so the per-IP rate limiter never couples tests.
- **No empty "should create" tests.** Every spec asserts behaviour.
- **No fixed credentials.** Fixture passwords and the demo-seed password are generated per run; the only key is
  the dedicated test JWT key in `src/test/resources/application-test.yml`, which is never packaged.

## Manual end-to-end check
`documentation/DEVELOPMENT_PHASES.md` → "Batch 2 verification" lists the browser steps.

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

## Current suite (Phase 19)
| Layer | Count | Notes |
|---|---|---|
| Angular specs | 228 | auth service (single-flight refresh, session restore, logout), auth interceptor (bearer scope, refresh+retry, no loops), guards, permission directive, login form (validation, open-redirect protection, error states), layout (drawer, breadcrumb, role-filtered nav), dashboard service and every widget (data mapping, loading/error/empty, polling cursor, no leaked timers); alert/incident API contracts, URL-driven queue state, permission-aware actions, version conflicts, close/approval guards, quiet reloads, per-user assignee cache; investigation and intel API contracts, query parsing, conclude guards, relationship map layout, reference/value linking, promote rules, simulated-enrichment labelling, pinned scores, report publish/read-only rules, alert intel card; query editor (server validation, marked error position), telemetry results, technique labels, rule/hunt API contracts, lifecycle buttons from `allowedActions`, deploy gate message, new-version form submit, test-case line parsing, coverage cells, hunt actions per capability, conclude guard, raise alert from an event, dashboard tiles and gaps; connector forms (test-host URLs, write-only secrets), integration create/detail, playbook editor (action parameters, ordering), run form inputs, run approvals, retry, attempt history, self-refresh; inventory query in the URL, tag parsing, risk bands, asset form (create and versioned edit), detail (relations, suggestions, risk only with exposures.read), discovery review, Affected assets card (hidden without assets.read); exposure queue defaults, acceptance limits, workflow buttons from `allowedActions`, version on every change; report schedules, blob exports, widget views, report editor, denied dashboard widgets, dashboard editor; password links in the fragment, audit filters, invitation link shown once, role changes, privileged users read-only, custom roles from held permissions, admin landing tab; organisation in the top bar and sidebar; profile menu without Material (Escape, click outside) |
| Backend unit / slice (`*Test`) | 278 | **Token keys** (`RsaVerificationKeysTest`, `AccessTokenDecoderTest`: private, weak and duplicate keys, revocation, rotation, algorithm confusion, keys inside tokens, claims), AuthService rules with a fixed clock (lockout, rotation, grace window, reuse), domain rules, rate limiter, config validation, dashboard maths, error contract (`GlobalExceptionHandlerTest`), alert and incident state machines, containment four-eyes, sort whitelist; observable normalisation (refang, IPv6, IDN, URLs, hashes), investigation lifecycle, indicator scoring, pinned scores, report publishing, deterministic simulated providers; query language (precedence, typed values, 16 error cases with positions, size limits, injection attempts, compiled SQL, in-memory matching), rule lifecycle and test gate, hunt lifecycle; connector catalog, mapping and validation, failure modes, deterministic lookups, settings validation, secret encryption and binding; playbook validation, templates, trigger conditions; discovery scopes (private only, /16–/30) and determinism, risk formula and factors, SLA dates, CVSS bands, simulated scanner, exposure workflow and acceptance limits, report schedules, CSV quoting and formula neutralisation, privilege rules, password policy, custom role codes; BCrypt 72-byte password limit, JWT key rotation (previous key accepted, claim failures final); **module boundary and table ownership ratchets** (`architecture`) |
| Backend integration (`*IT`) | 298 | **RS256** (`Rs256AuthenticationIT`: every endpoint refuses forged and revoked tokens and treats RS256 like HS256, sessions, tenants, refresh, JWKS, no tokens in logs). Real PostgreSQL 16 via Testcontainers: migrations and constraints, login/refresh/logout over HTTP with cookies and CSRF, token tampering/expiry/foreign issuer, RBAC matrix for every role, audit rows, tenant isolation, dashboard aggregates on a hand-built data set, alert queue (filters, sort, paging, search escaping) and triage with history/audit, incident lifecycle, linking, tasks, evidence, containment approvals, RBAC per role, cross-tenant 404s, seeded demo login; investigations (lifecycle, links, observables, relationships, RBAC, isolation, DB constraints), threat intel (normalisation, duplicates, enrichment, scoring, sightings, actors, campaigns, reports, promotion, RBAC, isolation, DB constraints, audit of long denied paths); telemetry (tenant scoping, audit, aggregation, ranges, **SQL and in-memory matching agree**, simulated-only constraint), detection (deploy gate, versions, restore, immutability trigger, engine alerts and suppression, engine tenant isolation, coverage, RBAC), hunting (run snapshots surviving purge, raise/link alerts, open investigation, promote to rule, conclude/reopen, RBAC, isolation, dashboard); integrations (write-only encrypted secrets never audited, real endpoints refused, simulated-only constraint, health history, scheduled checks do not bump versions, ingestion with rejections and counters, token auth, actions with retries audited, RBAC, isolation); playbooks (validation, four-eyes approval, reject, retries with backoff and history, exhausted retries, manual retry, continue on failure, cancel, alert triggers with hourly limit, RBAC, isolation); assets (normalisation, versions, history, audit, filters, facets, links and suggestions, automatic links from raised alerts, discovery and review, simulated-only and cross-tenant constraints, RBAC), exposures (catalogue, scoring and rescoring, workflow, acceptance expiry, deterministic scans that respect remediation, SQL and Java scanner agree, isolation), reports (snapshots, CSV/JSON exports, per-type access, private reports, scheduled runs failing closed, dashboards with denied widgets, isolation), administration (invitation and one-time links, privilege escalation refused, self-lockout and last owner, disabling signs out, custom roles and the cross-tenant trigger, password policy, operator-only tenants and suspension, system status, audit search and export), cross-feature tenant isolation over 16 endpoints; **security sweep over every mapped endpoint** (401 without a token outside the public list, 403 for a user without permissions on every GET), immediate revocation after role change, disable, sign-out everywhere, logout, password change and suspension, another replica noticing within its cache TTL, forged tokens (no `sv`, foreign tenant, `alg: none`, bad signature), security headers and HSTS, 413 for oversized bodies, probes public and metrics not, ingest rate limit, append-only audit trigger, shared rate-limit counters and job leases between two simulated replicas, a misconfigured lease still runs, the real exposure-maintenance job completes; **API contract** recorded on Spring Boot 3.5.16 (255 operations, response shapes of 106 GET endpoints, 61 recorded lines of request, error, cookie and header behaviour; accept an intended change with `-DargLine=-Dcontract.update=true`); **outbox** (rollback, duplicates, retries, dead letters, crashes, concurrency, purge, redelivery, deferral); **playbook safety** (every playbook test in both execution modes, races, suspended tenants, unknown outcomes, crash points, late answers, independent decisions, emergency stop, bounded retries, connection pool, ledger constraints); **external calls** (health checks and enrichment outside transactions, hanging and failing targets, edits meanwhile, suspension, audit reading) |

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

## End-to-end, performance and security tests (Batch 8)
| Suite | Where | What | Result (local, Batch 8) |
|---|---|---|---|
| Browser E2E | `cybersoc/cybersoc-angular/e2e/run.mjs` (zero-dependency, Chrome over the DevTools protocol) | 28 checks against the production-like container stack: edge headers and CSP, blocked internals, forged token, generic sign-in error, dashboard, queue, Material in lazy features, assets/exposure/reports/incidents, least privilege, **immediate revocation in an open browser**, mobile layout, no CSP violations or console errors | 28/28, three consecutive runs (2026-11-29) |
| Performance | `performance/k6/api-smoke.js` (k6 in Docker) | 20 virtual users for ~1 min on the six busiest read paths; thresholds p95 < 800 ms, errors < 1 % | 5,653 requests, 0 failed, p95 33 ms (2026-11-29, laptop, synthetic data; not a capacity test) |
| Performance (19.6) | `api-smoke.js`, isolated mode | as above | 5,689 requests, 0 failed, p95 19 ms |
| | `api-smoke.js` while the only API instance is killed and restarted | Not a threshold test | 5,635 requests, 1,008 (17.9 %) failed; API answered again after 11.5 s; run misses the error threshold, as expected with one instance |
| | `performance/k6/playbooks.js`, isolated | 10 virtual users for 40 s; each run has three simulated actions | 6,900 runs (170/s), 0 failed, start p95 68 ms; 20,700 of 20,700 actions confirmed and audited |
| | `performance/k6/playbooks.js`, legacy | as above | 15,146 runs (375/s), 0 failed, start p95 33 ms. Isolated costs about half the throughput: several short transactions per action |
| Security sweep | `EndpointSecurityIT` | every mapped `/api` route | 0 unprotected |
| Static / dependency / secrets / DAST | `.github/workflows/security.yml` | CodeQL, Gitleaks, Trivy (deps, images, IaC), dependency review, OWASP ZAP baseline | **The workflow has never run.** Run locally instead: see [Scans run locally](#scans-run-locally-batch-9). CodeQL, dependency review and ZAP have not been run anywhere |

```bash
# Production-like stack with synthetic data (throwaway credentials in a git-ignored env file)
cd infrastructure/docker && cp .env.prod.example .env.prod   # SPRING_PROFILES_ACTIVE=prod,demo, DEMO_USER_PASSWORD=…, COOKIE_SECURE=false
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build --wait
cd ../../cybersoc/cybersoc-angular && E2E_BASE_URL=http://localhost:8088 E2E_PASSWORD=<DEMO_USER_PASSWORD> npm run e2e
docker run --rm -e K6_PASSWORD=<DEMO_USER_PASSWORD> -e BASE_URL=http://host.docker.internal:8088 \
  -v "$PWD/../../performance/k6:/scripts:ro" grafana/k6:0.55.0 run /scripts/api-smoke.js
```
The sign-in rate limit (10/min per client IP) applies to test runners too: the E2E suite waits and retries on 429.

## Scans run locally (Batch 9)
Run on 2026-11-29 (Gitleaks: 2026-11-28). These are point-in-time results, **not** a passed security assessment.

| Scan | Target | Result |
|---|---|---|
| Gitleaks 8.21.2 | Git history up to Batch 8 (28 commits) and the Batch 8 working tree | No leaks found |
| `npm audit --omit=dev` | Frontend runtime dependencies | **Fails:** 4 high, 6 moderate (Angular 14) |
| Trivy, HIGH/CRITICAL with a fix | `cybersoc-web` image | **Fails:** 3 critical, 37 high (Alpine packages of the Nginx base image) |
| Trivy, OS packages only | `cybersoc-api` image | **Fails:** 7 critical, 76 high (Alpine packages of the JRE base image) |
| Trivy, Java dependencies | `cybersoc-api` image and `pom.xml` | Not possible in Batch 9. **Phase 18 (2026-11-29):** Spring Boot 3.5.16 image 7 critical / 7 high; Spring Boot 4.1.3 image **none** (HIGH/CRITICAL with a fix; image jars, not `pom.xml`) |
| Trivy, repository (offline) | `package-lock.json`, Dockerfiles, Kubernetes, Terraform | **Fails:** 15 high in Angular packages; 1 high misconfiguration (web Dockerfile has no `USER`; its base image already runs as uid 101). No findings in the Kubernetes and Terraform files analysed, no secrets |
| `terraform validate`, kubeconform, actionlint | Infrastructure code (Batch 8) | Valid (syntax and schema only) |
| CodeQL, dependency review, OWASP ZAP | | **Never run** |

The same gates are in the GitHub workflows, so the first CI run would fail until the base images and Angular are upgraded.

## Manual end-to-end check
`documentation/DEVELOPMENT_PHASES.md` → "Batch 8 verification" lists the steps.

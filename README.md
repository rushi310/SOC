# CyberSOC Enterprise: Security Operations Command Center

A multi-tenant SOC platform: alert triage, incident response, investigations, threat intelligence, hunting, detection
engineering, playbooks, asset exposure, reporting and administration.

**Angular 14** · **Spring Boot 4.1 / Java 21** modular monolith · **PostgreSQL 16** · Docker

> **Status and honesty note.** This is a portfolio project. All data is synthetic, and every connector, scanner, feed and
> containment action is **SIMULATED** (enforced by database constraints). It runs locally and as a production-like Docker
> stack. The Kubernetes manifests and Terraform code are validated but have **never been deployed**, and the GitHub
> Actions workflows have **never run**. See [Known limitations](#known-limitations).

![Command Center](documentation/screenshots/02-dashboard.png)

## Features

| Area | What it does |
|---|---|
| **Command Center** | KPIs, MTTD/MTTR, SLA, alert trends, live feed, analyst workload, integration health |
| **Alert Operations** | Server-side queue (filter, sort, page, search), assignment, status workflow, dispositions, escalation, history |
| **Incident Response** | Lifecycle, tasks, evidence references, timeline, containment with four-eyes approval (execution simulated) |
| **Investigations** | Observables, relationship map, links, notes, verdicts |
| **Threat Intelligence** | Indicators with explainable scoring, actors, campaigns, reports, simulated enrichment |
| **Threat Hunting** | Query language over synthetic telemetry, saved hunts, run snapshots, findings to alerts and rules |
| **Detection Engineering** | Immutable rule versions, test cases and backtests, deploy gate, scheduled engine, ATT&CK coverage |
| **Automation** | Playbooks with approvals, retries with backoff, alert triggers, full attempt history |
| **Integrations** | Connector framework (simulated only), encrypted secrets, health checks, token-authenticated ingestion |
| **Assets and Exposure** | Inventory, simulated discovery and scans, vulnerability workflow, explainable risk scores |
| **Reports** | Six report types, schedules, immutable snapshots, CSV/JSON export, custom dashboards |
| **Administration** | Users, invitations, custom roles, organisations, system status, searchable audit log |

<table>
<tr><td><img src="documentation/screenshots/03-alert-queue.png" alt="Alert queue"></td><td><img src="documentation/screenshots/05-incident.png" alt="Incident"></td></tr>
<tr><td><img src="documentation/screenshots/09-attack-coverage.png" alt="ATT&CK coverage"></td><td><img src="documentation/screenshots/12-asset-inventory.png" alt="Asset inventory"></td></tr>
<tr><td><img src="documentation/screenshots/14-report-dashboard.png" alt="Report dashboard"></td><td><img src="documentation/screenshots/17-system-status.png" alt="System status"></td></tr>
</table>

All 18 screenshots: [documentation/screenshots/](documentation/screenshots/) (synthetic data).

## Architecture

```mermaid
flowchart LR
    user["Browser: Angular SPA"] -->|HTTPS| web["Nginx: static files, CSP, /api proxy"]
    web -->|"JSON + JWT"| api["Spring Boot API<br/>modular monolith, 1..N replicas"]
    api -->|JDBC| db[("PostgreSQL 16")]
```

- **Security:** 15-minute JWTs with immediate revocation, rotating HttpOnly refresh cookies with reuse detection, 35
  permissions across 8 system roles plus custom roles, append-only audit log. [SECURITY.md](documentation/SECURITY.md)
- **Tenant isolation:** tenant only from the verified token, predicates in every query, composite foreign keys.
- **Multi-instance:** shared rate limits and job leases in PostgreSQL.
- **Size:** 258 API operations, 76 tables, 18 migrations, 15 lazy-loaded Angular features.

More: [ARCHITECTURE.md](documentation/ARCHITECTURE.md) · [ERD.md](documentation/ERD.md) · [API_REFERENCE.md](documentation/API_REFERENCE.md)

## Quick start

| Goal | Guide |
|---|---|
| Install the prerequisites and create local secrets | [Installation](documentation/guides/INSTALLATION.md) |
| Run and change the code (3 terminals) | [Local development](documentation/guides/LOCAL_DEVELOPMENT.md) |
| Run everything in Docker with demo data | [Docker](documentation/guides/DOCKER.md) |
| Kubernetes, AWS, CI/CD, operations | [Deployment](documentation/DEPLOYMENT.md) |

Shortest path to a demo (Docker only; details in the Docker guide):
```bash
cd infrastructure/docker
cp .env.prod.example .env.prod     # then set POSTGRES_PASSWORD, JWT_SECRET, DEMO_USER_PASSWORD,
                                   # SPRING_PROFILES_ACTIVE=prod,demo and COOKIE_SECURE=false
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build --wait
```
Open http://localhost:8088 and sign in with the `DEMO_USER_PASSWORD` you chose:

| Account | Role |
|---|---|
| `owner@cybersoc.example` | Platform Owner |
| `manager@cybersoc.example` | SOC Manager |
| `tier1@cybersoc.example` / `tier2@cybersoc.example` | Tier 1 Analyst / Tier 2 Incident Responder |
| `hunter@cybersoc.example` / `detection@cybersoc.example` | Threat Hunter / Detection Engineer |
| `intel@cybersoc.example` / `auditor@cybersoc.example` | Threat Intelligence Analyst / Read-only Auditor |
| `owner@northwind.example`, `analyst@northwind.example` | A second, separate organisation (tenant isolation) |

### Five-minute demo
1. **Manager:** Command Center, then Alert Operations. Filter by severity, open an alert, assign it, escalate it.
2. **Incident Response:** open an incident: linked alerts, tasks, evidence, containment request, Affected assets.
3. **Detection Engineering → ATT&CK coverage**, then **Automation**: a run waiting for approval.
4. **Assets:** highest risk first; open one to see why it scored that way.
5. **Revocation:** sign in as tier1 in a private window. As owner, *Administration → Users → tier1 → Sign out
   everywhere*. The next click in the private window lands on the sign-in page.
6. **Isolation:** sign in as `owner@northwind.example`: only Northwind's data exists.

## Tests

| Suite | Result (2026-11-29, local) |
|---|---|
| Backend unit / integration (Testcontainers, PostgreSQL 16) | 241 / 275 passing |
| Angular specs | 228 passing |
| Browser end-to-end against the Docker stack | 28 / 28, three consecutive runs |
| k6 smoke: 20 virtual users, laptop, synthetic data | 5,653 requests, 0 failed, p95 33 ms (not a capacity test) |
| Production bundle | 482 kB initial (120 kB compressed) |

Commands and scope: [TESTING.md](documentation/TESTING.md).

## Known limitations

- **Not deployed:** Kubernetes and AWS code is validated only; GitHub workflows have never run.
- **Angular 14 is out of support:** `npm audit` reports 4 high and 6 moderate advisories, so the CI frontend job would fail today.
- **Container base images are outdated:** Trivy reports fixable critical OS-package findings in both images. Java libraries: no HIGH/CRITICAL findings with a fix (Trivy, 2026-11-29, after the Spring Boot 4.1 upgrade). CodeQL and ZAP have not been run.
- **No MFA**, no e-mail delivery, no self-service password reset.
- **All integrations are simulated**; evidence is stored as references, not files.
- **Tenant isolation is application-level** (plus foreign keys), without row-level security.

Full list with plans: [SECURITY.md §7](documentation/SECURITY.md#7-open-items).

## Documentation

| Document | Contents |
|---|---|
| [ARCHITECTURE](documentation/ARCHITECTURE.md) · [ERD](documentation/ERD.md) · [DATABASE_SCHEMA](documentation/DATABASE_SCHEMA.md) | Design, diagrams, 47 decision records, schema |
| [SECURITY](documentation/SECURITY.md) | Threat model, RBAC, tenant isolation, review findings, limitations |
| [API_SPEC](documentation/API_SPEC.md) · [API_REFERENCE](documentation/API_REFERENCE.md) · [openapi.json](documentation/api/openapi.json) | Contracts, every endpoint with its permission |
| [TESTING](documentation/TESTING.md) · [DEPLOYMENT](documentation/DEPLOYMENT.md) · [guides](documentation/guides/) | Tests, operations, installation |
| [Alerts and incidents](documentation/ALERTS_AND_INCIDENTS.md) · [Investigations and intelligence](documentation/INVESTIGATIONS_AND_THREAT_INTEL.md) · [Hunting and detection](documentation/HUNTING_AND_DETECTION.md) · [Automation and integrations](documentation/AUTOMATION_AND_INTEGRATIONS.md) · [Assets, reports, administration](documentation/ASSETS_REPORTS_AND_ADMINISTRATION.md) | Feature designs |
| [MICROSERVICES_AUDIT](documentation/MICROSERVICES_AUDIT.md) · [OUTBOX](documentation/OUTBOX.md) · [PLAYBOOK_EXECUTION](documentation/PLAYBOOK_EXECUTION.md) · [SECURITY_MIGRATION](documentation/SECURITY_MIGRATION.md) | Microservices audit and roadmap (proposal), transactional outbox, security design (not implemented) |
| [DEVELOPMENT_PHASES](documentation/DEVELOPMENT_PHASES.md) | How it was built, batch by batch |
| [Portfolio](documentation/portfolio/) | Case study, summary, resume bullets |

## Repository layout

```
cybersoc/cybersoc-angular/   Angular SPA, Nginx config, e2e suite
cybersoc/cybersoc-api/       Spring Boot API, Flyway migrations, tests
infrastructure/              docker/, kubernetes/, terraform/
performance/k6/              load smoke test
documentation/               everything above
.github/workflows/           CI, security, deploy (not run yet)
```
`peoplecore/` sits in the same folder on disk but is a separate project with its own Git repository; it is ignored here.

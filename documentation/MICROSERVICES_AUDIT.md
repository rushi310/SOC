# CyberSOC Enterprise: Microservices Architecture Audit

> Status: Phase 17, audit only (2026-11-29, commit `48ec96c`). **Nothing described as "proposed" exists.** No source code,
> schema, container or Git history was changed.
>
> **Update (Phase 18):** approved and implemented in the monolith: Spring Boot 4.1.3, boundary tests, outbox (off by default),
> API contract tests; [security design](SECURITY_MIGRATION.md). Figures below describe commit `48ec96c`. Correction: Spring
> Cloud 2026.0.0 and Boot 4.2.0 are generally available since 2026-11-19 (the audit called 2026.0 a milestone). Spring Cloud
> 2025.1.5 declares itself compatible with Boot 4.0.x and 4.1.x; it is evaluated, not added.

## 1. Summary

| Question | Answer |
|---|---|
| What exists | A modular monolith: one Spring Boot API, one PostgreSQL schema, one Angular SPA. It works and is well tested |
| Can it be split without breaking it? | Yes, gradually, behind the same `/api/v1` URLs. Not as one step |
| Extract first | **Playbook and SOAR** ([why](#81-why-playbooks-first)) |
| Extract last | **Alert** and **Incident**: they change each other's data in one transaction |
| Main obstacles | 92 of 162 foreign keys cross a proposed boundary; cross-domain SQL joins; every command writes its audit row in the same transaction; tokens use one shared signing key |
| Must be settled first | Spring Boot 3.5 and Spring Cloud 2025.0 no longer receive open-source fixes ([§6.2](#62-version-compatibility)) |

**Honest assessment.** Nothing measured in this project (load, team size, release frequency) requires microservices today.
The benefits are independent deployment, isolation of the untrusted ingestion edge, separate database privileges, and
learning value. The costs are distributed failure modes, weaker consistency, and more infrastructure. The plan therefore has
stop points: every stage leaves a working system, and stopping after any of them is a valid outcome.

### Method and limits
| Evidence | How |
|---|---|
| Packages, imports, transactions, events | Scripted scan of 247 Java files, then reading the code at each seam |
| Tables, foreign keys, triggers, tenant columns | Read-only catalogue query on the isolated `cybersoc-prod` demo database (schema V16). `cybersoc-postgres` was not contacted |
| API | `documentation/api/openapi.json` (255 operations) |
| Versions | The Spring Boot 3.5.16 BOM in the local Maven repository; web sources in [§13](#13-sources) |

Limits: the SQL scan finds table names written in the code. Three repositories (`AssetQueryRepository`,
`InvestigationLinkRepository`, `IntelLinkRepository`) build some names dynamically, so the cross-domain access in
[§5.3](#53-cross-domain-sql) is a minimum. Memory figures marked "estimate" were not measured.

## 2. Current architecture

```mermaid
flowchart LR
    spa["Angular 14 SPA<br/>108 components, 15 features"] -->|"/api/v1 + JWT"| nginx["Nginx"]
    push["Push connector"] -->|"X-Ingest-Token"| nginx
    nginx --> api["cybersoc-api<br/>23 packages, 255 operations"]
    api --> db[("PostgreSQL 16<br/>1 schema, 71 tables")]
```

| Area | Finding |
|---|---|
| **Angular** | NgModules, 15 lazy-loaded features, 17 services, all using the relative base `/api/v1`. A gateway is invisible to it. Some features call two domains (alerts and intel; incidents and alerts) |
| **Backend** | 20 controllers, 29 services, 53 repositories (36 Spring Data, 17 SQL), 38 entities. One Maven module; nothing enforces package boundaries |
| **Writes** | JPA with optimistic locking (`@Version`), mostly inside the owning package |
| **Reads** | SQL read models that join other packages' tables freely |
| **Authentication** | 15-minute HS256 JWT carrying `tid`, `roles`, `perms`, `sv`. Rotating HttpOnly refresh cookie, CSRF token. `SessionGuard` compares `sv` with `users.security_version` on every request (5 s cache) |
| **Authorization** | `@PreAuthorize` with 35 permissions taken from the token, so no role lookup per request |
| **Tenant isolation** | Tenant only from the verified token; predicates in every query; 61 of 71 tables have `tenant_id`; most foreign keys between tenant tables include it. No row-level security |
| **Audit** | `AuditService.record` joins the caller's transaction; append-only trigger on `audit_logs` |
| **Background work** | 8 jobs under leases in `scheduler_locks` |
| **In-process events** | `AlertRaisedEvent`, `AssetChangedEvent`, `AccessDeniedEvent` |
| **Flyway** | V1–V16 in one history; 15 repeatable demo seeds (`R__01`–`R__15`) |
| **Compose** | `cybersoc` (development database) and `cybersoc-prod` (postgres, api, web). Internal backend network; only `web` publishes a port |
| **Tests** | 229 unit, 202 integration in 20 classes (Testcontainers), 228 Angular specs, 28 browser E2E checks, k6 |

### Facts that shape the design
1. `JwtConfig` already notes that HS256 suits one service and that RS256 is needed once others verify tokens.
2. `AlertRaisedEvent` carries everything its listeners need, "so listeners never need to read the alert tables". Both
   listeners (asset linking, playbook triggers) already run after commit in their own transaction.
3. That event is in memory: if the process stops between commit and handling, the asset link or playbook run is lost.
   An outbox would be an improvement even in the monolith.
4. No other package imports `playbook`, and none reads its tables.
5. The Nginx upstream is the variable `API_UPSTREAM`, so inserting (and removing) a gateway in Compose is one setting. The
   Kubernetes ingress routes `/api` directly to the API and needs its own change.

## 3. Domain boundaries

The ten requested services cover every controller, service, repository, entity and table. Domains that were not in the list
are assigned as follows:

| Existing domain | Assigned to | Reason |
|---|---|---|
| Administration, users, roles, tenants | Identity | Same tables |
| Audit log | Identity (as "Identity and audit") | Avoids an eleventh service; can be split later |
| Telemetry, query language, ATT&CK, threat hunting | Detection Engineering | Rules, backtests and hunts run the same parsed query on `telemetry_events`; splitting them needs a remote query engine |
| Command Center dashboard | Reporting | Read-only, same nature as reports |
| Scheduler leases, rate limits | Technical; copied per service or replaced | Not a business domain |

| # | Service | Controllers | Services | Repositories | Entities | Tables | Operations |
|---|---|---|---|---|---|---|---|
| 1 | Identity and audit | 5 | 8 | 5 | 5 | 9 | 37 |
| 2 | Alert | 1 | 1 | 3 | 2 | 2 | 9 |
| 3 | Incident | 1 | 2 | 6 | 5 | 5 | 22 |
| 4 | Threat Intelligence | 1 | 3 | 7 | 5 | 7 | 32 |
| 5 | Detection Engineering | 4 | 6 | 11 | 8 | 18 | 45 |
| 6 | Integration and Ingestion | 2 | 2 | 2 | 1 | 3 | 13 |
| 7 | Asset and Exposure | 2 | 3 | 5 | 3 | 9 | 35 |
| 8 | Investigation | 1 | 1 | 8 | 6 | 9 | 27 |
| 9 | Playbook and SOAR | 1 | 1 | 4 | 3 | 4 | 13 |
| 10 | Reporting | 2 | 2 | 2 | 0 | 3 | 22 |
| | Technical | | | | | 2 | |
| | **Total** | **20** | **29** | **53** | **38** | **71** | **255** |

Below, "Sync" is a request that needs an answer; "Async" is an event.

### 3.1 Identity and Authentication (with administration and audit)
- **Responsibility:** sign-in, sessions, password links, users, roles, permissions, tenants, audit trail.
- **Packages:** `auth`, `admin`, `user`, `accesscontrol`, `tenant`, `audit`, part of `security`, `common/system`
- **Controllers:** `AuthController`, `AdminController`, `AssigneeController`, `AuditLogController`, `SystemInfoController`
- **Services:** `AuthService`, `PasswordService`, `TokenService`, `AdminUserService`, `AdminRoleService`, `TenantAdminService`, `UserDirectoryService`, `AuditService`
- **Repositories:** `UserRepository`, `RefreshSessionRepository`, `AuditLogRepository`, `AdminRepository`, `AuditQueryRepository`
- **Entities:** `User`, `Role`, `Permission`, `RefreshSession`, `AuditLog`
- **Tables:** `tenants`, `users`, `roles`, `permissions`, `role_permissions`, `user_roles`, `refresh_sessions`, `password_tokens`, `audit_logs`
- **Depends on:** Integration (system status reads `integrations`); `audit` uses `report.CsvExport` (a utility to move to a shared library).
- **Sync in:** JWKS, session state, eligible assignees, user display names.
- **Async:** publishes `session.invalidated`, `user.changed`, `tenant.changed`; consumes `audit.recorded`.
- **Note:** `/api/v1/admin/system` shows all jobs; after a split it must aggregate per-service status.

### 3.2 Alert Management
- **Responsibility:** alert queue, assignment, status, escalation, history.
- **Package:** `alert` · **Controller:** `AlertController` · **Service:** `AlertService`
- **Repositories:** `AlertRepository`, `AlertEventRepository`, `AlertQueryRepository`
- **Entities:** `Alert`, `AlertEvent` · **Tables:** `alerts`, `alert_events`
- **Depends on:** Incident (`alerts.incident_id`, incident reference in lists), Integration (source), Identity (assignees).
- **Sync in:** `raise`, `references`, `detail`, `forIncident`, `linkToIncident`, `unlinkFromIncident`.
- **Async:** publishes `alert.raised`, `alert.updated`.
- **Note:** six packages call `AlertService` directly (detection, hunting, incident, integration, intel, investigation) plus playbook. It is the centre of the system.

### 3.3 Incident Management
- **Responsibility:** incident lifecycle, tasks, evidence, containment approval.
- **Package:** `incident` · **Controller:** `IncidentController` · **Services:** `IncidentService`, `ContainmentService`
- **Repositories:** `IncidentRepository`, `IncidentEventRepository`, `IncidentEvidenceRepository`, `IncidentTaskRepository`, `ContainmentActionRepository`, `IncidentQueryRepository`
- **Entities:** `Incident`, `IncidentEvent`, `IncidentEvidence`, `IncidentTask`, `ContainmentAction`
- **Tables:** `incidents`, `incident_events`, `incident_evidence`, `incident_tasks`, `containment_actions`
- **Depends on:** Alert (link and escalate in one transaction), Identity.
- **Sync in:** incident summary and references. **Async:** publishes `incident.changed`.

### 3.4 Threat Intelligence
- **Responsibility:** indicators, scoring, simulated enrichment, actors, campaigns, reports.
- **Package:** `intel` · **Controller:** `IntelController` · **Services:** `IndicatorService`, `AdversaryService`, `IntelReportService`
- **Repositories:** `IndicatorRepository`, `IndicatorEnrichmentRepository`, `ThreatActorRepository`, `CampaignRepository`, `IntelReportRepository`, `IntelLinkRepository`, `IntelQueryRepository`
- **Entities:** `Indicator`, `IndicatorEnrichment`, `ThreatActor`, `Campaign`, `IntelReport`
- **Tables:** `indicators`, `indicator_enrichments`, `indicator_alerts`, `threat_actors`, `campaigns`, `intel_reports`, `intel_report_indicators`
- **Depends on:** Alert (references, joins), Investigation (joins `investigation_indicators`), Identity.
- **Sync in:** `promote` (from Investigation), indicator lookup. **Async:** publishes `indicator.changed`.

### 3.5 Detection Engineering (with telemetry, ATT&CK, hunting)
- **Responsibility:** rules, versions, tests, engine, coverage, hunts, telemetry store and query language.
- **Packages:** `detection`, `hunting`, `telemetry`, `attack`
- **Controllers:** `DetectionController`, `HuntController`, `TelemetryController`, `AttackController`
- **Services:** `DetectionRuleService`, `CoverageService`, `HuntService`, `HuntingDashboardService`, `TelemetryService`, `AttackCatalog`
- **Repositories:** `DetectionRuleRepository`, `DetectionRuleVersionRepository`, `DetectionRuleEventRepository`, `DetectionTestCaseRepository`, `DetectionTestRunRepository`, `DetectionQueryRepository`, `HuntRepository`, `HuntRunRepository`, `HuntEventRepository`, `HuntQueryRepository`, `TelemetryRepository`
- **Entities:** `DetectionRule`, `DetectionRuleVersion`, `DetectionRuleEvent`, `DetectionTestCase`, `DetectionTestRun`, `Hunt`, `HuntRun`, `HuntEvent`
- **Tables:** `detection_rules`, `detection_rule_versions`, `detection_rule_techniques`, `detection_rule_test_cases`, `detection_rule_tests`, `detection_alerts`, `detection_rule_events`, `hunts`, `hunt_techniques`, `hunt_runs`, `hunt_alerts`, `hunt_investigations`, `hunt_rules`, `hunt_events`, `telemetry_events`, `attack_tactics`, `attack_techniques`, `attack_technique_tactics`
- **Depends on:** Alert (`raise`, references), Investigation (`create`), Identity.
- **Sync in:** telemetry search and store. **Async:** consumes `telemetry.received` (later), publishes `rule.deployed`.

### 3.6 Integration and Ingestion
- **Responsibility:** connectors (simulated), secrets, health, push and pull ingestion, action execution.
- **Package:** `integration` · **Controllers:** `IntegrationController`, `IngestController` · **Services:** `IntegrationService`, `IngestionService`
- **Repositories:** `IntegrationRepository`, `IntegrationQueryRepository` · **Entity:** `Integration`
- **Tables:** `integrations`, `integration_health_checks`, `integration_ingest_batches`
- **Depends on:** Telemetry (store), Alert (raise), Identity.
- **Sync in:** `execute`, `actionsOf` (from Playbook). **Async:** publishes `telemetry.received`, `alert.requested`, `integration.changed`.
- **Note:** authenticates with an ingest token, not a JWT, and is the only surface for external machines. `IngestionService.Result` returns the number of events stored and alerts raised, so full asynchrony would change the API contract.

### 3.7 Asset and Exposure
- **Responsibility:** inventory, discovery, links, vulnerabilities, exposures, risk.
- **Packages:** `asset`, `exposure` · **Controllers:** `AssetController`, `ExposureController` · **Services:** `AssetService`, `AssetDiscoveryService`, `ExposureService`
- **Repositories:** `AssetRepository`, `AssetQueryRepository`, `ExposureRepository`, `VulnerabilityRepository`, `ExposureQueryRepository`
- **Entities:** `Asset`, `Exposure`, `Vulnerability`
- **Tables:** `assets`, `asset_links`, `asset_events`, `asset_discovery_runs`, `asset_discovery_results`, `vulnerabilities`, `exposures`, `exposure_events`, `exposure_scans`
- **Depends on:** Alert, Incident, Investigation (reads five of their tables for links and risk), Identity.
- **Sync in:** asset lookup. **Async:** consumes `alert.raised`, `alert.updated`, `incident.changed`, `investigation.changed`; publishes `asset.changed`.
- **Note:** assets and exposures rescore in the same transaction (`AssetChangedEvent`) and must stay together.

### 3.8 Investigation
- **Responsibility:** workspaces, observables, relationships, evidence, notes, verdicts.
- **Package:** `investigation` · **Controller:** `InvestigationController` · **Service:** `InvestigationService`
- **Repositories:** `InvestigationRepository`, `InvestigationEventRepository`, `InvestigationEvidenceRepository`, `InvestigationNoteRepository`, `InvestigationObservableRepository`, `InvestigationRelationshipRepository`, `InvestigationLinkRepository`, `InvestigationQueryRepository`
- **Entities:** `Investigation`, `InvestigationEvent`, `InvestigationEvidence`, `InvestigationNote`, `InvestigationObservable`, `InvestigationRelationship`
- **Tables:** `investigations`, `investigation_alerts`, `investigation_incidents`, `investigation_indicators`, `investigation_observables`, `investigation_relationships`, `investigation_evidence`, `investigation_notes`, `investigation_events`
- **Depends on:** Alert, Incident (references), Intelligence (`promote`, scoring), Identity.
- **Sync in:** `create` (from hunting). **Async:** publishes `investigation.changed`.

### 3.9 Playbook and SOAR
- **Responsibility:** playbook definitions, triggers, runs, approvals, retries.
- **Package:** `playbook` · **Controller:** `PlaybookController` · **Service:** `PlaybookService` (plus the `PlaybookExecutor` and `PlaybookTriggers` components)
- **Repositories:** `PlaybookRepository`, `PlaybookRunRepository`, `PlaybookRunStepRepository`, `PlaybookQueryRepository`
- **Entities:** `Playbook`, `PlaybookRun`, `PlaybookRunStep`
- **Tables:** `playbooks`, `playbook_runs`, `playbook_run_steps`, `playbook_step_attempts`
- **Depends on:** Alert (`detail` for manual runs, reference in lists), Integration (`execute`, `actionsOf`), Identity (display names).
- **Sync in:** none. **Async:** consumes `alert.raised`; publishes `playbook.run.changed`.

### 3.10 Reporting (with the Command Center)
- **Responsibility:** report definitions, schedules, exports, custom dashboards, dashboard metrics.
- **Packages:** `report`, `dashboard` · **Controllers:** `ReportController`, `DashboardController` · **Services:** `ReportService`, `DashboardService`
- **Repositories:** `ReportRepository`, `DashboardQueryRepository` (and SQL in `ReportEngine`) · **Entities:** none
- **Tables:** `report_definitions`, `report_runs`, `dashboards`
- **Depends on:** reads `alerts`, `incidents`, `assets`, `exposures`, `integrations`, `audit_logs`, `users` and role tables.
- **Sync in:** none. **Async:** consumes every domain's change events into read tables.

## 4. Service dependency diagram

Current compile-time calls and SQL access, grouped by proposed service (Identity is used by all and omitted).

```mermaid
flowchart LR
    playbook["Playbook"] --> alert["Alert"]
    playbook --> integration["Integration"]
    integration --> alert
    integration --> detection["Detection, telemetry,<br/>hunting"]
    detection --> alert
    detection --> investigation["Investigation"]
    investigation --> alert
    investigation --> incident["Incident"]
    investigation --> intel["Threat Intelligence"]
    intel --> alert
    intel --> investigation
    incident --> alert
    alert --> incident
    alert --> integration
    asset["Asset and Exposure"] --> alert
    asset --> incident
    asset --> investigation
    reporting["Reporting"] --> alert
    reporting --> incident
    reporting --> asset
    reporting --> integration
```

Cycles to break: **Alert and Incident** (code and data), **Investigation and Intelligence** (code one way, SQL both ways),
**Alert and Integration** (alert lists join the source integration).

## 5. Database ownership matrix

### 5.1 Ownership and foreign keys that leave each service
| Owner | Tables | Tenant column | Foreign keys to Identity | To other services |
|---|---|---|---|---|
| Identity and audit | 9 | 4 of 9 (`tenants`, `permissions`, `role_permissions`, `user_roles`, `refresh_sessions` have none; the last two reach it through the user) | internal | none |
| Alert | 2 | all | 3 | `alerts` → `incidents`, `integrations` |
| Incident | 5 | all | 10 | none |
| Threat Intelligence | 7 | all | 10 | `indicator_alerts` → `alerts` |
| Detection | 18 | 15 (ATT&CK catalogue is global) | 17 | `detection_alerts`, `hunt_alerts` → `alerts`; `hunt_investigations` → `investigations` |
| Integration | 3 | all | 3 | none |
| Asset and Exposure | 9 | all | 16 | `asset_links` → `alerts`, `incidents`, `investigations` |
| Investigation | 9 | all | 11 | `investigation_alerts` → `alerts`; `investigation_incidents` → `incidents`; `investigation_indicators` → `indicators` |
| Playbook | 4 | all | 4 | `playbook_runs` → `alerts` |
| Reporting | 3 | all | 5 | none |
| Technical | 2 | none | 0 | none |
| **Total** | **71** | **61** | **79** (61 to `users`, 18 to `tenants`) | **13** |

Of 162 foreign keys, 92 cross a boundary and 70 stay inside one. `flyway_schema_history` is not counted.

### 5.2 Why the foreign keys matter
Most of them are composite, such as `(tenant_id, alert_id)`. They guarantee in the database that a link never crosses
tenants. **Dropping them removes a tenant-isolation control**, which must be replaced by a tenant-checked API call at write
time plus a reconciliation check. Five keys are already not tenant-composite and rely on the application:
`alerts.assignee_id`, `alerts.integration_id`, `incidents.assignee_id`, `audit_logs.actor_user_id`, `password_tokens.created_by`.

### 5.3 Cross-domain SQL
| Reader | Tables of other services read by SQL |
|---|---|
| Alert | `incidents`, `integrations`, `users` |
| Incident | `alerts`, `users` |
| Investigation | `alerts`, `incidents`, `indicators`, `users` |
| Threat Intelligence | `alerts`, `investigations`, `investigation_indicators`, `users` |
| Detection (with hunting) | `alerts`, `investigations`, `users` |
| Integration | `alerts`, `tenants`, `users` |
| Asset and Exposure | `alerts`, `incidents`, `investigations`, `investigation_alerts`, `investigation_observables`, `users` |
| Playbook | `alerts`, `users` |
| Reporting | `alerts`, `incidents`, `assets`, `exposures`, `integrations`, `audit_logs`, `users`, `user_roles`, `role_permissions`, `permissions` |
| Identity (administration) | `integrations` |
| `security` (every request) | `users`, `tenants` (`SessionGuard`) |

Shared tables in practice: **`users`** (joined for display names almost everywhere), **`alerts`**, **`audit_logs`** (written by every domain).
Cross-domain **writes** by SQL were not found; they go through the owning service's Java API, in the caller's transaction.

### 5.4 Transactions that span domains
| # | Transaction | Effect of splitting | Proposed replacement |
|---|---|---|---|
| T1 | Every command + `audit_logs` | Audit row could be lost or orphaned | Local outbox row in the same transaction, delivered to Identity and audit |
| T2 | Create or change incident + link and escalate alerts (all or nothing) | Partial links | Keep Alert and Incident together until last; then a saga with compensation |
| T3 | Ingestion: telemetry + alerts + batch row (up to 500 records) | Partial batch | Idempotent batch id; synchronous calls first to keep the response contract |
| T4 | Detection engine: alert + `detection_alerts` + rule state | Duplicate alerts | Idempotency key from rule, version, group and window |
| T5 | Hunt finding: alert + `hunt_alerts` | Alert without link | Idempotent `raise`, then local link; retry from the outbox |
| T6 | Hunt: investigation + its alert links + `hunt_investigations` | Orphan investigation | Idempotent create |
| T7 | Investigation: promote observable + link indicator | Unlinked indicator | Idempotent `promote` (already returns created or existing) |
| T8 | Playbook step: connector action + attempt + step state + audit | Action done but not recorded | Split into claim, call, record; idempotency key per attempt |
| T9 | Login: user row lock + session + audit | Must not be split | Stays inside Identity |
| T10 | Asset change + exposure rescoring | Must not be split | Stays inside Asset and Exposure |

### 5.5 Flyway dependencies
| Migration | Creates (owner) | Changes other owners' tables |
|---|---|---|
| V1, V2 | `tenants`; identity and audit tables | |
| V3 | `integrations`, `alerts`, `incidents`, `assets` (four owners in one file) | |
| V4 | `alert_events`, incident tables | `alerts`, `incidents`, `users`, permissions |
| V5 | Investigation tables | permissions |
| V6 | Intelligence tables **and** `investigation_indicators` | permissions |
| V7 | Telemetry, ATT&CK | permissions |
| V8, V9 | Detection, hunting | |
| V10 | Integration health, batches | `integrations`, permissions |
| V11 | Playbooks | permissions |
| V12, V13 | Assets, exposures | `assets`, permissions |
| V14 | Reports, dashboards | permissions |
| V15 | `password_tokens` | `refresh_sessions`, `roles`, `tenants`, `users`, permissions |
| V16 | `scheduler_locks`, `rate_limit_buckets` | `users` |

- V1–V16 are applied on existing databases and must never be edited or squashed.
- Ten migrations (V2, V4–V7, V10–V14) plus V15 insert permissions: **Identity must own the permission registry**, and services must register new permissions through it.
- 14 sequences produce references (`ALT-…`, `RUN-…`); each moves with its owner, keeping its current value.
- Triggers move with their tables: `audit_logs` (append-only), `detection_rule_versions` (immutable), `user_roles` (tenant check).
- The demo seeds look up users by e-mail across domains; they must be split per owner with fixed identifiers.

## 6. Proposed architecture

```mermaid
flowchart TB
    spa["Angular SPA (unchanged)"] --> nginx["Nginx: static files, TLS, headers"]
    nginx --> gw["Spring Cloud Gateway<br/>routes, token check, limits"]
    gw --> core["cybersoc-api (shrinking core)"]
    gw --> s1["Playbook"]
    gw --> s2["Threat Intelligence"]
    gw --> s3["Further services"]
    core <--> kafka[["Kafka: domain events"]]
    s1 <--> kafka
    s2 <--> kafka
    s3 <--> kafka
    core --> redis[("Redis: session versions,<br/>rate limits")]
    gw --> redis
    core --> pg[("PostgreSQL 16<br/>one schema and role per service")]
    s1 --> pg
    s2 --> pg
    s3 --> pg
    core -.-> otel["OpenTelemetry Collector"]
    s1 -.-> otel
    gw -.-> otel
    otel -.-> traces["Trace store"]
    prom["Prometheus"] -.-> graf["Grafana"]
    traces -.-> graf
```

### 6.1 Principles
1. **Strangler pattern:** same URLs, same JSON, routes move one at a time.
2. **Database:** one PostgreSQL instance, then one **schema and login role per service**. Separate servers only if a measurement asks for it. Separate roles also close the known gap that one account could remove the audit protection.
3. **One writer per table** at every moment, enforced by database grants.
4. **Synchronous** calls only when the user waits for the answer; everything else by events from a **transactional outbox**. Consumers are idempotent (at-least-once delivery).
5. **Authorization stays local:** `@PreAuthorize` in every service; the gateway is not the only check.
6. **Shared library kept small:** error format, correlation id, `CurrentUser`, permission constants, outbox. No shared entities.

### 6.2 Version compatibility
| Component | Compatible with Boot 3.5.16 | Support status (2026-11) |
|---|---|---|
| Spring Boot | 3.5.16 (in use) | **Open-source support ended 2026-06-30; 3.5.16 was the last free release** |
| Spring Cloud | 2025.0.3 (Northfields) | **Ended 2026-06-30** |
| Spring Kafka / client | 3.3.16 / 3.9.2 (managed by the BOM) | Versions from the BOM; status not checked |
| Lettuce (Redis) / Spring Data | 6.6.0 / 2025.0.13 (BOM) | As above |
| Micrometer / Tracing / OpenTelemetry API | 1.15.12 / 1.5.12 / 1.49.0 (BOM) | As above |
| Spring Framework / Security | 6.2.19 / 6.5.11 (BOM) | Ended 2026-06-30 according to a third-party tracker |
| Spring Boot 4.1 + Spring Cloud 2025.1.2 or later | Not compatible with 3.5; a major upgrade | Announced as compatible with each other; support to about July 2027 |

**Recommendation:** do not start new services on an unsupported line. Upgrade the monolith to Spring Boot 4.1 with Spring
Cloud 2025.1.x first, as its own phase with the full test suite. The alternative is to extract on 3.5.16 and upgrade every
service later, which costs more. Spring Cloud 2026.0 was a milestone targeting Boot 4.2 and is not suitable.
Sources disagree about Boot 4.0's end date, so **confirm the official Spring matrix when Phase 18 starts**.
The impact of Boot 4 on this code (Spring Framework 7, Jackson 3, springdoc, Hibernate, Testcontainers) has not been tried.

### 6.3 Is each technology justified?
| Technology | Verdict | Use |
|---|---|---|
| Spring Cloud Gateway | **Yes, at the first extraction** | Routing. Use the **WebMVC server** variant: the project uses Servlet and virtual threads |
| Kafka | **Yes, at the first extraction** | `alert.raised` and later events. Single KRaft broker locally, managed in the cloud |
| Redis | **Yes, small** | Shared session versions and rate limits once the gateway exists. Not a cache for business data, not for locks (leases stay in PostgreSQL) |
| PostgreSQL | Keep | Schema per service |
| OpenTelemetry | **Yes, before the first extraction** | Tracing across services; replaces guesswork. Keep the existing correlation id |
| Prometheus, Grafana | **Yes** | The metrics endpoint and Kubernetes monitoring manifests exist already |
| Docker, Kubernetes | Keep | One image and one kustomize base per service. Kubernetes has **never been run** in this project |
| Config server, Eureka, service mesh, schema registry, Debezium, Keycloak | **Not introduced** | Environment variables, DNS, JSON contracts with tests, and a polling outbox are enough; replacing the existing identity code would break requirement 7 |

### 6.4 Authentication and RBAC
| Topic | Today | Proposed |
|---|---|---|
| Signing | HS256, one shared secret | RS256 with a JWKS endpoint; private key only in Identity. Transition: issue RS256, accept both for 15 minutes |
| Revocation | `SessionGuard` reads `users` and `tenants` | Identity writes the version to Redis after commit (from its outbox). Services read Redis with the same 5 s cache; on a miss they ask Identity; **if neither answers, the request is refused** |
| Permissions | In the token (`perms`) | Unchanged; check header size (16 KB limit) |
| Cookies and CSRF | `/api/v1/auth/*`, SameSite=Strict | Unchanged. The gateway passes cookies and `Set-Cookie` through; only Identity handles them |
| User calls between services | In process | The user's own token is forwarded, so permission and tenant checks repeat |
| Background calls | In process, no user | Short-lived signed service token with audience and, per request, the tenant as a signed claim. Never a plain tenant header |
| Ingestion | `X-Ingest-Token` | Unchanged; route bypasses JWT checks; 5 MB body limit kept |
| Client address | Nginx replaces `X-Forwarded-For` | The gateway must append correctly and be a trusted proxy, or login rate limits see one address |

### 6.5 Event contracts (first version)
Common envelope: `eventId`, `type`, `version`, `occurredAt`, `tenantId`, `correlationId`, `actor`, `payload`. Key: `tenantId:entityId`.

| Topic | Producer | Payload (minimum) | Consumers |
|---|---|---|---|
| `alert.raised.v1` | Alert | Existing `AlertRaisedEvent`: id, reference, title, severity, source, IPs, origin | Playbook, Asset, Reporting |
| `alert.updated.v1` | Alert | id, status, assignee, incident id, version | Asset, Reporting, Intelligence |
| `incident.changed.v1` | Incident | id, reference, title, status, severity, version | Asset, Investigation, Reporting |
| `investigation.changed.v1` | Investigation | id, reference, title, status, observables | Asset, Intelligence, Reporting |
| `indicator.changed.v1` | Intelligence | id, type, value, score, status | Investigation, Detection |
| `asset.changed.v1`, `exposure.changed.v1` | Asset | id, criticality, risk | Reporting |
| `integration.changed.v1` | Integration | id, name, enabled, health | Alert, Reporting, Identity |
| `telemetry.received.v1` | Integration | batch id, events | Detection |
| `playbook.run.changed.v1` | Playbook | run id, status | Reporting |
| `user.changed.v1`, `tenant.changed.v1` | Identity | id, display name, status | All (display-name copies) |
| `session.invalidated.v1` | Identity | user id, security version | Gateway, all |
| `audit.recorded.v1` | All | Existing `AuditEvent` | Identity and audit |

No secrets, tokens or password data in events. Tenant id comes from the producer's verified context, and consumers write only to that tenant.

## 7. Testing strategy
| Layer | What |
|---|---|
| Safety net | The existing 229 + 202 + 228 tests and 28 E2E checks stay green at every stage, against the **routed** system |
| Boundaries | ArchUnit rules in the monolith that forbid new cross-domain imports and SQL; existing violations listed and reduced |
| API contract | `openapi.json` compared for each moved route: no removed path, field or status code |
| Events | Producer and consumer tests against shared JSON examples; duplicate, reordered and delayed delivery |
| Security, per service | Port `EndpointSecurityIT`, `TenantIsolationIT`, `AuthorizationIT`; token with wrong signature, audience, tenant or old `sv`; Redis down |
| Data | Row counts and checksums before and after each move, on a restored **copy** |
| Failure | Stop Kafka, Redis, Identity, one service: expected degradation documented and tested |
| Performance | k6 before and after; stop if p95 of an unaffected route worsens by more than 20 % |
| Rollback | Each rollback is executed once in a throwaway stack before the real change |

## 8. Migration roadmap

Phases after 18 are proposals. Each ends with all tests and a review.

| Phase | Content | Stop point |
|---|---|---|
| **18** | Foundations inside the monolith: boundary tests, outbox tables and publisher (disabled by default), API contract check, moving `CsvExport` to `common`, framework upgrade decision | Better monolith, no new infrastructure |
| 19 | RS256 and JWKS, session versions, database roles, OpenTelemetry, Grafana, gateway with one route to the monolith, Kafka and Redis in a **separate** Compose file | Gateway can be bypassed by one variable |
| 20 | Extract **Playbook** | **Review the cost and benefit before going on** |
| 21 | Extract **Threat Intelligence** | |
| 22 | Extract **Integration and Ingestion** | Untrusted edge isolated: a good final architecture |
| 23 | Extract **Detection** (telemetry, hunting) | |
| 24 | Extract **Asset and Exposure** | |
| 25 | Extract **Reporting** (read tables fed by events) | |
| 26 | Extract **Identity and audit** | |
| 27 | Extract **Investigation** | |
| 28 | Split **Alert** and **Incident**, only if a need is shown | May remain one "case" service permanently |

### 8.1 Why Playbooks first
| Candidate | Cross-service foreign keys (not Identity) | Who calls it | What it needs | Verdict |
|---|---|---|---|---|
| **Playbook** | 1 out, 0 in | Nobody | An event it already consumes after commit; two reads from Integration; one from Alert | **First** |
| Reporting | 0 | Nobody | Reads ten tables of five domains: needs all events first | Later, despite no foreign keys |
| Threat Intelligence | 1 out, 1 in | Investigation, in a transaction | Alert references | Second |
| Integration | 0 out, 1 in | Playbook | Writes telemetry and alerts in one transaction | Third |
| Asset and Exposure | 3 out | Nobody in code | Reads five foreign tables | After events exist |
| Detection | 3 out | Integration, hunting | Raises alerts, creates investigations | After ingestion |
| Identity | 79 in | Everything | | Late: small code, very large data footprint |
| Alert, Incident | Mutual | Six packages | Shared transaction | Last |

Failure of the Playbook service also does the least harm: alert handling continues, and events wait in Kafka.

### 8.2 Plan for every extraction
| Step | Action | Rollback |
|---|---|---|
| A. Shadow | Deploy the service with a **read-only** role; compare its responses with the monolith | Remove it |
| B. Switch | Turn the module off in the monolith by a flag, give the service write access, move the route | Reverse flag, grants and route. **No data moves**: the same tables are used |
| C. Own | `ALTER TABLE … SET SCHEMA` (metadata only, short lock) in a maintenance window, sequences included; the service gets its own Flyway history table | `SET SCHEMA public`, then B |
| D. Detach | Replace cross-service foreign keys and joins (expand, then contract, in two releases) | Until the contract release, restore the keys after a consistency check. **Afterwards only from backup** |

Before C and D: backup, and the same steps rehearsed on a restored copy. Events use a switch per consumer, so a module never
handles the same event in two places. The monolith's Flyway must not touch tables after C.

### 8.3 Details per extraction
Common to all: prerequisites Phases 18–19; structure `cybersoc/services/<name>/` with `api`, `domain`, `persistence`,
`messaging`, `config`, its own Dockerfile and Flyway folder; authentication as in [§6.4](#64-authentication-and-rbac); the
external API unchanged; image, Compose service and kustomize base with probes, limits and network policy; rollback as in
[§8.2](#82-plan-for-every-extraction). Specific points:

| # | Service | Extra prerequisites | Source packages | Routes moved (`/api/v1`) | Internal API needed | Events | Own tables | Specific tests and rollback notes |
|---|---|---|---|---|---|---|---|---|
| 1 | Playbook | Outbox for `alert.raised`; connector call moved **out of** the database transaction | `playbook` | `/playbooks`, `/playbook-runs` | Alert detail; Integration `actionsOf`, `execute` (idempotent); user names | In: `alert.raised` | 4 | `PlaybookIT`; exactly one run per alert and playbook; hourly limit under redelivery. Runs waiting for approval survive both directions |
| 2 | Threat Intelligence | Idempotent `promote`; `IndicatorScoring` SQL fragment no longer shared | `intel` | `/intel` | Alert references; Investigation links | Out: `indicator.changed` | 7 | `ThreatIntelIT`, promotion retries |
| 3 | Integration | Batch idempotency; decision on the response counts | `integration` | `/integrations`, `/ingest` | Telemetry store; Alert raise | Out: `integration.changed`, later `telemetry.received` | 3 | `IntegrationIT`, token and size limits, partial failure. `CONNECTOR_SECRET_KEY` moves with it; stored secrets must decrypt |
| 4 | Detection | Idempotent alert raise and investigation create | `detection`, `hunting`, `telemetry`, `attack` | `/detections`, `/hunting`, `/telemetry`, `/attack` | Alert raise and references; Investigation create | In: `telemetry.received` | 18 | `DetectionIT`, `HuntingIT`, `TelemetryIT`; no duplicate alerts after restart. Largest table |
| 5 | Asset and Exposure | Local copies of alert, incident and investigation summaries | `asset`, `exposure` | `/assets`, `/asset-discovery`, `/vulnerabilities`, `/exposures`, `/exposure-scans` | Link target check | In: alert, incident, investigation. Out: asset, exposure | 9 | `AssetIT`, `ExposureIT`; risk equals the monolith's result |
| 6 | Reporting | All change events; backfill; displayed data age | `report`, `dashboard` | `/reports`, `/report-runs`, `/report-types`, `/dashboards`, `/dashboard` | Audit query | In: all | 3 + read tables | `ReportIT`, `DashboardIT`; totals equal the monolith's. Data becomes slightly delayed |
| 7 | Identity and audit | All services on JWKS and Redis; user-name copies everywhere | `auth`, `admin`, `user`, `accesscontrol`, `tenant`, `audit` | `/auth`, `/admin`, `/tenant`, `/users`, `/audit-logs`, `/system` | Assignees, names, session state, permission registry | Out: user, tenant, session. In: audit | 9 | `AuthenticationIT`, `AdministrationIT`, `AuthorizationIT`; nobody is signed out by the move. Audit rows compared one by one |
| 8 | Investigation | Link check by API | `investigation` | `/investigations` | Alert and Incident references; `promote` | Out: `investigation.changed` | 9 | `InvestigationIT`, `TenantIsolationIT` |
| 9 | Incident | Saga for T2 | `incident` | `/incidents` | Alert link and unlink | Out: `incident.changed` | 5 | `IncidentManagementIT`; compensation after each failure point |
| 10 | Alert | All callers use the API | `alert` | `/alerts` | | Out: `alert.*` | 2 | `AlertOperationsIT`; the remaining core is then empty |

Two routes look alike and must be matched exactly: `/dashboard` (Command Center) and `/dashboards` (custom).

## 9. Risk register
L = likelihood, I = impact (1 to 3).

| # | Area | Risk | L | I | Mitigation | Before extraction? |
|---|---|---|---|---|---|---|
| R1 | Platform | Building on Spring Boot 3.5 and Spring Cloud 2025.0 without security fixes | 3 | 3 | Upgrade phase first | **Yes** |
| R2 | Authentication | HS256: every verifying service could forge tokens | 3 | 3 | RS256 and JWKS | **Yes** |
| R3 | Authentication | Revocation slower or skipped when Redis fails | 2 | 3 | Fall back to Identity, then refuse; tests | **Yes** |
| R4 | RBAC | Permissions seeded in eleven migrations; services disagree | 2 | 2 | Registry in Identity; contract test | **Yes** |
| R5 | Multi-tenancy | Composite foreign keys lost; no row-level security | 2 | 3 | Tenant-checked API at write, reconciliation, per-service isolation tests; consider row-level security | **Yes** |
| R6 | Multi-tenancy | Background calls with a forged or missing tenant | 2 | 3 | Signed claim only | **Yes** |
| R7 | Migrations | Two Flyway owners for one table, or editing V1–V16 | 2 | 3 | Freeze; separate history tables; grants | **Yes** |
| R8 | Data | Existing databases are older: the development `cybersoc_db` was at V3 when last verified | 3 | 3 | Backup; V4–V16 tested on a copy; never use it as a migration target | **Yes** |
| R9 | Data | Irreversible after foreign keys are dropped and services diverge | 2 | 3 | Two-release contract step, backup, rehearsal | Per extraction |
| R10 | Transactions | T1–T8 lose atomicity; duplicates, lost links or audit rows | 3 | 3 | Outbox, idempotency keys, saga for T2 | **Yes** (outbox) |
| R11 | Transactions | Playbook connector call runs inside a database transaction: slow remote calls hold connections, and a rollback can repeat an action | 3 | 2 | Claim, call, record | **Yes** |
| R12 | Events | Today's in-memory events can be lost on a crash | 2 | 2 | Outbox | **Yes** |
| R13 | API | Asynchronous ingestion changes the response counts | 2 | 2 | Keep synchronous first; version the endpoint later | Integration |
| R14 | API | Read-after-write shows old data in joined lists | 3 | 2 | Owner answers from its own data; show the age in reports | Per extraction |
| R15 | Docker network | Extra hop breaks Host, port, scheme or client address (this caused "Invalid CORS request" in Batch 8) | 3 | 2 | Repeat the proxy tests through the gateway; keep the backend network internal | **Yes** |
| R16 | Availability | Synchronous chains multiply failures; Identity becomes critical | 2 | 3 | Timeouts, few hops, no retry of unsafe calls, local token checks | Per extraction |
| R17 | Capacity | Docker here has 7.6 GiB. The API uses about 380 MiB now; ten services plus gateway, Kafka, Redis and monitoring need roughly 6–8 GiB (estimate) | 3 | 2 | Small heaps, profiles in Compose, run subsets | **Yes** |
| R18 | Security | More images, secrets and ports; current image and npm scans already fail | 3 | 3 | Update base images, scan Java dependencies, network policies | **Yes** |
| R19 | Security | Audit trail delayed or bypassed | 2 | 3 | Outbox in the same transaction; insert-only role; delivery monitoring | **Yes** |
| R20 | Operations | Workflows, Kubernetes and Terraform have never been executed; no proof they support ten services | 3 | 2 | Run the existing pipeline for the monolith first | **Yes** |
| R21 | Git | Moving files hides history; large mixed commits | 2 | 2 | `git mv` in rename-only commits, one branch per phase, no history rewriting | Per extraction |
| R22 | Team | One maintainer, ten services | 3 | 2 | Stop points; one repository, one build | **Yes** |
| R23 | Frontend | Angular 14 is out of support | 3 | 2 | Separate track; not part of this migration | No |

## 10. Rollback strategy
| Level | Trigger | Action | Data effect |
|---|---|---|---|
| Route | Errors, p95 or contract difference after a switch | Point the route back, enable the module flag, reverse grants | None (steps A and B) |
| Gateway | Gateway fault | Set `API_UPSTREAM` back to the API; on Kubernetes restore the ingress rule | None |
| Schema | Fault after step C | Maintenance window, `SET SCHEMA public` | None, if no new migration ran |
| Detached | Fault after step D | Restore keys after consistency check, or restore from backup | Possible loss since the backup |
| Tokens | RS256 fault | Issue HS256 again while both are accepted | Users refresh once |
| Code | Any | Revert commits; previous image tags are kept | None |

Never part of any rollback: `docker compose down -v`, deleting volumes, editing applied migrations, rewriting history.

## 11. Decisions needed before Phase 18
1. Upgrade to Spring Boot 4.1 first (recommended), or extract on 3.5.16?
2. One "case" service for Alert and Incident (recommended), or two?
3. Audit inside Identity (recommended), or an eleventh service?
4. Keep hunting and telemetry in Detection (recommended)?
5. One repository (recommended), or one per service?
6. Stop for a cost and benefit review after Playbook (recommended)?

## 12. Recommended scope of Phase 18
Only the foundations inside the monolith ([§8](#8-migration-roadmap)): no gateway, broker or new service. It is useful even
if the migration stops there, and every part can be switched off.

## 13. Sources
Repository evidence as listed in [§1](#method-and-limits). Version support, read on 2026-11-29 as search summaries rather than in full:
- [Spring Boot 3.5.16 available now](https://spring.io/blog/2026/06/25/spring-boot-3-5-16-available-now/)
- [Spring Cloud 2025.0.3 released](https://spring.io/blog/2026/06/11/spring-cloud-2025-0-3-aka-northfields-has-been-released/)
- [Spring Cloud 2025.1.2 released](https://spring.io/blog/2026/06/11/spring-cloud-2025-1-2-aka-oakwood-has-been-released/)
- [Spring Cloud 2026.0.0-M1 released](https://spring.io/blog/2026/09/24/spring-cloud-2026-0-0-M1-has-been-released/)
- [Spring June 30 end-of-support wave](https://endoflife.ai/article-spring-june-30-eol-wave) (third party)
- [Spring Boot end-of-life dates](https://dev.to/endoflifeai/spring-boot-end-of-life-dates-complete-version-eol-guide-2x-3x-and-4x-1i24) (third party)

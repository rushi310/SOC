# CyberSOC Enterprise: Database Schema

PostgreSQL 16, database `cybersoc_db`. Flyway owns the schema (`cybersoc-api/src/main/resources/db/migration`).
Synthetic demo data lives in `db/seed` and is applied only in the `local` and `test` profiles.

## Conventions
- Primary keys: `UUID DEFAULT gen_random_uuid()`.
- Every tenant-owned table has `tenant_id UUID NOT NULL REFERENCES tenants(id)` and every query filters by it.
  The tenant always comes from the authenticated JWT (`tid` claim), never from a request parameter.
- `TIMESTAMPTZ` for every timestamp (stored in UTC). `created_at` and `updated_at` on mutable tables.
- Enumerations are `VARCHAR` + `CHECK` constraints (readable, easy to extend in a migration).
- Optimistic locking: a `version BIGINT` column on rows that users edit concurrently.
- Human-friendly references (`ALT-000123`, `INC-000045`) come from a sequence via a generated column.

## ER diagrams
76 tables. Diagrams per domain, generated from the migrated schema: [ERD.md](ERD.md).

## Migrations

| Version | File | Contents |
|---|---|---|
| V1 | `V1__create_tenants.sql` | `tenants` |
| V2 | `V2__identity_and_access.sql` | `users`, `roles`, `permissions`, `user_roles`, `role_permissions`, `refresh_sessions`, `audit_logs`, role/permission catalogue |
| V3 | `V3__security_operations_core.sql` | `integrations`, `alerts`, `incidents`, `assets` (core columns; extended in Phases 4, 5, 11, 12) |
| V5 | `V5__investigation_workspace.sql` | `investigations` (INV-…), links to alerts and incidents, `investigation_observables`, `investigation_relationships` (both ends in the same investigation), `investigation_evidence`, `investigation_notes`, `investigation_events`; permission `investigations.manage` |
| V6 | `V6__threat_intelligence.sql` | `threat_actors`, `campaigns`, `indicators`, `indicator_enrichments`, `indicator_alerts`, `investigation_indicators`, `intel_reports` (TIR-…), `intel_report_indicators`; IP indexes on `alerts` for sightings; permission `intel.manage` |
| V4 | `V4__alert_operations_and_incident_management.sql` | Alert disposition/resolution/incident link, `alert_events`; incident classification/ownership/resolution, `incident_tasks`, `incident_evidence`, `incident_events`, `containment_actions`; composite tenant FKs; permission `containment.approve`; backfill of existing closed rows |
| V7 | `V7__telemetry_and_attack.sql` | `telemetry_events` (synthetic only: `CHECK (simulated)`), `attack_tactics`, `attack_techniques`, `attack_technique_tactics` (MITRE ATT&CK® subset, platform-wide); permissions `hunts.read`, `hunts.manage`, `detections.read`, `detections.manage` |
| V8 | `V8__detection_engineering.sql` | `detection_rules` (DET-…), `detection_rule_versions` (immutable via trigger), `detection_rule_techniques`, `detection_rule_test_cases`, `detection_rule_tests`, `detection_alerts`, `detection_rule_events` |
| V9 | `V9__threat_hunting.sql` | `hunts` (HNT-…), `hunt_techniques`, `hunt_runs` (≤ 100-row snapshot), `hunt_alerts`, `hunt_investigations`, `hunt_rules`, `hunt_events` |
| V10 | `V10__integration_framework.sql` | `integrations` gains connector type, settings, encrypted secrets, hashed ingest token, health and counters (**`CHECK (simulated)`**; categories SIEM/EDR/FIREWALL/IDENTITY/EMAIL/THREAT_INTEL/LOG_SOURCE; existing rows mapped); `integration_health_checks`, `integration_ingest_batches`; permissions `integrations.read`, `integrations.manage` |
| V11 | `V11__playbooks.sql` | `playbooks` (PBK-…), `playbook_runs` (RUN-…), `playbook_run_steps`, `playbook_step_attempts`; permissions `playbooks.read`, `playbooks.manage`, `playbooks.run` |
| V12 | `V12__asset_inventory.sql` | `assets` becomes a managed inventory; `asset_links`, `asset_events`, `asset_discovery_runs`, `asset_discovery_results` (simulated only) |
| V13 | `V13__exposure_management.sql` | `vulnerabilities`, `exposures`, `exposure_events`, `exposure_scans` (simulated only) |
| V14 | `V14__reports_and_dashboards.sql` | `report_definitions`, `report_runs`, `dashboards` |
| V15 | `V15__administration.sql` | INVITED users, `password_tokens`, custom roles per tenant (trigger), tenant settings, operator flag, suspension |
| V16 | `V16__security_hardening.sql` | `users.security_version`, `scheduler_locks`, `rate_limit_buckets` (UNLOGGED), append-only trigger on `audit_logs`, `pg_trgm` and search indexes |
| V17 | `V17__transactional_outbox.sql` | `outbox_events`, `outbox_deliveries` ([OUTBOX.md](OUTBOX.md)); additive, nothing else changes |
| V18 | `V18__playbook_action_ledger.sql` | `playbook_run_work`, `playbook_action_executions`, `playbook_automation_stops` ([PLAYBOOK_EXECUTION.md](PLAYBOOK_EXECUTION.md)); additive |

| Seed (`local`, `test` and `prod,demo` only) | Contents |
|---|---|
| `R__01_demo_tenant.sql` | Demo tenant `enterprise-soc` |
| `R__02_demo_users.sql` | One synthetic user per role + extra analysts (BCrypt hashes) |
| `R__03_demo_security_data.sql` | 8 simulated integrations, ~1,300 assets, ~1,800 alerts over 30 days (closed ones with dispositions), ~60 incidents (categorised) |
| `R__04_demo_incident_workspace.sql` | Links escalated alerts to open incidents; two tasks and timeline entries per open incident |
| `R__05_demo_investigations.sql` | Three investigations (active, open, concluded benign) with links, observables, relationships, evidence, notes |
| `R__06_demo_threat_intel.sql` | Two fictional actors, two campaigns, seven indicators (documentation IPs/domains only), a published and a draft report |
| `R__07_demo_telemetry.sql` | ~3,000 synthetic events over 14 days with planted beaconing, encoded PowerShell, password sprays, rundll32 from temp, an LSASS dump and a large upload |
| `R__08_demo_detection_rules.sql` | Six rules in every lifecycle state, with versions, ATT&CK mapping, test cases, test runs and timelines |
| `R__09_demo_hunts.sql` | Five hunts (active and concluded) with runs whose snapshots come from the seeded telemetry; links to the Batch 4 investigation and to promoted rules |
| `R__10_demo_integrations.sql` | Simulated settings for the eight connectors (one in OUTAGE, one TRANSIENT), a threat-intelligence connector, an hour of health history; no secret is seeded |
| `R__11_demo_playbooks.sql` | Three playbooks (alert-triggered, manual, draft) and three runs: succeeded after a retried transient failure, waiting for approval, failed |
| `R__12_demo_assets.sql` | Managed attributes for the assets, links to alerts/incidents/investigations, discovery runs |
| `R__13_demo_exposures.sql` | Synthetic `SYN-` vulnerability catalogue, exposures in every workflow state, a scan |
| `R__14_demo_reports.sql` | Report definitions (one scheduled) and dashboards |
| `R__15_demo_administration.sql` | Operator flag, a custom role, an invited user, the second demo organisation (Northwind Labs), audit history |

`R__03` now inserts the connectors in the V10 shape (on existing databases its guard skips it).

## Tables

### Identity and access (V2)
| Table | Key columns | Constraints / indexes |
|---|---|---|
| `users` | `tenant_id`, `email`, `display_name`, `password_hash` (BCrypt), `status`, `failed_login_attempts`, `locked_until`, `last_login_at`, `version` | `UNIQUE (lower(email))`; `status IN (ACTIVE, DISABLED)`; `failed_login_attempts >= 0`; index `(tenant_id)` |
| `roles` | `code`, `name`, `description` | `UNIQUE (code)` |
| `permissions` | `code` (e.g. `alerts.read`), `description` | `UNIQUE (code)`; `code ~ '^[a-z]+\.[a-z]+$'` |
| `user_roles` | `user_id`, `role_id` | PK both; cascade on user delete |
| `role_permissions` | `role_id`, `permission_id` | PK both |
| `refresh_sessions` | `user_id`, `family_id`, `token_hash` (SHA-256 hex), `expires_at`, `absolute_expires_at`, `revoked_at`, `revoked_reason`, `replaced_by_id`, `ip_address`, `user_agent` | `UNIQUE (token_hash)`; `revoked_reason IN (ROTATED, LOGOUT, REUSE_DETECTED, USER_DISABLED)`; indexes `(user_id)`, `(family_id)` |
| `audit_logs` | `tenant_id`, `actor_user_id`, `actor_email`, `action`, `outcome`, `target_type`, `target_id`, `ip_address`, `user_agent`, `trace_id`, `details JSONB`, `created_at` | `outcome IN (SUCCESS, FAILURE)`; index `(tenant_id, created_at DESC)`; append-only by convention |

**Refresh token rotation:** each login starts a *family*. Every refresh revokes the presented row
(`ROTATED`, `replaced_by_id` → new row) and inserts a new row in the same family. Presenting an already-rotated
token outside the 10-second grace window means it was stolen or replayed, so every active row of that family
is revoked (`REUSE_DETECTED`). `absolute_expires_at` caps the whole family (30 days) whatever the rotation.

### Role → permission matrix
System roles as seeded by V2–V15 (read from a freshly migrated database). Organisations can add custom roles (V15).

| Permission | Owner | Manager | Tier 1 | Tier 2 | Intel | Hunter | Detection | Auditor |
|---|---|---|---|---|---|---|---|---|
| `alerts.assign` | ✓ | ✓ | ✓ | ✓ |  |  |  |  |
| `alerts.close` | ✓ | ✓ | ✓ | ✓ |  |  |  |  |
| `alerts.read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `assets.manage` | ✓ | ✓ |  | ✓ |  |  |  |  |
| `assets.read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `audit.read` | ✓ | ✓ |  |  |  |  |  | ✓ |
| `containment.approve` | ✓ | ✓ |  |  |  |  |  |  |
| `dashboard.read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `detections.deploy` | ✓ |  |  |  |  |  | ✓ |  |
| `detections.manage` | ✓ |  |  |  |  | ✓ | ✓ |  |
| `detections.read` | ✓ | ✓ |  | ✓ | ✓ | ✓ | ✓ | ✓ |
| `exposures.manage` | ✓ | ✓ |  | ✓ |  |  |  |  |
| `exposures.read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |  | ✓ |
| `hunts.manage` | ✓ | ✓ |  |  |  | ✓ |  |  |
| `hunts.read` | ✓ | ✓ |  | ✓ | ✓ | ✓ | ✓ | ✓ |
| `incidents.contain` | ✓ | ✓ |  | ✓ |  |  |  |  |
| `incidents.read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |  | ✓ |
| `incidents.update` | ✓ | ✓ |  | ✓ |  |  |  |  |
| `integrations.manage` | ✓ | ✓ |  |  |  |  |  |  |
| `integrations.read` | ✓ | ✓ |  | ✓ |  |  | ✓ | ✓ |
| `intel.manage` | ✓ | ✓ |  |  | ✓ |  |  |  |
| `intel.read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `investigations.manage` | ✓ | ✓ |  | ✓ | ✓ | ✓ |  |  |
| `investigations.read` | ✓ | ✓ |  | ✓ | ✓ | ✓ |  | ✓ |
| `playbooks.approve` | ✓ | ✓ |  |  |  |  |  |  |
| `playbooks.manage` | ✓ | ✓ |  |  |  |  |  |  |
| `playbooks.read` | ✓ | ✓ | ✓ | ✓ |  | ✓ |  | ✓ |
| `playbooks.run` | ✓ | ✓ |  | ✓ |  |  |  |  |
| `reports.manage` | ✓ | ✓ |  |  |  |  |  |  |
| `reports.read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `roles.manage` | ✓ | ✓ |  |  |  |  |  |  |
| `system.read` | ✓ | ✓ |  |  |  |  |  | ✓ |
| `tenant.manage` | ✓ |  |  |  |  |  |  |  |
| `tenants.manage` | ✓ |  |  |  |  |  |  |  |
| `users.manage` | ✓ | ✓ |  |  |  |  |  |  |
| **Total** | 35 | 31 | 10 | 20 | 12 | 14 | 10 | 14 |

### Security operations core (V3)
| Table | Key columns | Constraints / indexes |
|---|---|---|
| `integrations` | `name`, `category`, `vendor`, `status`, `simulated`, `last_event_at` | `category IN (SIEM, EDR, FIREWALL, IDENTITY, CLOUD, EMAIL, NETWORK, DNS)`; `status IN (HEALTHY, DEGRADED, DOWN, DISABLED)`; `UNIQUE (tenant_id, name)` |
| `alerts` | `number`, `reference` (generated `ALT-000001`), `title`, `severity`, `status`, `source`, `integration_id`, `source_ip INET`, `destination_ip INET`, `assignee_id`, `risk_score`, `occurred_at`, `detected_at`, `closed_at`, `version` | severity/status checks; `risk_score 0–100`; `closed_at` set iff `CLOSED`; indexes `(tenant_id, detected_at DESC)`, `(tenant_id, severity, detected_at DESC)`, partial `(assignee_id) WHERE status <> 'CLOSED'`, `(integration_id, detected_at)` |
| `incidents` | `number`, `reference` (`INC-000001`), `title`, `severity`, `status`, `assignee_id`, `sla_due_at`, `resolved_at`, `version` | status in lifecycle set; `resolved_at` required for `CLOSED`; indexes `(tenant_id, created_at DESC)`, partial `(tenant_id) WHERE status <> 'CLOSED'` |
| `assets` | `hostname`, `asset_type`, `criticality`, `ip_address INET`, `status`, `last_seen_at` | `UNIQUE (tenant_id, hostname)`; index `(tenant_id, status)` |

### Alert operations and incident management (V4)
| Table / column | Key columns | Constraints / indexes |
|---|---|---|
| `alerts` (new columns) | `disposition`, `resolution_note`, `incident_id` | disposition set iff `CLOSED`; FK `(tenant_id, incident_id) → incidents(tenant_id, id)`; indexes `(tenant_id, status, detected_at DESC)`, partial `(incident_id)` |
| `alert_events` | `alert_id`, `event_type`, `actor_user_id`, `from_value`, `to_value`, `note`, `created_at` | type in (STATUS_CHANGED, ASSIGNED, UNASSIGNED, COMMENT, LINKED_TO_INCIDENT, UNLINKED_FROM_INCIDENT); append-only |
| `incidents` (new columns) | `category`, `created_by`, `resolution_summary`, `closed_at` | category check; `closed_at` set iff `CLOSED`; summary required when `CLOSED` |
| `incident_tasks` | `title`, `status`, `assignee_id`, `due_at`, `completed_at`, `version` | status in (OPEN, IN_PROGRESS, DONE, CANCELLED); `completed_at` set iff `DONE` |
| `incident_evidence` | `kind`, `label`, `value`, `sha256`, `collected_by`, `collected_at` | kind check; `sha256 ~ '^[0-9a-f]{64}$'`; immutable |
| `incident_events` | `event_type`, `actor_user_id`, `summary`, `details JSONB` | append-only timeline |
| `containment_actions` | `action_type`, `target`, `reason`, `status`, `requested_by`, `decided_by`, `executed_by`, `simulated`, `version` | type and status checks; **`decided_by <> requested_by`** (four-eyes); decision and execution timestamps consistent with status |

Every V4 child table references its parent with a composite key `(tenant_id, parent_id)`, so the database rejects a
row whose parent belongs to another tenant.

### Investigations (V5) and threat intelligence (V6)
| Table | Key columns | Constraints / indexes |
|---|---|---|
| `investigations` | `reference` (INV-…), `title`, `hypothesis`, `status`, `priority`, `verdict`, `conclusion`, `owner_id`, `concluded_at`, `version` | status/priority/verdict checks; **CONCLUDED ⇔ verdict + conclusion + concluded_at** |
| `investigation_alerts`, `investigation_incidents`, `investigation_indicators` | `investigation_id`, target id, `linked_by`, `linked_at` | PK (investigation, target); composite tenant FKs on both sides |
| `investigation_observables` | `type`, `value` (normalised), `note`, `added_by` | `UNIQUE (investigation_id, type, value)`; lookup index `(tenant_id, type, value)` |
| `investigation_relationships` | `source_id`, `target_id`, `relation` | FKs `(investigation_id, source/target_id)` → same investigation, `ON DELETE CASCADE`; no self-links; unique per relation |
| `investigation_evidence`, `investigation_notes`, `investigation_events` | as incidents | immutable / append-only |
| `threat_actors`, `campaigns` | name (unique per tenant, case-insensitive), aliases JSONB, motivation, sophistication / status, objective, dates | first_seen ≤ last_seen |
| `indicators` | `type`, `value`, `hash_algorithm`, `reputation`, `confidence`, `score_source`, `status`, `tlp`, `tags` JSONB, `actor_id`, `campaign_id`, seen/expiry/enriched dates | `UNIQUE (tenant_id, type, value)`; hash algorithm set iff FILE_HASH; scores 0–100 |
| `indicator_enrichments` | `provider`, `verdict`, `score`, `summary`, `details` JSONB, **`simulated`** | append-only history |
| `indicator_alerts`, `intel_report_indicators` | association rows | composite tenant FKs |
| `intel_reports` | `reference` (TIR-…), `title`, `summary`, `body`, `tlp`, `status`, `published_at` | PUBLISHED ⇔ published_at, and needs summary + body |

### Telemetry (V7), detection engineering (V8) and threat hunting (V9)
| Table | Key columns | Constraints / indexes |
|---|---|---|
| `telemetry_events` | `occurred_at`, `event_type`, `sensor`, host/user, IPs (INET), port, bytes, process/command line/parent, file, DNS, sign-in outcome/method, **`simulated`** | `CHECK (simulated)`; type/action/outcome/port checks; `(tenant_id, occurred_at)` and `(tenant_id, event_type, occurred_at)` indexes |
| `attack_tactics`, `attack_techniques`, `attack_technique_tactics` | ATT&CK ids and names; sub-technique → parent | id formats checked; a sub-technique's parent is its technique |
| `detection_rules` | `reference` (DET-…), `name`, `status`, `latest_version`, `deployed_version`, `deployed_by/at`, `last_evaluated_at`, `version` | name unique per tenant (case-insensitive); ACTIVE/DISABLED ⇒ deployed; DRAFT ⇒ never deployed; deployed ≤ latest |
| `detection_rule_versions` | `version_no`, `query`, `group_by` JSONB, `threshold`, `window_minutes`, `severity`, `change_note` | `UNIQUE (rule_id, version_no)`; **UPDATE/DELETE refused by trigger** |
| `detection_rule_test_cases`, `detection_rule_tests` | event JSON + expectation; per-run cases, backtest window/matches/alerts/samples | a run only passes with ≥ 1 case and all passing (CHECK) |
| `detection_alerts` | `alert_id`, `rule_id`, `version_no`, `group_key`, counts, window | index `(rule_id, group_key, created_at)` for suppression |
| `hunts` | `reference` (HNT-…), `title`, `hypothesis`, `query`, `status`, `outcome`, `conclusion`, `last_run_at`, `version` | **CONCLUDED ⇔ outcome + conclusion + concluded_at** |
| `hunt_runs` | query as run, window, `match_count`, `aggregated`, `truncated`, `results` JSONB | ≤ 100 snapshot rows; from < to |
| `hunt_alerts`, `hunt_investigations`, `hunt_rules`, `hunt_techniques` | association rows | composite tenant FKs; `event_id` only for RAISED alerts |
| `detection_rule_events`, `hunt_events` | timeline | append-only |

### Integrations (V10) and playbooks (V11)
| Table | Key columns | Constraints / indexes |
|---|---|---|
| `integrations` (extended) | `connector_type`, `config` JSONB, `secret_ciphertext` (AES-GCM, `v1:`), `secret_fields`, `ingest_token_hash` (SHA-256), `ingest_token_hint`, `enabled`, `health_*`, `consecutive_failures`, `events_ingested`, `alerts_ingested`, `version` | **`CHECK (simulated)`**; type `^SIM_`; disabled ⇒ status DISABLED; unique token hash; `(tenant_id, id)` unique |
| `integration_health_checks` | `status`, `latency_ms`, `message`, `simulated`, `checked_by` (NULL = scheduled) | index `(integration_id, checked_at)` |
| `integration_ingest_batches` | `channel` PUSH/PULL, `received`, `events_stored`, `alerts_raised`, `rejected`, `errors` JSONB (≤ 20) | stored + raised + rejected = received |
| `playbooks` | `reference` (PBK-…), `status`, `trigger_type`, `trigger_conditions` JSONB, `steps` JSONB (≤ 20), `max_runs_per_hour`, `version` | name unique per tenant; ACTIVE ⇒ ≥ 1 step |
| `playbook_runs` | `reference` (RUN-…), `status`, `trigger_type`, `alert_id`, `context` and `steps` (snapshots), `started_by`, `error` | finished ⇔ `finished_at`; ALERT runs have an alert and no starter |
| `playbook_run_steps` | `status`, `attempts`/`max_attempts` (≤ 5), `next_attempt_at`, `output`, `error`, `decided_by`, `decision_note` | RETRY_WAIT ⇔ `next_attempt_at`; deciders only on APPROVAL steps |
| `playbook_step_attempts` | `attempt_no`, `success`, `retryable`, `message`, `simulated`, timing | unique per step and number; append-only |

### Assets and exposure (V12, V13), reports (V14), administration (V15)
| Table | Key columns | Constraints / indexes |
|---|---|---|
| `assets` (extended) | `reference` (AST-…), ownership, `environment`, `data_classification`, `internet_facing`, `tags`, `source`, `risk_score`, `retired_at`, `version` | lower-case host name; retired ⇔ `retired_at`; `(tenant_id, id)` unique; indexes on IP, risk, tags (GIN) |
| `asset_links` | `asset_id` + exactly one of `alert_id`/`incident_id`/`investigation_id`, `origin` MANUAL/AUTOMATIC, `linked_by` | `num_nonnulls = 1`; composite tenant FKs; unique per pair |
| `asset_events` | `event_type`, `details` JSONB | append-only |
| `asset_discovery_runs` / `_results` | `reference` (DSC-…), `source`, `scope`, counts · `outcome` NEW/MATCHED, `review_status` | **`CHECK (simulated)`**; found = new + matched; review state machine as a CHECK |
| `vulnerabilities` | `external_id` (CVE-/SYN-), `cvss_score`, `severity`, `known_exploited`, `affected_types` | severity = CVSS band; unique per tenant |
| `exposures` | `reference` (EXP-…), `kind`, `status`, `risk_score`, `risk_factors` JSONB, `due_at`, acceptance and resolution columns, `version` | one live exposure per asset and vulnerability (partial unique); closed ⇔ resolved with a note; accepted ⇔ until + who + why |
| `exposure_events`, `exposure_scans` | history · `reference` (SCN-…), counts | append-only · **`CHECK (simulated)`** |
| `report_definitions` | `reference` (RPT-…), `report_type`, `parameters` JSONB, `schedule`, `schedule_hour`, `schedule_day`, `next_run_at`, `shared`, `version` | schedule/day consistency; scheduled ⇔ next run; name unique per tenant |
| `report_runs` | `reference` (REP-…), `trigger_type`, `status`, period, `result` JSONB snapshot, `error` | succeeded ⇔ result, failed ⇔ error; manual runs have a user |
| `dashboards` | `widgets` JSONB (≤ 12), `shared`, `version` | name unique per owner |
| `password_tokens` | `purpose` ACTIVATION/RESET, `token_hash` (SHA-256), `expires_at`, `used_at`, `revoked_at` | unique hash; used and revoked exclusive |
| `roles` (extended) | `tenant_id` (NULL = system role), `version` | system codes unique; custom codes `CUSTOM_…` unique per tenant; trigger on `user_roles` refuses other tenants' roles |
| `tenants` (extended) | `environment`, `password_min_length` (12–64), `operator`, `suspended_at`, `suspended_reason`, `version` | suspended ⇔ date + reason; the operator tenant is always ACTIVE |
| `users` (extended) | `status` adds INVITED; `security_version` (V16) | `security_version >= 0` |

### Security and multi-instance operation (V16)
| Table | Key columns | Constraints / indexes |
|---|---|---|
| `scheduler_locks` | `name` (one row per background job), `locked_until`, `locked_at`, `locked_by`, `last_finished_at`, `last_outcome` | PK name; outcome SUCCEEDED/FAILED |
| `rate_limit_buckets` | `bucket_key` (scope + SHA-256 prefix), `window_start`, `hits` | UNLOGGED; PK key; purged after an hour |
| `audit_logs` (trigger) | | UPDATE, DELETE and TRUNCATE refused; only clearing `actor_user_id` is allowed |

## Dashboard metric definitions
| Metric | Definition (tenant-scoped, UTC) |
|---|---|
| Total alerts (24h) | alerts with `detected_at` in the last 24h; change % vs the previous 24h |
| Critical alerts (24h) | same, `severity = CRITICAL` |
| Open incidents | `status <> CLOSED`; plus the number opened in the last 24h |
| Monitored assets | `status = ACTIVE` |
| MTTD | mean `detected_at − occurred_at` for alerts detected in the last 30 days |
| MTTR | mean `resolved_at − created_at` for incidents resolved in the last 30 days |
| SLA compliance | % of incidents resolved in the last 30 days with `resolved_at <= sla_due_at` |
| Analyst workload | open alerts + open incidents per active user holding `alerts.assign` |
| Integration health | status, last event and alerts in the last 24h per integration |

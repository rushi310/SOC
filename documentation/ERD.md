# CyberSOC Enterprise: Entity-relationship diagrams

> Generated from the live schema after all Flyway migrations (V1–V18): 76 tables. Column details, constraints and
> indexes: [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md). Each diagram shows keys and the columns that drive behaviour.

**Conventions for every diagram**

- Every business table has `tenant_id` → `tenants`. Child rows reference their parent with a composite
  `(tenant_id, parent_id)` foreign key, so the database itself refuses a row that links two tenants.
- `users` are referenced by many tables (actor, assignee, owner, creator). Those edges are drawn only in the
  identity diagram, to keep the others readable.
- `*_events` tables are append-only histories. `audit_logs` is append-only by trigger (V16).

## Identity, tenancy and audit

```mermaid
erDiagram
    audit_logs {
        uuid id PK
        uuid tenant_id FK
        uuid actor_user_id FK
        varchar action
    }
    password_tokens {
        uuid id PK
        uuid tenant_id FK
        uuid user_id FK
        uuid created_by FK
    }
    permissions {
        uuid id PK
        varchar code
    }
    refresh_sessions {
        uuid id PK
        uuid user_id FK
        uuid replaced_by_id FK
    }
    role_permissions {
        uuid role_id FK
        uuid permission_id FK
    }
    roles {
        uuid id PK
        varchar code
        varchar name
        uuid tenant_id FK
        bigint version
    }
    tenants {
        uuid id PK
        varchar name
        varchar status
        bigint version
    }
    user_roles {
        uuid user_id FK
        uuid role_id FK
    }
    users {
        uuid id PK
        uuid tenant_id FK
        varchar email
        varchar status
        timestamptz locked_until
        bigint version
        bigint security_version
    }
    permissions ||--o{ role_permissions : "permission_id"
    refresh_sessions ||--o{ refresh_sessions : "replaced_by_id"
    roles ||--o{ role_permissions : "role_id"
    roles ||--o{ user_roles : "role_id"
    users ||--o{ audit_logs : "actor_user_id"
    users ||--o{ password_tokens : "created_by"
    users ||--o{ password_tokens : "user_id"
    users ||--o{ refresh_sessions : "user_id"
    users ||--o{ user_roles : "user_id"
```

## Alerts and incidents

```mermaid
erDiagram
    alert_events {
        uuid id PK
        uuid tenant_id FK
        uuid alert_id FK
        uuid actor_user_id FK
    }
    alerts {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        varchar title
        varchar severity
        varchar status
        uuid integration_id FK
        uuid assignee_id FK
        smallint risk_score
        bigint version
        uuid incident_id FK
    }
    containment_actions {
        uuid id PK
        uuid tenant_id FK
        uuid incident_id FK
        varchar status
        uuid requested_by FK
        uuid decided_by FK
        uuid executed_by FK
        bigint version
    }
    incident_events {
        uuid id PK
        uuid tenant_id FK
        uuid incident_id FK
        uuid actor_user_id FK
    }
    incident_evidence {
        uuid id PK
        uuid tenant_id FK
        uuid incident_id FK
        uuid collected_by FK
    }
    incident_tasks {
        uuid id PK
        uuid tenant_id FK
        uuid incident_id FK
        varchar title
        varchar status
        uuid assignee_id FK
        uuid created_by FK
        bigint version
    }
    incidents {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        varchar title
        varchar severity
        varchar status
        uuid assignee_id FK
        bigint version
        uuid created_by FK
    }
    alerts ||--o{ alert_events : "alert_id"
    incidents ||--o{ alerts : "incident_id"
    incidents ||--o{ containment_actions : "incident_id"
    incidents ||--o{ incident_events : "incident_id"
    incidents ||--o{ incident_evidence : "incident_id"
    incidents ||--o{ incident_tasks : "incident_id"
    integrations ||--o{ alerts : "integration_id"
```

## Investigations and threat intelligence

```mermaid
erDiagram
    campaigns {
        uuid id PK
        uuid tenant_id FK
        varchar name
        uuid actor_id FK
        varchar status
        uuid created_by FK
        bigint version
    }
    indicator_alerts {
        uuid tenant_id FK
        uuid indicator_id FK
        uuid alert_id FK
        uuid linked_by FK
    }
    indicator_enrichments {
        uuid id PK
        uuid tenant_id FK
        uuid indicator_id FK
        uuid requested_by FK
    }
    indicators {
        uuid id PK
        uuid tenant_id FK
        varchar status
        uuid actor_id FK
        uuid campaign_id FK
        uuid created_by FK
        bigint version
    }
    intel_report_indicators {
        uuid tenant_id FK
        uuid report_id FK
        uuid indicator_id FK
    }
    intel_reports {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        varchar title
        varchar status
        uuid actor_id FK
        uuid campaign_id FK
        uuid author_id FK
        bigint version
    }
    investigation_alerts {
        uuid tenant_id FK
        uuid investigation_id FK
        uuid alert_id FK
        uuid linked_by FK
    }
    investigation_events {
        uuid id PK
        uuid tenant_id FK
        uuid investigation_id FK
        uuid actor_user_id FK
    }
    investigation_evidence {
        uuid id PK
        uuid tenant_id FK
        uuid investigation_id FK
        uuid collected_by FK
    }
    investigation_incidents {
        uuid tenant_id FK
        uuid investigation_id FK
        uuid incident_id FK
        uuid linked_by FK
    }
    investigation_indicators {
        uuid tenant_id FK
        uuid investigation_id FK
        uuid indicator_id FK
        uuid linked_by FK
    }
    investigation_notes {
        uuid id PK
        uuid tenant_id FK
        uuid investigation_id FK
        uuid author_id FK
    }
    investigation_observables {
        uuid id PK
        uuid tenant_id FK
        uuid investigation_id FK
        uuid added_by FK
    }
    investigation_relationships {
        uuid id PK
        uuid tenant_id FK
        uuid investigation_id FK
        uuid source_id FK
        uuid target_id FK
        uuid created_by FK
    }
    investigations {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        varchar title
        varchar status
        uuid owner_id FK
        uuid created_by FK
        bigint version
    }
    threat_actors {
        uuid id PK
        uuid tenant_id FK
        varchar name
        uuid created_by FK
        bigint version
    }
    alerts ||--o{ indicator_alerts : "alert_id"
    alerts ||--o{ investigation_alerts : "alert_id"
    campaigns ||--o{ indicators : "campaign_id"
    campaigns ||--o{ intel_reports : "campaign_id"
    incidents ||--o{ investigation_incidents : "incident_id"
    indicators ||--o{ indicator_alerts : "indicator_id"
    indicators ||--o{ indicator_enrichments : "indicator_id"
    indicators ||--o{ intel_report_indicators : "indicator_id"
    indicators ||--o{ investigation_indicators : "indicator_id"
    intel_reports ||--o{ intel_report_indicators : "report_id"
    investigation_observables ||--o{ investigation_relationships : "investigation_id"
    investigation_observables ||--o{ investigation_relationships : "source_id"
    investigation_observables ||--o{ investigation_relationships : "target_id"
    investigations ||--o{ investigation_alerts : "investigation_id"
    investigations ||--o{ investigation_events : "investigation_id"
    investigations ||--o{ investigation_evidence : "investigation_id"
    investigations ||--o{ investigation_incidents : "investigation_id"
    investigations ||--o{ investigation_indicators : "investigation_id"
    investigations ||--o{ investigation_notes : "investigation_id"
    investigations ||--o{ investigation_observables : "investigation_id"
    investigations ||--o{ investigation_relationships : "investigation_id"
    threat_actors ||--o{ campaigns : "actor_id"
    threat_actors ||--o{ indicators : "actor_id"
    threat_actors ||--o{ intel_reports : "actor_id"
```

## Telemetry, detection and hunting

```mermaid
erDiagram
    attack_tactics {
        varchar id PK
        varchar name
    }
    attack_technique_tactics {
        varchar technique_id FK
        varchar tactic_id FK
    }
    attack_techniques {
        varchar id PK
        varchar name
        varchar parent_id FK
    }
    detection_alerts {
        uuid tenant_id FK
        uuid alert_id FK
        uuid rule_id FK
        integer version_no FK
    }
    detection_rule_events {
        uuid id PK
        uuid tenant_id FK
        uuid rule_id FK
        uuid actor_user_id FK
    }
    detection_rule_techniques {
        uuid tenant_id FK
        uuid rule_id FK
        varchar technique_id FK
    }
    detection_rule_test_cases {
        uuid id PK
        uuid tenant_id FK
        uuid rule_id FK
        varchar name
        uuid created_by FK
    }
    detection_rule_tests {
        uuid id PK
        uuid tenant_id FK
        uuid rule_id FK
        integer version_no FK
        uuid run_by FK
    }
    detection_rule_versions {
        uuid id PK
        uuid tenant_id FK
        uuid rule_id FK
        varchar severity
        uuid created_by FK
    }
    detection_rules {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        varchar name
        varchar status
        uuid owner_id FK
        uuid created_by FK
        uuid deployed_by FK
        bigint version
    }
    hunt_alerts {
        uuid tenant_id FK
        uuid hunt_id FK
        uuid alert_id FK
        uuid linked_by FK
    }
    hunt_events {
        uuid id PK
        uuid tenant_id FK
        uuid hunt_id FK
        uuid actor_user_id FK
    }
    hunt_investigations {
        uuid tenant_id FK
        uuid hunt_id FK
        uuid investigation_id FK
        uuid linked_by FK
    }
    hunt_rules {
        uuid tenant_id FK
        uuid hunt_id FK
        uuid rule_id FK
        uuid created_by FK
    }
    hunt_runs {
        uuid id PK
        uuid tenant_id FK
        uuid hunt_id FK
        uuid run_by FK
    }
    hunt_techniques {
        uuid tenant_id FK
        uuid hunt_id FK
        varchar technique_id FK
    }
    hunts {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        varchar title
        varchar status
        uuid owner_id FK
        uuid created_by FK
        bigint version
    }
    telemetry_events {
        uuid id PK
        uuid tenant_id FK
        varchar action
    }
    alerts ||--o{ detection_alerts : "alert_id"
    alerts ||--o{ hunt_alerts : "alert_id"
    attack_tactics ||--o{ attack_technique_tactics : "tactic_id"
    attack_techniques ||--o{ attack_technique_tactics : "technique_id"
    attack_techniques ||--o{ attack_techniques : "parent_id"
    attack_techniques ||--o{ detection_rule_techniques : "technique_id"
    attack_techniques ||--o{ hunt_techniques : "technique_id"
    detection_rule_versions ||--o{ detection_alerts : "rule_id"
    detection_rule_versions ||--o{ detection_alerts : "version_no"
    detection_rule_versions ||--o{ detection_rule_tests : "rule_id"
    detection_rule_versions ||--o{ detection_rule_tests : "version_no"
    detection_rules ||--o{ detection_alerts : "rule_id"
    detection_rules ||--o{ detection_rule_events : "rule_id"
    detection_rules ||--o{ detection_rule_techniques : "rule_id"
    detection_rules ||--o{ detection_rule_test_cases : "rule_id"
    detection_rules ||--o{ detection_rule_tests : "rule_id"
    detection_rules ||--o{ detection_rule_versions : "rule_id"
    detection_rules ||--o{ hunt_rules : "rule_id"
    hunts ||--o{ hunt_alerts : "hunt_id"
    hunts ||--o{ hunt_events : "hunt_id"
    hunts ||--o{ hunt_investigations : "hunt_id"
    hunts ||--o{ hunt_rules : "hunt_id"
    hunts ||--o{ hunt_runs : "hunt_id"
    hunts ||--o{ hunt_techniques : "hunt_id"
    investigations ||--o{ hunt_investigations : "investigation_id"
```

## Integrations and automation

```mermaid
erDiagram
    integration_health_checks {
        uuid id PK
        uuid tenant_id FK
        uuid integration_id FK
        varchar status
        uuid checked_by FK
    }
    integration_ingest_batches {
        uuid id PK
        uuid tenant_id FK
        uuid integration_id FK
    }
    integrations {
        uuid id PK
        uuid tenant_id FK
        varchar name
        varchar status
        uuid created_by FK
        bigint version
    }
    playbook_run_steps {
        uuid id PK
        uuid tenant_id FK
        uuid run_id FK
        varchar name
        varchar status
        uuid decided_by FK
        bigint version
    }
    playbook_runs {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        uuid playbook_id FK
        uuid alert_id FK
        varchar status
        uuid started_by FK
        bigint version
    }
    playbook_step_attempts {
        uuid id PK
        uuid tenant_id FK
        uuid run_step_id FK
    }
    playbooks {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        varchar name
        varchar status
        uuid created_by FK
        bigint version
    }
    alerts ||--o{ playbook_runs : "alert_id"
    integrations ||--o{ integration_health_checks : "integration_id"
    integrations ||--o{ integration_ingest_batches : "integration_id"
    playbook_run_steps ||--o{ playbook_step_attempts : "run_step_id"
    playbook_runs ||--o{ playbook_run_steps : "run_id"
    playbooks ||--o{ playbook_runs : "playbook_id"
```

## Assets and exposure

```mermaid
erDiagram
    asset_discovery_results {
        uuid id PK
        uuid tenant_id FK
        uuid run_id FK
        uuid asset_id FK
        uuid reviewed_by FK
    }
    asset_discovery_runs {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        uuid started_by FK
    }
    asset_events {
        uuid id PK
        uuid tenant_id FK
        uuid asset_id FK
        uuid actor_user_id FK
    }
    asset_links {
        uuid id PK
        uuid tenant_id FK
        uuid asset_id FK
        uuid alert_id FK
        uuid incident_id FK
        uuid investigation_id FK
        uuid linked_by FK
    }
    assets {
        uuid id PK
        uuid tenant_id FK
        varchar status
        varchar reference
        uuid owner_id FK
        smallint risk_score
        uuid created_by FK
        bigint version
    }
    exposure_events {
        uuid id PK
        uuid tenant_id FK
        uuid exposure_id FK
        uuid actor_user_id FK
    }
    exposure_scans {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        uuid asset_id FK
        uuid started_by FK
    }
    exposures {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        uuid asset_id FK
        uuid vulnerability_id FK
        varchar title
        varchar severity
        varchar status
        smallint risk_score
        uuid assignee_id FK
        uuid accepted_by FK
        uuid created_by FK
        bigint version
    }
    vulnerabilities {
        uuid id PK
        uuid tenant_id FK
        varchar title
        varchar severity
        uuid created_by FK
        bigint version
    }
    alerts ||--o{ asset_links : "alert_id"
    asset_discovery_runs ||--o{ asset_discovery_results : "run_id"
    assets ||--o{ asset_discovery_results : "asset_id"
    assets ||--o{ asset_events : "asset_id"
    assets ||--o{ asset_links : "asset_id"
    assets ||--o{ exposure_scans : "asset_id"
    assets ||--o{ exposures : "asset_id"
    exposures ||--o{ exposure_events : "exposure_id"
    incidents ||--o{ asset_links : "incident_id"
    investigations ||--o{ asset_links : "investigation_id"
    vulnerabilities ||--o{ exposures : "vulnerability_id"
```

## Reports, dashboards and platform

```mermaid
erDiagram
    dashboards {
        uuid id PK
        uuid tenant_id FK
        varchar name
        uuid owner_id FK
        bigint version
    }
    playbook_run_work {
        uuid run_id PK
        uuid tenant_id
        uuid initiated_by
        uuid actor_user_id
        timestamptz due_at
        timestamptz progress_at
        integer failures
        uuid lease_token
        timestamptz lease_until
    }
    playbook_action_executions {
        uuid id PK
        uuid tenant_id
        uuid run_id
        uuid run_step_id
        integer attempt_no
        integer generation
        varchar safety
        varchar idempotency_key
        varchar status
        uuid claim_token
        timestamptz deadline_at
        varchar resolution
        uuid resolved_by
    }
    playbook_automation_stops {
        uuid tenant_id PK
        boolean stopped
        varchar reason
        uuid changed_by
        timestamptz changed_at
    }
    outbox_events {
        uuid id PK
        bigint seq
        uuid tenant_id FK
        varchar event_type
        integer event_version
        uuid aggregate_id
        varchar dedupe_key
        varchar correlation_id
        jsonb payload
        timestamptz occurred_at
        timestamptz created_at
    }
    outbox_deliveries {
        uuid event_id PK
        varchar consumer PK
        varchar status
        integer attempts
        timestamptz next_attempt_at
        uuid claim_token
        varchar last_error
        timestamptz completed_at
    }
    outbox_events ||--o{ outbox_deliveries : "event_id"
    rate_limit_buckets {
        varchar bucket_key
        integer hits
    }
    report_definitions {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        varchar name
        uuid owner_id FK
        bigint version
    }
    report_runs {
        uuid id PK
        uuid tenant_id FK
        varchar reference
        uuid report_id FK
        varchar status
        uuid generated_by FK
    }
    scheduler_locks {
        varchar name
        timestamptz locked_until
    }
    report_definitions ||--o{ report_runs : "report_id"
```

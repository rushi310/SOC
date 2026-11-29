# Project summary

**CyberSOC Enterprise** is a multi-tenant security operations platform built as a portfolio project. It covers the work of a
SOC from alert triage to reporting, on synthetic data with simulated integrations.

| | |
|---|---|
| **Stack** | Angular 14, TypeScript, Angular Material, Chart.js · Java 21, Spring Boot 4.1, Spring Security, JPA + SQL read models, Flyway · PostgreSQL 16 · Docker, Nginx |
| **Scale** | 255 API operations, 73 tables, 17 migrations, 15 lazy-loaded features, 35 permissions, 8 system roles |
| **Tests** | 237 unit, 221 integration (real PostgreSQL), 228 Angular specs, 28 browser end-to-end checks |
| **Runs** | Locally, and as a hardened production-like Docker stack |
| **Prepared, not deployed** | Kubernetes manifests, AWS Terraform, GitHub Actions workflows (validated; never applied or run) |

**In one sentence:** a SOC platform whose security model (immediate token revocation, tenant isolation, four-eyes
approval, append-only audit) is enforced on the server and in the database, and covered by tests.

**In three sentences:** CyberSOC lets analysts triage alerts, run incidents and investigations, hunt in telemetry, build and
test detection rules, automate response with approved playbooks, and track asset exposure, all scoped to their organisation
and role. The backend is a modular monolith on PostgreSQL that also coordinates several API instances without extra
infrastructure. Integrations are simulated by design behind real contracts.

**Not claimed:** production use, real customer data, real integrations, a cloud deployment, a load test beyond a laptop
smoke test, or third-party security testing.

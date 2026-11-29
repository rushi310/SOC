# Resume bullets

Pick three to five. Each is backed by code in this repository. Say "portfolio project", and keep the limits: simulated
integrations, synthetic data, no cloud deployment.

## Full-stack
- Built a multi-tenant security operations platform (Angular 14, Spring Boot 3.5 / Java 21, PostgreSQL 16) with 255 API
  operations, 71 tables and 15 lazy-loaded feature modules, covering alerts, incidents, hunting, detection and reporting.
- Cut the initial Angular bundle by 34% (729 to 482 kB) by removing Angular Material from the application shell, and
  enforced the result with a build budget.

## Backend and security
- Designed JWT authentication with rotating refresh tokens, reuse detection and immediate revocation through a per-user
  security version checked on every request.
- Enforced tenant isolation with token-derived tenant predicates and composite foreign keys, verified by cross-tenant
  integration tests.
- Implemented role-based access control with 35 permissions and custom roles, and an automated test that checks
  authentication on every API endpoint.
- Found and fixed a trusted-proxy flaw that let clients spoof their IP address to bypass sign-in rate limits.
- Coordinated background jobs and rate limits across API replicas with PostgreSQL leases and shared counters.

## Testing
- Wrote 229 unit and 202 integration tests (Testcontainers, PostgreSQL 16), 228 Angular specs and a 28-check browser
  end-to-end suite against a containerised stack.

## DevOps
- Containerised the platform with non-root, read-only images, health checks and a strict Content-Security-Policy.
- Authored Kubernetes (Kustomize) manifests, AWS Terraform modules and GitHub Actions workflows, validated with
  kubeconform, `terraform validate` and actionlint. *(Not deployed or run: do not write "deployed to AWS/Kubernetes" or
  "CI/CD pipeline in production".)*

## Detection engineering
- Built a detection-as-code workflow with immutable rule versions, test cases, backtests, a deploy gate and MITRE ATT&CK
  coverage over synthetic telemetry.

## Be ready to explain
| Claim | Expect to be asked |
|---|---|
| Immediate revocation | Why not just short tokens? What happens on another replica? (≤ 5 s cache) |
| Tenant isolation | Why no row-level security? |
| PostgreSQL leases | What if clocks drift, or a job outlives its lease? |
| p95 33 ms | 20 virtual users on a laptop; not a capacity claim |
| Security scans | Which ones ran, and that dependency and image scans report open findings |
| Use of AI assistance | Commits carry a `Co-Authored-By: Claude` line. Be open about how you worked and what you decided and reviewed |

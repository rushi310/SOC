# CyberSOC Enterprise: Deployment and Operations

> Status: final (Batch 9). **Verified by running:** the Docker stack on one host, with both profiles. **Validated only:**
> Kubernetes (`kubeconform`) and Terraform (`terraform validate`), never applied. **Never run:** the GitHub workflows.
> External integrations stay SIMULATED in every environment.

## 1. Environments and profiles

| Where | How it runs | Spring profiles | Data |
|---|---|---|---|
| Developer laptop | `ng serve` + `./mvnw spring-boot:run` + `docker-compose.yml` (PostgreSQL only) | `local` (default) | synthetic seed, simulators on |
| Production-like, one host | `infrastructure/docker/docker-compose.prod.yml` (PostgreSQL + API + Nginx) | `prod` or `prod,demo` | empty + bootstrap, or synthetic seed |
| CI end-to-end | same compose file, throwaway credentials per run | `prod,demo` | synthetic seed |
| Staging (Kubernetes) | `infrastructure/kubernetes/overlays/staging` on EKS | `prod,demo` | synthetic seed |
| Production (Kubernetes) | `infrastructure/kubernetes/overlays/production` on EKS | `prod` | real data, no seed |

* `prod`: no Swagger, Actuator on the separate management port 8081, JSON (ECS) logs, `X-Forwarded-*` trusted only
  from private proxy addresses, no seed, no simulators.
* `demo` (only together with `prod`): adds the synthetic seed (demo users, password from `DEMO_USER_PASSWORD`) and
  the SIMULATED connectors, detection engine, playbooks, exposure maintenance and report scheduler. Never with real data.

## 2. Configuration

Every secret comes from the environment; no profile has a secret default, and startup fails naming the missing
variable (`RequiredConfigurationCheck`).

| Variable | Required | Purpose |
|---|---|---|
| `DB_URL`, `DB_USERNAME`, `DB_PASSWORD` | yes | PostgreSQL 16 (`jdbc:postgresql://host:5432/cybersoc?sslmode=verify-full` on RDS) |
| `JWT_SECRET` | yes | HS256 key for access tokens, ≥ 32 bytes (`openssl rand -hex 32`) |
| `JWT_SECRET_PREVIOUS` | no | Previous key during a rotation (see §7) |
| `JWT_RSA_PUBLIC_KEYS` | no | RSA **public** keys whose RS256 tokens are accepted ([JWT_KEYS.md](JWT_KEYS.md)). Empty = RS256 refused. Protect like a secret |
| `JWT_REVOKED_KIDS` | no | Key ids that are refused at once |
| `CONNECTOR_SECRET_KEY` | no | AES key for stored connector secrets (connectors are simulated) |
| `DEMO_USER_PASSWORD` | `demo` only | Password of the synthetic demo users (stored as BCrypt) |
| `CYBERSOC_BOOTSTRAP_OWNER_EMAIL` | first start of `prod` | Creates the operator organisation and its owner (§5) |
| `CYBERSOC_PUBLIC_URL` | with bootstrap | Base URL printed in the bootstrap activation link |
| `SPRING_PROFILES_ACTIVE` | yes | `prod` or `prod,demo` |
| `MANAGEMENT_PORT` | no (8081) | Actuator / Prometheus port; never exposed publicly |
| `SERVER_TOMCAT_REMOTEIP_INTERNAL_PROXIES` | no | Regex of proxies allowed to set `X-Forwarded-For` (default: private, loopback, link-local) |
| `CYBERSOC_SECURITY_REFRESH_TOKEN_COOKIE_SECURE` | no (true) | `false` only for plain-HTTP tests on localhost |
| `DB_POOL_SIZE` | no (10) | Hikari pool size per replica |
| `CYBERSOC_OUTBOX_PUBLISH_ENABLED`, `CYBERSOC_OUTBOX_DISPATCH_ENABLED` | no (false) | Transactional outbox; switch-on and switch-off order in [OUTBOX.md](OUTBOX.md) |
| `CYBERSOC_PLAYBOOKS_EXECUTION_MODE`, `CYBERSOC_PLAYBOOKS_EMERGENCY_STOP` | no (`isolated`, `false`) | [PLAYBOOK_EXECUTION.md](PLAYBOOK_EXECUTION.md) |

**Upgrade to V17 and rollback:** back up first. V17 and V18 only add tables. An image older than Phase 18 started with the
`demo` or `local` profile refuses a V17 database unless `SPRING_FLYWAY_IGNORE_MIGRATION_PATTERNS=*:missing,*:future` is set
(verified on a disposable database); images from Phase 18 on include this setting.

Tuning without a code change (all optional): `CYBERSOC_SECURITY_SESSION_CHECK_TTL` (5s),
`CYBERSOC_SECURITY_LOGIN_RATE_LIMIT_PER_MINUTE` (10), `CYBERSOC_INTEGRATIONS_INGEST_RATE_LIMIT_PER_MINUTE` (120),
`CYBERSOC_HTTP_MAX_REQUEST_SIZE` (1MB).

## 3. Images

| Image | Build | Runtime |
|---|---|---|
| `cybersoc-api` | `cybersoc/cybersoc-api/Dockerfile`: Maven wrapper on JDK 21, Spring Boot layers extracted | Temurin 21 JRE (Alpine), uid 10001, read-only root FS + `/tmp`, health check `/livez`, ports 8080 (API, probes) and 8081 (metrics) |
| `cybersoc-web` | `cybersoc/cybersoc-angular/Dockerfile`: `npm ci` + production build | `nginx-unprivileged` (uid 101), port 8080, config rendered from `nginx/default.conf.template` |

Nginx (`nginx/`): SPA fallback, `index.html` revalidated on every load, hashed assets cached for a year, CSP and the
other security headers on the SPA, `/api` proxied with `X-Forwarded-For` **replaced** by the peer address (clients
cannot inject one) and the public `Host`/port forwarded (Spring's CORS check compares the browser `Origin` with it),
`/actuator`, Swagger and API docs answer 404, a coarse per-IP limit on sign-in in front of the API's own limiter.

## 4. One host: `docker-compose.prod.yml`

```bash
cd infrastructure/docker
cp .env.prod.example .env.prod          # git-ignored; fill in every value (openssl rand -hex 32)
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build --wait
docker compose -f docker-compose.prod.yml --env-file .env.prod logs -f api
```
* Project name `cybersoc-prod` and its own volume: it never touches the development database.
* Only the web container publishes a port (default `127.0.0.1:8088`). PostgreSQL and the API sit on an `internal`
  network without internet access (the simulated connectors never call out).
* Hardening: `no-new-privileges`, all capabilities dropped, read-only root file systems, tmpfs for scratch space,
  memory limit for the API, health checks gate start-up order (`--wait`).
* TLS: put a TLS-terminating proxy or load balancer in front and keep `COOKIE_SECURE=true`.
* Stop: `docker compose -f docker-compose.prod.yml --env-file .env.prod down` (add `-v` only to delete the data).

## 5. First start of an empty production database

With the `prod` profile there are no demo users. Set `CYBERSOC_BOOTSTRAP_OWNER_EMAIL` (and `CYBERSOC_PUBLIC_URL`)
for the first start. The API then, once and under an advisory lock (safe with several replicas):
1. creates the platform operator organisation (`platform`, environment PRODUCTION);
2. creates its owner as INVITED (no password exists anywhere) with the Platform Owner role;
3. prints a single-use activation link (valid 72 h, stored only as a SHA-256 hash) to the API log, and audits
   `PLATFORM_BOOTSTRAPPED`.

Open the link, choose a password, sign in, then invite everyone else from **Administration → Users**. Later starts
log "Bootstrap skipped". If the link expired unused: delete the never-activated owner and the empty organisation
(`DELETE FROM users WHERE email = …; DELETE FROM tenants WHERE slug = 'platform';`, as the database owner) and restart.

## 6. Kubernetes (EKS)

```
infrastructure/kubernetes/
  base/                 Deployments (api 2, web 2), Services, Ingress, HPA, PDB, NetworkPolicies, ConfigMap, ServiceAccount
  components/monitoring ServiceMonitor (port 8081) + PrometheusRule (down, 5xx rate, p95 latency, sign-in failures, DB pool)
  overlays/staging      namespace cybersoc-staging, prod,demo, staging host, ExternalSecret cybersoc/staging/api
  overlays/production   namespace cybersoc, prod, 3 API replicas (PDB 2), ExternalSecret cybersoc/production/api
  deploy.sh             pins image digests, applies, waits for the rollout, rolls back on failure
```
* Pods: non-root, read-only root FS, all capabilities dropped, seccomp `RuntimeDefault`, no service-account token;
  namespaces enforce the `restricted` Pod Security Standard.
* Probes: startup and liveness `/livez`, readiness `/readyz` (includes the database). `preStop` waits 10 s so the
  ingress drains the pod before Spring's graceful shutdown.
* Several API replicas are designed to be safe (tested with simulated replicas in integration tests, not on a cluster): Flyway takes a migration lock, sign-in/password/ingest rate limits are counted in
  PostgreSQL, each background job runs under a lease in `scheduler_locks`, and access-token revocation is checked
  against `users.security_version` (≤ 5 s across replicas, immediate on the replica that made the change).
* NetworkPolicy: default deny; ingress controller → web/api, web → api, monitoring → api:8081, api → PostgreSQL
  (the overlay narrows the CIDR to the database subnets) and DNS. No other egress: enabling a real integration needs
  an explicit, reviewed egress rule.
* The ingress routes `/api` directly to the API (so the API sees the ingress controller as its trusted proxy) and
  everything else to the web pods. Snippet annotations are not used.
* Cluster prerequisites: ingress-nginx, cert-manager (`letsencrypt-staging` / `letsencrypt-production` issuers),
  External Secrets Operator with ClusterSecretStore `aws-secrets-manager`, kube-prometheus-stack.

Render and check locally: `kubectl kustomize infrastructure/kubernetes/overlays/staging`.

## 7. AWS foundation (Terraform)

See [infrastructure/terraform/README.md](../infrastructure/terraform/README.md). Per environment: VPC over three AZs
(public, private and isolated database subnets, NAT, flow logs), EKS with KMS-encrypted secrets and IRSA, RDS
PostgreSQL 16 (private, encrypted, TLS enforced, RDS-managed master password, Multi-AZ and deletion protection in
production), a KMS key, the Secrets Manager entry `cybersoc/<env>/api` with generated keys, the External Secrets IAM
role, and the GitHub OIDC deploy role scoped to one repository environment and one namespace.

After `terraform apply`, create the application database role once with the RDS master credentials:
```sql
CREATE ROLE cybersoc_app LOGIN PASSWORD '<DB_PASSWORD from cybersoc/<env>/api>';
GRANT CONNECT, CREATE ON DATABASE cybersoc TO cybersoc_app;
GRANT CREATE ON SCHEMA public TO cybersoc_app;   -- Flyway creates and owns the tables
```

**Key rotation (JWT):** set `JWT_SECRET_PREVIOUS` to the current key and `JWT_SECRET` to a new one, roll out, wait
15 minutes (access-token lifetime), remove `JWT_SECRET_PREVIOUS`, roll out again. Nobody is signed out. RS256 keys and emergency revocation: [JWT_KEYS.md](JWT_KEYS.md).

## 8. CI/CD (GitHub Actions)

> Not run yet. On the first push, expect the `npm audit` step and the Trivy image scans to fail
> ([TESTING.md](TESTING.md#scans-run-locally-batch-9)); the later jobs depend on them.

| Workflow | Trigger | Jobs |
|---|---|---|
| `ci.yml` | push, pull request | backend `./mvnw verify` (Testcontainers) · frontend specs, production build (bundle budget), `npm audit` · infrastructure (terraform fmt/validate, kustomize + kubeconform, compose config) · images (build, Trivy HIGH/CRITICAL) · e2e (compose stack with throwaway credentials, browser E2E suite, k6 smoke) |
| `security.yml` | push, pull request, weekly | CodeQL (Java, TypeScript) · Gitleaks over the full history · dependency review (PRs) and Trivy filesystem scan (deps, Dockerfiles, Kubernetes, Terraform) · OWASP ZAP baseline against the running stack |
| `deploy.yml` | `v*.*.*` tag or manual | build and push images to GHCR with SBOM and provenance · staging · production behind the `production` environment's required reviewers |

No workflow stores a credential: CI generates throwaway secrets per run, images are pushed with the workflow's
`GITHUB_TOKEN`, and AWS access uses OIDC. The deploy jobs stay skipped until the repository variables
`AWS_DEPLOY_ROLE_ARN`, `AWS_REGION`, `EKS_CLUSTER_STAGING`, `EKS_CLUSTER_PRODUCTION` (and optionally `STAGING_URL`,
`PRODUCTION_URL`) are set. Images are deployed by digest, never by a mutable tag.

## 9. Operations runbook

| Task | How |
|---|---|
| Health | `/livez` (process), `/readyz` (process + database) on port 8080; `/actuator/health` and `/actuator/prometheus` on 8081 |
| Background jobs | Administration → System lists each job, its last run, outcome and the replica that ran it (`scheduler_locks`) |
| Logs | JSON (ECS) on stdout; every line carries `traceId`, which is also the `X-Request-Id` response header and the `traceId` of error bodies |
| Roll back | `kubectl -n <ns> rollout undo deployment/cybersoc-api` (also automatic in `deploy.sh`). Migrations are forward-only: a release that adds a migration must keep working with the previous image for one release |
| Database backups | RDS automated backups (7 days staging, 35 production) + final snapshot on deletion; restore with point-in-time recovery into a new instance and switch `DB_URL` |
| Sign everyone out | Rotate `JWT_SECRET` without `JWT_SECRET_PREVIOUS` (access tokens) and revoke refresh sessions (`UPDATE refresh_sessions SET revoked_at = now() WHERE revoked_at IS NULL`) |
| Suspected account compromise | Administration → Users → Sign out everywhere (immediate), disable, issue a reset link |
| Audit trail | `audit_logs` is append-only in the database (UPDATE/DELETE/TRUNCATE refused by trigger) |

# CyberSOC Enterprise: Security Operations Command Center

Enterprise SOC management platform: Angular 14 SPA + Spring Boot 3.5 (Java 21) modular monolith + PostgreSQL 16.

## Repository layout (monorepo)

```
enterprise-platform/                 ← Git root (remote: github.com/rushi310/SOC)
├── cybersoc/
│   ├── cybersoc-angular/            Angular 14 + Angular Material frontend
│   └── cybersoc-api/                Spring Boot 3.5 / Java 21 API
├── infrastructure/
│   ├── docker/                      docker-compose.yml (PostgreSQL for local dev), docker-compose.prod.yml
│   ├── kubernetes/                  kustomize base + staging/production overlays
│   └── terraform/                   AWS foundation (VPC, EKS, RDS, secrets, GitHub OIDC); not applied
├── performance/k6/                  performance smoke test
├── .github/workflows/               CI, security scanning, deployment
├── documentation/                   ARCHITECTURE.md, DEVELOPMENT_PHASES.md, ...
├── .gitattributes                   line-ending rules (mvnw/*.sh stay LF)
└── .gitignore                       root rules (+ each project keeps its own)
```

`peoplecore/` sits in the same folder on disk but is a **separate project with its own Git repo**. It is ignored here.

## Prerequisites
| Tool | Version | Check |
|---|---|---|
| Node.js / npm | 18+ (tested on 22) | `node -v` |
| Java | 21 | `java -version` |
| Docker Desktop | running | `docker info` |

Maven is not required: use the wrapper `./mvnw` (macOS/Linux/Git Bash) or `mvnw.cmd` (PowerShell/cmd).

## Run locally (3 terminals)

**0. Local secrets (first time only)**

No password, key or credential is committed. Each developer creates their own:
```bash
cd infrastructure/docker
cp .env.example .env            # PowerShell: Copy-Item .env.example .env
```
Edit `infrastructure/docker/.env` (git-ignored) and fill in the empty values, without quotes:

| Variable | Used by | Example generator |
|---|---|---|
| `POSTGRES_PASSWORD` | Docker Compose and the API's local profile | `openssl rand -hex 24` |
| `DEMO_USER_PASSWORD` | Seed: password of the demo accounts on a **new** database (stored only as a BCrypt hash) | choose one you will remember |

The API signs tokens with `JWT_SECRET` (at least 32 bytes). It must be an **environment variable** in the
terminal that runs the API, and is never written to a file in the repository:
```bash
export JWT_SECRET="$(openssl rand -base64 48)"                     # macOS / Linux / Git Bash
```
```powershell
$b = New-Object byte[] 48; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$env:JWT_SECRET = [Convert]::ToBase64String($b)                     # PowerShell (same for any value above)
```
A new `JWT_SECRET` only signs everyone out. Missing or empty values stop Compose and the API at startup
with an error naming the variable.

Optional: `CONNECTOR_SECRET_KEY` (at least 32 characters, environment variable like `JWT_SECRET`) encrypts the
secrets of integrations. Without it everything works, but connector secrets (API keys) cannot be saved. Every
connector is SIMULATED and never contacts a real system.

**1. Database**
```bash
cd infrastructure/docker
docker compose up -d --wait     # waits until PostgreSQL is healthy
```

**2. API** → http://localhost:8080 (same terminal where `JWT_SECRET` is set)
```bash
cd cybersoc/cybersoc-api
./mvnw spring-boot:run          # PowerShell: .\mvnw.cmd spring-boot:run
```
The local profile reads the database settings and `DEMO_USER_PASSWORD` from `infrastructure/docker/.env`;
real environment variables (`DB_URL`, `DB_USERNAME`, `DB_PASSWORD`, `DEMO_USER_PASSWORD`) override it.
Look for `Successfully applied … migrations` and `Started CybersocApiApplication`.

**3. Frontend** → http://localhost:4200
```bash
cd cybersoc/cybersoc-angular
npm install                     # first time / after dependency changes
npm start                       # ng serve with proxy.conf.json (/api → :8080)
```

## Sign in (local demo accounts)
All synthetic, local profile only. The password is the `DEMO_USER_PASSWORD` from your `.env`
at the time the database was first created:

| Email | Role |
|---|---|
| `owner@cybersoc.example` | Platform Owner |
| `manager@cybersoc.example` | SOC Manager |
| `tier1@cybersoc.example` | Tier 1 Analyst |
| `tier2@cybersoc.example` | Tier 2 Incident Responder |
| `hunter@cybersoc.example` | Threat Hunter |
| `detection@cybersoc.example` | Detection Engineer |
| `intel@cybersoc.example` | Threat Intelligence Analyst |
| `auditor@cybersoc.example` | Read-only Auditor |
| `owner@northwind.example`, `analyst@northwind.example` | Platform Owner and Tier 1 of a second, separate demo organisation (tenant isolation) |

The local profile also runs a **simulated** telemetry generator that inserts a synthetic alert every 20 seconds,
an hourly exposure-maintenance job (risk scores, expiring risk acceptances; first run 20 s after start) and the report
scheduler (every minute). Discovery and vulnerability scans are SIMULATED. Nothing is e-mailed: new users get a
one-time activation link from **Administration → Users**, which the administrator hands over.
To start over with freshly seeded data: `docker compose down -v && docker compose up -d --wait`.

## Useful URLs
| URL | What |
|---|---|
| http://localhost:4200 | Angular app |
| http://localhost:8080/swagger-ui.html | API docs (local profile only) |
| http://localhost:8080/api/v1/system/info | API info |
| http://localhost:8080/actuator/health | Health (liveness/readiness) |
| http://localhost:4200/api/v1/system/info | Same API **through the Angular proxy** |

## Tests
```bash
# Frontend (Jasmine/Karma, headless Chrome)
cd cybersoc/cybersoc-angular && npx ng test --watch=false --browsers=ChromeHeadless

# Backend unit + MockMvc
cd cybersoc/cybersoc-api && ./mvnw test

# Backend unit + Testcontainers integration tests (needs Docker running)
cd cybersoc/cybersoc-api && ./mvnw verify
```

## Stop
```bash
# Ctrl+C in the API and Angular terminals, then:
cd infrastructure/docker && docker compose down        # keeps data
docker compose down -v                                  # also deletes the database volume
```

Deployment (containers, Kubernetes, AWS, CI/CD, runbook): [documentation/DEPLOYMENT.md](documentation/DEPLOYMENT.md).

Batch 7 (assets, exposure, reports, administration): [documentation/ASSETS_REPORTS_AND_ADMINISTRATION.md](documentation/ASSETS_REPORTS_AND_ADMINISTRATION.md).

See [documentation/ARCHITECTURE.md](documentation/ARCHITECTURE.md) and
[documentation/DEVELOPMENT_PHASES.md](documentation/DEVELOPMENT_PHASES.md).

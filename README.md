# CyberSOC Enterprise: Security Operations Command Center

Enterprise SOC management platform: Angular 14 SPA + Spring Boot 3.5 (Java 21) modular monolith + PostgreSQL 16.

## Repository layout (monorepo)

```
enterprise-platform/                 ← Git root (remote: github.com/rushi310/SOC)
├── cybersoc/
│   ├── cybersoc-angular/            Angular 14 + Angular Material frontend
│   └── cybersoc-api/                Spring Boot 3.5 / Java 21 API
├── infrastructure/
│   └── docker/                      docker-compose.yml (PostgreSQL for local dev)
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

**1. Database**
```bash
cd infrastructure/docker
cp .env.example .env            # first time only (PowerShell: Copy-Item .env.example .env)
#   then set POSTGRES_PASSWORD in .env (git-ignored), e.g. to the output of: openssl rand -hex 24
docker compose up -d --wait     # waits until PostgreSQL is healthy
```

**2. API** → http://localhost:8080
```bash
cd cybersoc/cybersoc-api
./mvnw spring-boot:run          # PowerShell: .\mvnw.cmd spring-boot:run
```
The local profile reads the database settings from `infrastructure/docker/.env`; environment variables
(`DB_URL`, `DB_USERNAME`, `DB_PASSWORD`) override it. No credential is committed.
Look for `Successfully applied … migrations` and `Started CybersocApiApplication`.

**3. Frontend** → http://localhost:4200
```bash
cd cybersoc/cybersoc-angular
npm install                     # first time / after dependency changes
npm start                       # ng serve with proxy.conf.json (/api → :8080)
```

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

See [documentation/ARCHITECTURE.md](documentation/ARCHITECTURE.md) and
[documentation/DEVELOPMENT_PHASES.md](documentation/DEVELOPMENT_PHASES.md).

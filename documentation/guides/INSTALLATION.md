# Installation

## Prerequisites
| Tool | Needed for | Version (used here) | Check |
|---|---|---|---|
| Docker Desktop or Docker Engine + Compose v2 | Database, integration tests, Docker stack | Compose 5.7 | `docker compose version` |
| Java (JDK) | API | 21 (required) | `java -version` |
| Node.js + npm | Frontend | 18+ (22 used) | `node -v` |
| Chrome | Angular and E2E tests | any recent | |

Maven is not needed (`./mvnw`, or `mvnw.cmd` on Windows). For the Docker stack alone you need only Docker.

## Get the code
```bash
git clone <repository URL> enterprise-platform && cd enterprise-platform
```

## Local secrets
Nothing secret is committed. Create your own file once:
```bash
cd infrastructure/docker && cp .env.example .env       # PowerShell: Copy-Item .env.example .env
```
| Variable | Where | Value |
|---|---|---|
| `POSTGRES_PASSWORD` | `.env` | random, e.g. `openssl rand -hex 24` |
| `DEMO_USER_PASSWORD` | `.env` or environment | password of the demo accounts, used when a **new** database is seeded; must not contain `'` |
| `JWT_SECRET` | environment only | at least 32 bytes |
| `CONNECTOR_SECRET_KEY` | environment, optional | at least 32 characters; without it connector secrets cannot be saved |

```bash
export JWT_SECRET="$(openssl rand -base64 48)"                       # macOS / Linux / Git Bash
```
```powershell
$b = New-Object byte[] 48; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$env:JWT_SECRET = [Convert]::ToBase64String($b)                       # PowerShell
```
A missing value stops Compose or the API at start-up with an error naming the variable.

Next: [Local development](LOCAL_DEVELOPMENT.md) or [Docker](DOCKER.md).

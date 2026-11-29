# Docker

Runs PostgreSQL, the API and the web server as containers. Its own Compose project (`cybersoc-prod`) and volume; it never
touches the development database. Verified locally: `prod,demo` on 2026-11-29, `prod` with bootstrap on 2026-11-28.

## Demo stack (synthetic data)
```bash
cd infrastructure/docker
cp .env.prod.example .env.prod
```
Edit `.env.prod` (git-ignored, no quotes):
| Variable | Demo value |
|---|---|
| `POSTGRES_PASSWORD`, `JWT_SECRET`, `CONNECTOR_SECRET_KEY` | `openssl rand -hex 32` each |
| `SPRING_PROFILES_ACTIVE` | `prod,demo` |
| `DEMO_USER_PASSWORD` | your choice, no `'` |
| `COOKIE_SECURE` | `false` (plain HTTP on localhost only) |

```bash
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build --wait
```
Open http://localhost:8088. The first build downloads dependencies and takes several minutes.

## Empty stack (no demo data)
Use `SPRING_PROFILES_ACTIVE=prod` and set `BOOTSTRAP_OWNER_EMAIL`. Then read the one-time activation link (72 h):
```bash
docker compose -f docker-compose.prod.yml --env-file .env.prod logs api | grep "reset-password#token"
```
The link is a credential until it is used: do not share or store the log line.

## Operate
```bash
C="docker compose -f docker-compose.prod.yml --env-file .env.prod"
$C ps                # health
$C logs -f api       # JSON logs
$C up -d --build     # after a code change
$C down              # stop, keep data
$C down -v           # stop and DELETE this stack's data
```

## What is hardened
Non-root users, read-only root file systems, all capabilities dropped (PostgreSQL keeps the few its entrypoint needs),
`no-new-privileges`, database and API on an internal network, one published port bound to 127.0.0.1, CSP and security
headers, `/actuator` and Swagger not reachable. **TLS is not included:** put a TLS proxy in front and keep
`COOKIE_SECURE=true` for anything beyond localhost.

## Test the stack
```bash
cd cybersoc/cybersoc-angular
E2E_BASE_URL=http://localhost:8088 E2E_PASSWORD=<DEMO_USER_PASSWORD> npm run e2e      # Chrome; set CHROME_PATH if needed
```
Load smoke test: [TESTING.md](../TESTING.md).

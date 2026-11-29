# Local development

Do [Installation](INSTALLATION.md) first. Three terminals:

| # | Command | Result |
|---|---|---|
| 1 | `cd infrastructure/docker && docker compose up -d --wait` | PostgreSQL on 127.0.0.1:5432 |
| 2 | `cd cybersoc/cybersoc-api && ./mvnw spring-boot:run` (with `JWT_SECRET` set) | API on http://localhost:8080 |
| 3 | `cd cybersoc/cybersoc-angular && npm install && npm start` | UI on http://localhost:4200 |

The first API start applies the migrations and the synthetic seed. On an **existing** database it applies every pending
migration, so back it up first if you care about the data.

Sign in with a demo account from the [README](../../README.md#quick-start). On an existing database the password is the
`DEMO_USER_PASSWORD` in force when it was first seeded.

## What runs in the `local` profile
| Job | Interval |
|---|---|
| SIMULATED connectors (events and alerts) | 20 s |
| Playbook retries | 10 s |
| Detection engine, scheduled reports | 60 s |
| Integration health checks (simulated) | 5 min |
| Exposure maintenance (risk scores) | hourly, first run after 20 s |

**Administration → System** shows the last run of each.

## Useful URLs
| URL | What |
|---|---|
| http://localhost:8080/swagger-ui.html | Interactive API docs (`local` only) |
| http://localhost:8080/livez, `/readyz` | Probes |
| http://localhost:4200/api/v1/system/info | API through the Angular proxy |

## Tests and builds
```bash
cd cybersoc/cybersoc-api && ./mvnw test          # unit, no Docker
cd cybersoc/cybersoc-api && ./mvnw verify        # plus integration tests (Docker); stop a running API jar first on Windows
cd cybersoc/cybersoc-angular && npx ng test --watch=false --browsers=ChromeHeadless
cd cybersoc/cybersoc-angular && npx ng build     # production; fails above 550 kB initial
```

## Conventions
- New table or column: a new `V{n}__*.sql` migration. Never edit one that has been applied.
- New endpoint: `@PreAuthorize`, tenant from `CurrentUserProvider`, audit row in the same transaction.
  `EndpointSecurityIT` fails if authentication (any endpoint) or the permission check (GET) is missing.
- New Material module in the UI: import it in the feature, add its theme mixin in `styles.scss`, never in `LayoutModule`.
- New background job: run it through `JobLocks.runExclusive`.

## Stop and reset
```bash
cd infrastructure/docker && docker compose down       # keeps the data
docker compose down -v                                # DELETES the development database
```

## Troubleshooting
| Symptom | Cause |
|---|---|
| "Required configuration … needs JWT_SECRET" | Variable not set in that terminal |
| 429 on sign-in | More than 10 attempts per minute from one address |
| Maven cannot rename the jar (Windows) | The API jar is still running |
| Integration tests cannot find Docker | Docker Desktop is not running |

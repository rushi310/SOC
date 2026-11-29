# Case study: CyberSOC Enterprise

## The problem
SOC analysts work across many tools: alerts in one, cases in another, rules in a third. The project set out to model that
work in one platform, and to treat the platform itself as a target: it holds sensitive data for several organisations.

## Constraints
- Synthetic data only, and no real connector may ever be contacted.
- One deployable backend that a small team could run.
- Every feature must respect role, tenant and audit rules on the server.

## Approach
Nine batches of two phases (the first also covered planning, the last documentation), each with a design, migrations, API,
UI, tests and a review before the next ([how it was built](../DEVELOPMENT_PHASES.md)).

| Decision | Why | Cost accepted |
|---|---|---|
| Modular monolith | One thing to build, test and operate | Boundaries are a convention, with known exceptions |
| PostgreSQL for coordination (leases, rate limits) | No Redis to run | A very high request rate would outgrow it |
| Permissions in the token plus a security version | No role lookup, yet immediate revocation | One small cached query per user every 5 s |
| SQL read models beside JPA | Fast, explicit queries | Two styles to know |
| Simulators behind real contracts | Demonstrable without third parties | Real connectors are unproven |

## Three problems worth telling

### 1. Revocation that takes effect now
A 15-minute JWT meant that a disabled analyst kept working for up to 15 minutes. Each token now carries
`users.security_version`; role changes, disabling, password changes, sign-out, refresh-token theft and suspension increase
it. The API compares it on every request with a five-second cache that is dropped **after commit**, because dropping it
earlier would let a concurrent request cache the old value again. Verified in a browser: an administrator signs an analyst
out and the analyst's next click lands on the sign-in page.

### 2. A proxy that broke every sign-in
Unit and integration tests were green, yet in containers every browser sign-in failed with `403 Invalid CORS request`.
Nginx forwarded `Host` without the port, and Tomcat's proxy handling reset the port, so Spring saw a cross-origin request.
curl worked because it sends no `Origin`. Only the end-to-end run against the real stack showed it.

### 3. Jobs that silently stopped
Wrapping background jobs in cluster leases passed every test, but three jobs asked to hold a lease longer than its maximum
and were refused on each tick. Asset risk stayed at 0. It was found while taking these screenshots: the number on the page
was wrong. The fix makes a misconfigured lease run anyway, with a warning, and adds a test that runs the **real** job.
Lesson: test the job, not only the lock around it.

## Results
| Measure | Value | Conditions |
|---|---|---|
| Initial bundle | 729 → 482 kB (168 → 120 kB compressed) | Production build |
| Read latency | p95 33 ms, 0 of 5,653 requests failed | 20 virtual users, one laptop, synthetic data |
| Automated tests | 237 unit, 221 integration, 228 specs, 28 E2E checks | All passing locally |
| Endpoint protection | 0 unprotected of 255 operations | Automated sweep for authentication; permission sweep on GETs |

## What I would do next
Upgrade Angular (14 is out of support) and the container base images, add MFA, run the workflows, deploy to a real cluster, add row-level security, and
replace one simulator with a real connector to prove the contract.

## Screenshots
![Alert queue](../screenshots/03-alert-queue.png)
![Investigation](../screenshots/06-investigation.png)
![ATT&CK coverage](../screenshots/09-attack-coverage.png)

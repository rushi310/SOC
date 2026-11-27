# CyberSOC Enterprise: Investigations and Threat Intelligence (Batch 4)

Phase 6 (Investigation Workspace) and Phase 7 (Threat Intelligence). Same architecture as Batch 3: Flyway migrations
(V5, V6), small JPA write models, SQL read models, tenant from the JWT, `@PreAuthorize` on every endpoint, audit rows
in the same transaction as every change, optimistic concurrency via `version`.

## 1. Dependencies and order
- Phase 6 first (V5): investigations link to alerts and incidents through `AlertService` / `IncidentService`
  (`references(tenant, ids)`); linking never changes the alert or incident.
- Phase 7 (V6) adds indicators and the link table `investigation_indicators`. Investigations depend on
  `IndicatorService` (link, promote); the intel module never calls the investigation module and only reads
  `investigation_indicators` for display.
- `common/domain/ObservableNormalizer` is shared: one canonical form for observables and indicators, so an observable
  matches its indicator by `(tenant, type, value)`.

## 2. Data model

```
investigations (INV-000123) ──* investigation_alerts ──> alerts
   │                         ──* investigation_incidents ──> incidents
   │                         ──* investigation_indicators ──> indicators          (V6)
   ├──* investigation_observables ──* investigation_relationships (both ends in the same investigation)
   ├──* investigation_evidence
   ├──* investigation_notes
   └──* investigation_events (timeline)

threat_actors ──* campaigns
      │              │
      └──────────────┴──* indicators ──* indicator_enrichments (history, simulated flag)
                              │      ──* indicator_alerts ──> alerts
                              └──* intel_report_indicators ──> intel_reports (TIR-000123)
```

Every child row references `(tenant_id, parent_id)`. Relationships reference `(investigation_id, observable_id)`, so
both ends must belong to the same investigation (enforced by the database). Removing an observable removes its
relationships (`ON DELETE CASCADE`).

## 3. Investigation lifecycle

| From | To | Rule |
|---|---|---|
| OPEN | ACTIVE | Work starts |
| ACTIVE | ON_HOLD, CONCLUDED | Concluding needs a **verdict** (MALICIOUS, SUSPICIOUS, BENIGN, INCONCLUSIVE) and a written **conclusion** |
| ON_HOLD | ACTIVE | Resume |
| CONCLUDED | ACTIVE | Reopen: verdict and conclusion are cleared (the timeline keeps them) |

A concluded investigation is read-only: links, observables, relationships, evidence and notes are refused (409)
until it is reopened. CHECK `ck_investigations_concluded` keeps status, verdict, conclusion and `concluded_at`
consistent in the database too.

**Observables** (IP, domain, URL, file hash, e-mail, hostname, user account) are validated and normalised: defanged
input is refanged (`hxxps://evil[.]example` → `https://evil.example/`), IPv6 is compressed (RFC 5952), domains are
lower-cased and IDN-encoded, hashes are lower-cased and typed (MD5/SHA-1/SHA-256). Duplicates in one investigation
return 409. **Relationships** are typed (`COMMUNICATED_WITH`, `RESOLVES_TO`, `HOSTS`, `DOWNLOADED`, `EXECUTED`,
`LOGGED_INTO`, `SENT_EMAIL_TO`, `OWNS`, `RELATED_TO`) and shown as a list and a small relationship map.

**Ownership:** an owner (must hold `investigations.manage`), the creator, and per-item provenance (who added each
observable, piece of evidence or note, and when).

## 4. Threat intelligence

### Indicators
Types: IP address, domain, URL, file hash. One indicator per tenant, type and canonical value (409 `INDICATOR_EXISTS`).
Status ACTIVE / EXPIRED / REVOKED; optional `expires_at` (shown as "past expiry"); TLP 2.0 (CLEAR, GREEN, AMBER, RED);
tags; attribution to a threat actor and campaign.

### Scoring (`IndicatorScoring`)
| Value | Rule |
|---|---|
| Reputation (0–100, higher = more malicious) | Weighted mean of the latest score of each scoring provider (weight > 0) |
| Confidence (0–100) | `30 + 15 × scoring providers − (max − min) / 2`, clamped to 5..95 |
| Verdict | MALICIOUS ≥ 70, SUSPICIOUS ≥ 40, otherwise BENIGN; UNKNOWN while never scored |
| Score source | `NONE` (unscored) → `ENRICHMENT` after enrichment; an analyst score is `ANALYST` and **pinned**: enrichment records results but keeps it until the analyst chooses "use enrichment score" |

### Enrichment (all providers SIMULATED)
| Provider | Types | Weight | Returns |
|---|---|---|---|
| SIM-Reputation | all four | 3 | Score from synthetic feeds; private/loopback IPs score 0 |
| SIM-GeoIP | IP | 0 (context) | Documentation AS number (RFC 5398) and a country |
| SIM-PassiveDNS | domain, URL | 1 | Synthetic domain age and a 198.51.100.x resolution |
| SIM-Sandbox | file hash | 3 | Synthetic engine detections |

Results are deterministic (derived from a hash of the value), never contact a network, are stored with
`simulated = true`, and every summary starts with "SIMULATED". Real providers implement `EnrichmentProvider` in
Phase 11; nothing else changes. `GET /intel/providers` lists providers and their simulated flag.

### Actors, campaigns, reports
- Threat actors: name (unique per tenant, case-insensitive), aliases, motivation, sophistication, first/last seen.
- Campaigns: optional actor, status ACTIVE / DORMANT / CONCLUDED, objective, dates.
- Reports (TIR-000123): DRAFT → PUBLISHED. Publishing needs a summary and a body; a published report (content and
  indicator list) never changes (409 `REPORT_PUBLISHED`). Drafts are visible only with `intel.manage`.

### Links
- Indicator ↔ alert: linked by an analyst, or **matched** when an IP indicator equals the alert's source or
  destination IP. Both show on the indicator and, for readers of intel, on the alert page.
- Indicator ↔ investigation: link an existing indicator by value, or **promote** an observable (finds or creates the
  indicator, source "Investigation INV-…", and links it). Observables show the matching indicator's verdict.

## 5. API (`/api/v1`, bearer JWT)

| Resource | Endpoints |
|---|---|
| `/investigations` | `GET` search (q, status, priority, verdict, owner, sort, page, size) · `POST` create (optional alertIds, incidentIds) · `GET|PATCH /{id}` · `POST /{id}/assign|transition` |
| `/investigations/{id}` links | `GET|POST /alerts`, `DELETE /alerts/{alertId}` · same for `/incidents` and `/indicators` |
| `/investigations/{id}` workspace | `GET|POST /observables`, `DELETE /observables/{oid}`, `POST /observables/{oid}/promote` · `GET|POST /relationships`, `DELETE /relationships/{rid}` · `GET|POST /evidence` · `GET|POST /notes` · `GET /timeline` |
| `/intel/indicators` | `GET` search (q, type, status, verdict, tlp, actorId, campaignId, sort, page, size) · `POST` · `GET /lookup?type=&value=` · `GET|PATCH /{id}` · `POST /{id}/score|status|enrich` · `GET /{id}/enrichments|investigations|reports` · `GET|POST /{id}/alerts`, `DELETE /{id}/alerts/{alertId}` |
| `/intel/alerts/{alertId}/indicators` | Linked and IP-matching indicators for one alert |
| `/intel/actors`, `/intel/campaigns` | `GET` (q; campaigns also actorId) · `POST` · `GET|PATCH /{id}` |
| `/intel/reports` | `GET` (q, status, page, size) · `POST` · `GET|PATCH /{id}` · `POST /{id}/publish` · `GET|POST /{id}/indicators`, `DELETE /{id}/indicators/{indicatorId}` |
| `/intel/providers` | Enrichment providers |
| `/users/assignees?capability=INVESTIGATIONS` | Owner pick-list |

New error codes: `CONCLUSION_REQUIRED`, `OBSERVABLE_EXISTS`, `INVALID_OBSERVABLE`, `INVALID_RELATIONSHIP`,
`RELATIONSHIP_EXISTS`, `INDICATOR_EXISTS`, `NOT_AN_INDICATOR_TYPE`, `SCORE_REQUIRED`, `NAME_EXISTS`, `INVALID_DATES`,
`REPORT_INCOMPLETE`, `REPORT_PUBLISHED`.

## 6. Permission matrix

`investigations.manage` (V5) and `intel.manage` (V6) are new; the read permissions are unchanged from V2.

| Operation | Owner | Manager | Tier 1 | Tier 2 | Hunter | Det. Eng. | TI Analyst | Auditor |
|---|---|---|---|---|---|---|---|---|
| View investigations (`investigations.read`) | ✔ | ✔ | | ✔ | ✔ | | ✔ | ✔ |
| Create and work investigations (`investigations.manage`) | ✔ | ✔ | | ✔ | ✔ | | ✔ | |
| View threat intelligence (`intel.read`) | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| Curate indicators, actors, campaigns, reports; enrich; link alerts (`intel.manage`) | ✔ | ✔ | | | | | ✔ | |
| Promote an observable to an indicator (both permissions) | ✔ | ✔ | | | | | ✔ | |

Audit actions: `INVESTIGATION_*` (created, updated, owner changed, status changed, alerts/incidents/indicators
linked and unlinked, observable added/removed/promoted, relationship added/removed, evidence added, note added),
`INDICATOR_*` (created, updated, scored, status changed, enriched, alerts linked, alert unlinked), `THREAT_ACTOR_*`,
`CAMPAIGN_*`, `INTEL_REPORT_*`.

## 7. Angular structure
- `features/investigations`: list (URL-driven filters), create, workspace with tabs Links (alerts, incidents,
  indicators), Observables (with relationship map and "Promote to IOC"), Evidence, Notes, Timeline.
- `features/threat-intelligence`: shell with sub-navigation; indicators (list, create, detail with score, simulated
  enrichment, sightings and links), threat actors, campaigns, reports (editor for drafts, read-only once published).
- `features/alerts`: alert page shows a "Threat intelligence" card (linked and IP-matching indicators) for users with
  `intel.read`.

## 8. Not in scope (scheduled)
| Item | Plan |
|---|---|
| Enrichment is SIMULATED; no external feeds (STIX/TAXII, commercial reputation) | Phase 11 (Integrations) |
| Automatic indicator expiry job (expiry is shown, status changes are manual) | Phase 10 (Automation) |
| Matching indicators against alert fields other than IPs (alerts have no domain/URL/hash fields yet) | With richer alert payloads (Phase 11) |
| Evidence stores references, not uploads | Object storage (Phase 15) |
| Graph layout is a simple circle (fine at investigation scale) | Revisit if investigations grow beyond ~40 observables |

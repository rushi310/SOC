import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, map } from 'rxjs';

import { environment } from '../../../../environments/environment';
import { PageResponse } from '../../../core/models/api.model';
import { SeverityLevel } from '../../../shared/telemetry/telemetry.models';
import {
  CreateHuntRequest,
  Created,
  Dashboard,
  HuntAlert,
  HuntDetail,
  HuntInvestigation,
  HuntQuery,
  HuntRule,
  HuntSummary,
  HuntTimelineEntry,
  Outcome,
  RunDetail,
  RunSummary
} from '../models/hunting.models';

/** Typed client for /api/v1/hunting (and the alert/investigation lookups used to link by reference). */
@Injectable()
export class HuntingApiService {
  private readonly api = `${environment.apiBaseUrl}/hunting`;

  constructor(private readonly http: HttpClient) {}

  dashboard(): Observable<Dashboard> {
    return this.http.get<Dashboard>(`${this.api}/dashboard`);
  }

  search(query: HuntQuery): Observable<PageResponse<HuntSummary>> {
    let params = new HttpParams().set('sort', `${query.sort},${query.direction}`).set('page', query.page).set('size', query.size);
    if (query.status.length) {
      params = params.set('status', query.status.join(','));
    }
    if (query.outcome.length) {
      params = params.set('outcome', query.outcome.join(','));
    }
    if (query.q.trim()) {
      params = params.set('q', query.q.trim());
    }
    return this.http.get<PageResponse<HuntSummary>>(`${this.api}/hunts`, { params });
  }

  create(request: CreateHuntRequest): Observable<HuntDetail> {
    return this.http.post<HuntDetail>(`${this.api}/hunts`, request);
  }

  get(id: string): Observable<HuntDetail> {
    return this.http.get<HuntDetail>(`${this.api}/hunts/${id}`);
  }

  update(hunt: HuntDetail, change: { title?: string; hypothesis?: string; query?: string; techniqueIds?: string[] }):
    Observable<HuntDetail> {
    return this.http.patch<HuntDetail>(`${this.api}/hunts/${hunt.id}`, { ...change, version: hunt.version });
  }

  conclude(hunt: HuntDetail, outcome: Outcome, conclusion: string): Observable<HuntDetail> {
    return this.http.post<HuntDetail>(`${this.api}/hunts/${hunt.id}/conclude`, { outcome, conclusion, version: hunt.version });
  }

  reopen(hunt: HuntDetail, note: string): Observable<HuntDetail> {
    return this.http.post<HuntDetail>(`${this.api}/hunts/${hunt.id}/reopen`, { note: note || null, version: hunt.version });
  }

  runs(id: string): Observable<RunSummary[]> {
    return this.http.get<RunSummary[]>(`${this.api}/hunts/${id}/runs`);
  }

  run(id: string, from: string, to?: string): Observable<RunDetail> {
    return this.http.post<RunDetail>(`${this.api}/hunts/${id}/runs`, { from, to });
  }

  runDetail(id: string, runId: string): Observable<RunDetail> {
    return this.http.get<RunDetail>(`${this.api}/hunts/${id}/runs/${runId}`);
  }

  alerts(id: string): Observable<HuntAlert[]> {
    return this.http.get<HuntAlert[]>(`${this.api}/hunts/${id}/alerts`);
  }

  raiseAlert(id: string, eventId: string, severity: SeverityLevel, title: string, note: string): Observable<HuntAlert> {
    return this.http.post<HuntAlert>(`${this.api}/hunts/${id}/alerts`,
      { eventId, severity, title: title || null, note: note || null });
  }

  linkAlerts(id: string, ids: string[]): Observable<HuntAlert[]> {
    return this.http.post<HuntAlert[]>(`${this.api}/hunts/${id}/alerts/link`, { ids });
  }

  unlinkAlert(id: string, alertId: string): Observable<void> {
    return this.http.delete<void>(`${this.api}/hunts/${id}/alerts/${alertId}`);
  }

  investigations(id: string): Observable<HuntInvestigation[]> {
    return this.http.get<HuntInvestigation[]>(`${this.api}/hunts/${id}/investigations`);
  }

  openInvestigation(id: string, priority: SeverityLevel, title: string): Observable<Created> {
    return this.http.post<Created>(`${this.api}/hunts/${id}/investigations`, { priority, title: title || null });
  }

  linkInvestigations(id: string, ids: string[]): Observable<HuntInvestigation[]> {
    return this.http.post<HuntInvestigation[]>(`${this.api}/hunts/${id}/investigations/link`, { ids });
  }

  unlinkInvestigation(id: string, investigationId: string): Observable<void> {
    return this.http.delete<void>(`${this.api}/hunts/${id}/investigations/${investigationId}`);
  }

  rules(id: string): Observable<HuntRule[]> {
    return this.http.get<HuntRule[]>(`${this.api}/hunts/${id}/rules`);
  }

  promote(id: string, request: { name: string | null; severity: SeverityLevel; threshold: number; windowMinutes: number }):
    Observable<Created> {
    return this.http.post<Created>(`${this.api}/hunts/${id}/promote`, request);
  }

  timeline(id: string): Observable<HuntTimelineEntry[]> {
    return this.http.get<HuntTimelineEntry[]>(`${this.api}/hunts/${id}/timeline`);
  }

  /** An alert or investigation by its reference (ALT-000123 / INV-000123), or null. */
  findByReference(kind: 'alerts' | 'investigations', reference: string): Observable<{ id: string; reference: string } | null> {
    const wanted = reference.trim().toUpperCase();
    const params: Record<string, string | number> = { q: wanted, size: 5 };
    if (kind === 'alerts') {
      params['status'] = 'NEW,IN_PROGRESS,ESCALATED,CLOSED';
    } else {
      params['status'] = 'OPEN,ACTIVE,ON_HOLD,CONCLUDED';
    }
    return this.http.get<PageResponse<{ id: string; reference: string }>>(`${environment.apiBaseUrl}/${kind}`, { params })
      .pipe(map((page) => page.content.find((r) => r.reference.toUpperCase() === wanted) ?? null));
  }
}

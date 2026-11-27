import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, map } from 'rxjs';

import { environment } from '../../../../environments/environment';
import { PageResponse } from '../../../core/models/api.model';
import { AvailableAction } from '../../integrations/models/integration.models';
import { PlaybookDetail, PlaybookRequest, PlaybookSummary, RunDetail, RunStatus, RunSummary } from '../models/playbook.models';

/** Typed client for /api/v1/playbooks and /api/v1/playbook-runs (and the alert lookup used to run for an alert). */
@Injectable()
export class PlaybooksApiService {
  private readonly api = environment.apiBaseUrl;

  constructor(private readonly http: HttpClient) {}

  list(): Observable<PlaybookSummary[]> {
    return this.http.get<PlaybookSummary[]>(`${this.api}/playbooks`);
  }

  get(id: string): Observable<PlaybookDetail> {
    return this.http.get<PlaybookDetail>(`${this.api}/playbooks/${id}`);
  }

  create(request: PlaybookRequest): Observable<PlaybookDetail> {
    return this.http.post<PlaybookDetail>(`${this.api}/playbooks`, request);
  }

  update(playbook: PlaybookDetail, request: PlaybookRequest): Observable<PlaybookDetail> {
    return this.http.patch<PlaybookDetail>(`${this.api}/playbooks/${playbook.summary.id}`, { ...request, version: playbook.version });
  }

  setActive(playbook: PlaybookDetail, active: boolean): Observable<PlaybookDetail> {
    return this.http.post<PlaybookDetail>(`${this.api}/playbooks/${playbook.summary.id}/${active ? 'activate' : 'disable'}`,
      { version: playbook.version });
  }

  actions(): Observable<AvailableAction[]> {
    return this.http.get<AvailableAction[]>(`${this.api}/integrations/actions`);
  }

  start(playbookId: string, alertId: string | null, inputs: Record<string, string>): Observable<RunDetail> {
    return this.http.post<RunDetail>(`${this.api}/playbooks/${playbookId}/runs`, { alertId, inputs });
  }

  runs(filter: { playbookId?: string; alertId?: string; status?: RunStatus[] } = {}): Observable<RunSummary[]> {
    let params = new HttpParams();
    if (filter.playbookId) {
      params = params.set('playbookId', filter.playbookId);
    }
    if (filter.alertId) {
      params = params.set('alertId', filter.alertId);
    }
    if (filter.status?.length) {
      params = params.set('status', filter.status.join(','));
    }
    return this.http.get<RunSummary[]>(`${this.api}/playbook-runs`, { params });
  }

  run(id: string): Observable<RunDetail> {
    return this.http.get<RunDetail>(`${this.api}/playbook-runs/${id}`);
  }

  decide(runId: string, stepId: string, approve: boolean, note: string): Observable<RunDetail> {
    return this.http.post<RunDetail>(`${this.api}/playbook-runs/${runId}/steps/${stepId}/${approve ? 'approve' : 'reject'}`,
      { note: note || null });
  }

  cancel(runId: string): Observable<RunDetail> {
    return this.http.post<RunDetail>(`${this.api}/playbook-runs/${runId}/cancel`, {});
  }

  retry(runId: string): Observable<RunDetail> {
    return this.http.post<RunDetail>(`${this.api}/playbook-runs/${runId}/retry`, {});
  }

  /** An alert by its exact reference (ALT-000123), or null. */
  findAlert(reference: string): Observable<{ id: string; reference: string } | null> {
    const wanted = reference.trim().toUpperCase();
    return this.http.get<PageResponse<{ id: string; reference: string }>>(`${this.api}/alerts`,
      { params: { q: wanted, status: 'NEW,IN_PROGRESS,ESCALATED,CLOSED', size: 5 } })
      .pipe(map((page) => page.content.find((a) => a.reference.toUpperCase() === wanted) ?? null));
  }
}

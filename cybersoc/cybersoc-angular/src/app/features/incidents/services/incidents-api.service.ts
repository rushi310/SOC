import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, map } from 'rxjs';

import { environment } from '../../../../environments/environment';
import { PageResponse } from '../../../core/models/api.model';
import {
  Category,
  ContainmentAction,
  ContainmentType,
  CreateIncidentRequest,
  EvidenceItem,
  EvidenceKind,
  IncidentDetail,
  IncidentQuery,
  IncidentStatus,
  IncidentSummary,
  IncidentTask,
  LinkedAlert,
  Severity,
  TaskStatus,
  TimelineEntry
} from '../models/incident.models';

/** Typed client for /api/v1/incidents (and the alert lookup used to link alerts by reference). */
@Injectable()
export class IncidentsApiService {
  private readonly api = `${environment.apiBaseUrl}/incidents`;

  constructor(private readonly http: HttpClient) {}

  search(query: IncidentQuery): Observable<PageResponse<IncidentSummary>> {
    let params = new HttpParams()
      .set('sort', `${query.sort},${query.direction}`)
      .set('page', query.page)
      .set('size', query.size);
    const lists: [string, readonly string[]][] = [
      ['status', query.status], ['severity', query.severity], ['category', query.category]
    ];
    for (const [key, values] of lists) {
      if (values.length) {
        params = params.set(key, values.join(','));
      }
    }
    if (query.q.trim()) {
      params = params.set('q', query.q.trim());
    }
    if (query.assignee) {
      params = params.set('assignee', query.assignee);
    }
    return this.http.get<PageResponse<IncidentSummary>>(this.api, { params });
  }

  create(request: CreateIncidentRequest): Observable<IncidentDetail> {
    return this.http.post<IncidentDetail>(this.api, request);
  }

  get(id: string): Observable<IncidentDetail> {
    return this.http.get<IncidentDetail>(`${this.api}/${id}`);
  }

  update(incident: IncidentDetail, change: { title?: string; severity?: Severity; category?: Category; description?: string }):
    Observable<IncidentDetail> {
    return this.http.patch<IncidentDetail>(`${this.api}/${incident.id}`, { ...change, version: incident.version });
  }

  assign(incident: IncidentDetail, assigneeId: string | null): Observable<IncidentDetail> {
    return this.http.post<IncidentDetail>(`${this.api}/${incident.id}/assign`, { assigneeId, version: incident.version });
  }

  transition(incident: IncidentDetail, status: IncidentStatus, note: string, resolutionSummary: string | null):
    Observable<IncidentDetail> {
    return this.http.post<IncidentDetail>(`${this.api}/${incident.id}/transition`,
      { status, note, resolutionSummary, version: incident.version });
  }

  // ---- alerts ----------------------------------------------------------------------

  alerts(id: string): Observable<LinkedAlert[]> {
    return this.http.get<LinkedAlert[]>(`${this.api}/${id}/alerts`);
  }

  linkAlerts(id: string, alertIds: string[]): Observable<LinkedAlert[]> {
    return this.http.post<LinkedAlert[]>(`${this.api}/${id}/alerts`, { alertIds });
  }

  unlinkAlert(id: string, alertId: string): Observable<void> {
    return this.http.delete<void>(`${this.api}/${id}/alerts/${alertId}`);
  }

  /** Finds an alert by its exact reference (e.g. ALT-000123) through the alert API. */
  findAlertByReference(reference: string): Observable<LinkedAlert | null> {
    return this.http
      .get<PageResponse<LinkedAlert>>(`${environment.apiBaseUrl}/alerts`, {
        params: { q: reference.trim(), status: 'NEW,IN_PROGRESS,ESCALATED,CLOSED', size: 5 }
      })
      .pipe(map((page) => page.content.find((a) => a.reference.toUpperCase() === reference.trim().toUpperCase()) ?? null));
  }

  // ---- workspace -------------------------------------------------------------------

  tasks(id: string): Observable<IncidentTask[]> {
    return this.http.get<IncidentTask[]>(`${this.api}/${id}/tasks`);
  }

  createTask(id: string, task: { title: string; assigneeId: string | null; dueAt: string | null }): Observable<IncidentTask> {
    return this.http.post<IncidentTask>(`${this.api}/${id}/tasks`, task);
  }

  updateTask(id: string, task: IncidentTask, change: { status?: TaskStatus; assigneeId?: string; unassign?: boolean }):
    Observable<IncidentTask> {
    return this.http.patch<IncidentTask>(`${this.api}/${id}/tasks/${task.id}`, { ...change, version: task.version });
  }

  evidence(id: string): Observable<EvidenceItem[]> {
    return this.http.get<EvidenceItem[]>(`${this.api}/${id}/evidence`);
  }

  addEvidence(id: string, item: { kind: EvidenceKind; label: string; value: string; sha256: string | null }):
    Observable<EvidenceItem> {
    return this.http.post<EvidenceItem>(`${this.api}/${id}/evidence`, item);
  }

  timeline(id: string): Observable<TimelineEntry[]> {
    return this.http.get<TimelineEntry[]>(`${this.api}/${id}/timeline`);
  }

  addNote(id: string, text: string): Observable<TimelineEntry> {
    return this.http.post<TimelineEntry>(`${this.api}/${id}/notes`, { text });
  }

  // ---- containment -----------------------------------------------------------------

  containment(id: string): Observable<ContainmentAction[]> {
    return this.http.get<ContainmentAction[]>(`${this.api}/${id}/containment-actions`);
  }

  requestContainment(id: string, request: { actionType: ContainmentType; target: string; reason: string }):
    Observable<ContainmentAction> {
    return this.http.post<ContainmentAction>(`${this.api}/${id}/containment-actions`, request);
  }

  decideContainment(id: string, actionId: string, decision: 'approve' | 'reject', note: string): Observable<ContainmentAction> {
    return this.http.post<ContainmentAction>(`${this.api}/${id}/containment-actions/${actionId}/${decision}`, { note });
  }

  executeContainment(id: string, actionId: string): Observable<ContainmentAction> {
    return this.http.post<ContainmentAction>(`${this.api}/${id}/containment-actions/${actionId}/execute`, {});
  }

  cancelContainment(id: string, actionId: string): Observable<ContainmentAction> {
    return this.http.post<ContainmentAction>(`${this.api}/${id}/containment-actions/${actionId}/cancel`, {});
  }
}

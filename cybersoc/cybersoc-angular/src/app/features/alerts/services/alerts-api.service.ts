import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';

import { environment } from '../../../../environments/environment';
import { PageResponse } from '../../../core/models/api.model';
import { AlertDetail, AlertDisposition, AlertEvent, AlertIndicator, AlertQuery, AlertSummary } from '../models/alert.models';

/** Typed client for /api/v1/alerts. Components never build URLs or parse HTTP errors themselves. */
@Injectable()
export class AlertsApiService {
  private readonly api = `${environment.apiBaseUrl}/alerts`;

  constructor(private readonly http: HttpClient) {}

  /** Indicators linked to the alert or matching its IPs, from the threat-intel API (needs intel.read). */
  indicators(alertId: string): Observable<AlertIndicator[]> {
    return this.http.get<AlertIndicator[]>(`${environment.apiBaseUrl}/intel/alerts/${alertId}/indicators`);
  }

  search(query: AlertQuery): Observable<PageResponse<AlertSummary>> {
    let params = new HttpParams()
      .set('sort', `${query.sort},${query.direction}`)
      .set('page', query.page)
      .set('size', query.size);
    if (query.q.trim()) {
      params = params.set('q', query.q.trim());
    }
    if (query.severity.length) {
      params = params.set('severity', query.severity.join(','));
    }
    if (query.status.length) {
      params = params.set('status', query.status.join(','));
    }
    if (query.assignee) {
      params = params.set('assignee', query.assignee);
    }
    return this.http.get<PageResponse<AlertSummary>>(this.api, { params });
  }

  get(id: string): Observable<AlertDetail> {
    return this.http.get<AlertDetail>(`${this.api}/${id}`);
  }

  events(id: string): Observable<AlertEvent[]> {
    return this.http.get<AlertEvent[]>(`${this.api}/${id}/events`);
  }

  assign(alert: AlertDetail, assigneeId: string | null): Observable<AlertDetail> {
    return this.http.post<AlertDetail>(`${this.api}/${alert.id}/assign`, { assigneeId, version: alert.version });
  }

  start(alert: AlertDetail): Observable<AlertDetail> {
    return this.http.post<AlertDetail>(`${this.api}/${alert.id}/start`, { version: alert.version });
  }

  escalate(alert: AlertDetail, note: string): Observable<AlertDetail> {
    return this.http.post<AlertDetail>(`${this.api}/${alert.id}/escalate`, { note, version: alert.version });
  }

  close(alert: AlertDetail, disposition: AlertDisposition, note: string): Observable<AlertDetail> {
    return this.http.post<AlertDetail>(`${this.api}/${alert.id}/close`, { disposition, note, version: alert.version });
  }

  reopen(alert: AlertDetail, reason: string): Observable<AlertDetail> {
    return this.http.post<AlertDetail>(`${this.api}/${alert.id}/reopen`, { reason, version: alert.version });
  }

  comment(alertId: string, text: string): Observable<AlertEvent> {
    return this.http.post<AlertEvent>(`${this.api}/${alertId}/comments`, { text });
  }
}

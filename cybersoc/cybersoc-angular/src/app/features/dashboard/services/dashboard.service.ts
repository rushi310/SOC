import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { BehaviorSubject, Observable } from 'rxjs';

import { environment } from '../../../../environments/environment';
import {
  AnalystWorkload,
  DashboardSummary,
  IntegrationHealth,
  LiveAlert,
  RecentIncident,
  SeverityCount,
  TrendPoint
} from '../models/dashboard.models';

/**
 * Typed client for /api/v1/dashboard. Provided by DashboardComponent (not root), so every widget on
 * one dashboard shares the same refresh signal and the state is discarded when the user leaves.
 */
@Injectable()
export class DashboardService {
  private readonly api = `${environment.apiBaseUrl}/dashboard`;
  private readonly refreshSubject = new BehaviorSubject<void>(undefined);

  /** Emits once on subscribe and again on every refresh(). Widgets switchMap from it. */
  readonly refresh$: Observable<void> = this.refreshSubject.asObservable();

  constructor(private readonly http: HttpClient) {}

  refresh(): void {
    this.refreshSubject.next();
  }

  summary(): Observable<DashboardSummary> {
    return this.http.get<DashboardSummary>(`${this.api}/summary`);
  }

  alertTrend(days = 7): Observable<TrendPoint[]> {
    return this.http.get<TrendPoint[]>(`${this.api}/alert-trend`, { params: { days } });
  }

  severityDistribution(hours = 24): Observable<SeverityCount[]> {
    return this.http.get<SeverityCount[]>(`${this.api}/severity-distribution`, { params: { hours } });
  }

  analystWorkload(): Observable<AnalystWorkload[]> {
    return this.http.get<AnalystWorkload[]>(`${this.api}/analyst-workload`);
  }

  integrationHealth(): Observable<IntegrationHealth[]> {
    return this.http.get<IntegrationHealth[]>(`${this.api}/integration-health`);
  }

  recentIncidents(limit = 5): Observable<RecentIncident[]> {
    return this.http.get<RecentIncident[]>(`${this.api}/recent-incidents`, { params: { limit } });
  }

  /** Without `since`: the newest `limit` alerts. With it: only alerts detected after that instant. */
  liveAlerts(since: string | null, limit = 10): Observable<LiveAlert[]> {
    let params = new HttpParams().set('limit', limit);
    if (since) {
      params = params.set('since', since);
    }
    return this.http.get<LiveAlert[]>(`${this.api}/live-alerts`, { params });
  }
}

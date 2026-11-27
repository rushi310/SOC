import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, catchError, map, of, throwError } from 'rxjs';

import { environment } from '../../../../environments/environment';
import { ApiError, PageResponse } from '../../../core/models/api.model';
import {
  ActorDetail,
  ActorRequest,
  ActorSummary,
  CampaignDetail,
  CampaignRequest,
  CampaignSummary,
  CreateIndicatorRequest,
  EnrichmentResult,
  EnrichmentRun,
  IndicatorAlert,
  IndicatorDetail,
  IndicatorInvestigation,
  IndicatorQuery,
  IndicatorReport,
  IndicatorStatus,
  IndicatorSummary,
  IndicatorType,
  ProviderInfo,
  ReportDetail,
  ReportRequest,
  ReportSummary,
  UpdateIndicatorRequest
} from '../models/intel.models';

/** Typed client for /api/v1/intel (and the alert lookup used to link alerts by reference). */
@Injectable()
export class IntelApiService {
  private readonly api = `${environment.apiBaseUrl}/intel`;

  constructor(private readonly http: HttpClient) {}

  // ---- indicators ------------------------------------------------------------------

  searchIndicators(query: IndicatorQuery): Observable<PageResponse<IndicatorSummary>> {
    let params = new HttpParams()
      .set('sort', `${query.sort},${query.direction}`)
      .set('page', query.page)
      .set('size', query.size);
    const lists: [string, readonly string[]][] = [
      ['type', query.type], ['status', query.status], ['verdict', query.verdict], ['tlp', query.tlp]
    ];
    for (const [key, values] of lists) {
      if (values.length) {
        params = params.set(key, values.join(','));
      }
    }
    if (query.q.trim()) {
      params = params.set('q', query.q.trim());
    }
    return this.http.get<PageResponse<IndicatorSummary>>(`${this.api}/indicators`, { params });
  }

  indicatorsFor(filter: { actorId?: string; campaignId?: string }): Observable<IndicatorSummary[]> {
    const params: Record<string, string> = { size: '100', status: 'ACTIVE,EXPIRED,REVOKED', ...filter };
    return this.http.get<PageResponse<IndicatorSummary>>(`${this.api}/indicators`, { params }).pipe(map((p) => p.content));
  }

  /** The indicator for a (possibly defanged) value, or null if there is none. */
  lookup(type: IndicatorType, value: string): Observable<IndicatorDetail | null> {
    return this.http.get<IndicatorDetail>(`${this.api}/indicators/lookup`, { params: { type, value: value.trim() } }).pipe(
      catchError((error: ApiError) => (error.status === 404 ? of(null) : throwError(() => error)))
    );
  }

  createIndicator(request: CreateIndicatorRequest): Observable<IndicatorDetail> {
    return this.http.post<IndicatorDetail>(`${this.api}/indicators`, request);
  }

  indicator(id: string): Observable<IndicatorDetail> {
    return this.http.get<IndicatorDetail>(`${this.api}/indicators/${id}`);
  }

  updateIndicator(indicator: IndicatorDetail, change: UpdateIndicatorRequest): Observable<IndicatorDetail> {
    return this.http.patch<IndicatorDetail>(`${this.api}/indicators/${indicator.id}`, { ...change, version: indicator.version });
  }

  score(indicator: IndicatorDetail, change: { reputation?: number; confidence?: number; useEnrichment?: boolean }):
    Observable<IndicatorDetail> {
    return this.http.post<IndicatorDetail>(`${this.api}/indicators/${indicator.id}/score`,
      { useEnrichment: false, ...change, version: indicator.version });
  }

  changeStatus(indicator: IndicatorDetail, status: IndicatorStatus, reason: string): Observable<IndicatorDetail> {
    return this.http.post<IndicatorDetail>(`${this.api}/indicators/${indicator.id}/status`,
      { status, reason, version: indicator.version });
  }

  enrich(id: string): Observable<EnrichmentRun> {
    return this.http.post<EnrichmentRun>(`${this.api}/indicators/${id}/enrich`, {});
  }

  enrichments(id: string): Observable<EnrichmentResult[]> {
    return this.http.get<EnrichmentResult[]>(`${this.api}/indicators/${id}/enrichments`);
  }

  indicatorAlerts(id: string): Observable<IndicatorAlert[]> {
    return this.http.get<IndicatorAlert[]>(`${this.api}/indicators/${id}/alerts`);
  }

  linkAlerts(id: string, alertIds: string[]): Observable<IndicatorAlert[]> {
    return this.http.post<IndicatorAlert[]>(`${this.api}/indicators/${id}/alerts`, { alertIds });
  }

  unlinkAlert(id: string, alertId: string): Observable<void> {
    return this.http.delete<void>(`${this.api}/indicators/${id}/alerts/${alertId}`);
  }

  indicatorInvestigations(id: string): Observable<IndicatorInvestigation[]> {
    return this.http.get<IndicatorInvestigation[]>(`${this.api}/indicators/${id}/investigations`);
  }

  indicatorReports(id: string): Observable<IndicatorReport[]> {
    return this.http.get<IndicatorReport[]>(`${this.api}/indicators/${id}/reports`);
  }

  providers(): Observable<ProviderInfo[]> {
    return this.http.get<ProviderInfo[]>(`${this.api}/providers`);
  }

  /** Finds an alert by its exact reference (ALT-000123) through the alert API. */
  findAlert(reference: string): Observable<{ id: string; reference: string } | null> {
    const wanted = reference.trim().toUpperCase();
    return this.http
      .get<PageResponse<{ id: string; reference: string }>>(`${environment.apiBaseUrl}/alerts`,
        { params: { q: wanted, status: 'NEW,IN_PROGRESS,ESCALATED,CLOSED', size: 5 } })
      .pipe(map((page) => page.content.find((a) => a.reference.toUpperCase() === wanted) ?? null));
  }

  // ---- actors and campaigns --------------------------------------------------------

  actors(q = ''): Observable<ActorSummary[]> {
    return this.http.get<ActorSummary[]>(`${this.api}/actors`, { params: q.trim() ? { q: q.trim() } : {} });
  }

  actor(id: string): Observable<ActorDetail> {
    return this.http.get<ActorDetail>(`${this.api}/actors/${id}`);
  }

  createActor(request: ActorRequest): Observable<ActorDetail> {
    return this.http.post<ActorDetail>(`${this.api}/actors`, request);
  }

  updateActor(actor: ActorDetail, request: ActorRequest): Observable<ActorDetail> {
    return this.http.patch<ActorDetail>(`${this.api}/actors/${actor.id}`, { ...request, version: actor.version });
  }

  campaigns(filter: { q?: string; actorId?: string } = {}): Observable<CampaignSummary[]> {
    const params: Record<string, string> = {};
    if (filter.q?.trim()) {
      params['q'] = filter.q.trim();
    }
    if (filter.actorId) {
      params['actorId'] = filter.actorId;
    }
    return this.http.get<CampaignSummary[]>(`${this.api}/campaigns`, { params });
  }

  campaign(id: string): Observable<CampaignDetail> {
    return this.http.get<CampaignDetail>(`${this.api}/campaigns/${id}`);
  }

  createCampaign(request: CampaignRequest): Observable<CampaignDetail> {
    return this.http.post<CampaignDetail>(`${this.api}/campaigns`, request);
  }

  updateCampaign(campaign: CampaignDetail, request: CampaignRequest): Observable<CampaignDetail> {
    return this.http.patch<CampaignDetail>(`${this.api}/campaigns/${campaign.id}`, { ...request, version: campaign.version });
  }

  // ---- reports ---------------------------------------------------------------------

  reports(q = '', page = 0, size = 25): Observable<PageResponse<ReportSummary>> {
    const params: Record<string, string | number> = { page, size };
    if (q.trim()) {
      params['q'] = q.trim();
    }
    return this.http.get<PageResponse<ReportSummary>>(`${this.api}/reports`, { params });
  }

  report(id: string): Observable<ReportDetail> {
    return this.http.get<ReportDetail>(`${this.api}/reports/${id}`);
  }

  createReport(request: ReportRequest): Observable<ReportDetail> {
    return this.http.post<ReportDetail>(`${this.api}/reports`, request);
  }

  updateReport(report: ReportDetail, request: ReportRequest): Observable<ReportDetail> {
    return this.http.patch<ReportDetail>(`${this.api}/reports/${report.id}`, { ...request, version: report.version });
  }

  publishReport(report: ReportDetail): Observable<ReportDetail> {
    return this.http.post<ReportDetail>(`${this.api}/reports/${report.id}/publish`, { version: report.version });
  }

  reportIndicators(id: string): Observable<IndicatorSummary[]> {
    return this.http.get<IndicatorSummary[]>(`${this.api}/reports/${id}/indicators`);
  }

  addReportIndicators(id: string, indicatorIds: string[]): Observable<IndicatorSummary[]> {
    return this.http.post<IndicatorSummary[]>(`${this.api}/reports/${id}/indicators`, { indicatorIds });
  }

  removeReportIndicator(id: string, indicatorId: string): Observable<void> {
    return this.http.delete<void>(`${this.api}/reports/${id}/indicators/${indicatorId}`);
  }
}

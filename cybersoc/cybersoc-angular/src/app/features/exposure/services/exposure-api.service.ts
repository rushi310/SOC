import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';

import { environment } from '../../../../environments/environment';
import { PageResponse } from '../../../core/models/api.model';
import {
  ExposureDashboard,
  ExposureDetail,
  ExposureEvent,
  ExposureKind,
  ExposureQuery,
  ExposureSummary,
  ScanSummary,
  Severity,
  Vulnerability
} from '../models/exposure.models';

export interface VulnerabilityRequest {
  externalId: string;
  title: string;
  description: string | null;
  cvssScore: number | null;
  severity: Severity | null;
  knownExploited: boolean;
  affectedProduct: string | null;
  affectedTypes: string[];
  remediation: string | null;
}

/** Typed client for /api/v1/exposures, /vulnerabilities and /exposure-scans. */
@Injectable()
export class ExposureApiService {
  private readonly api = environment.apiBaseUrl;

  constructor(private readonly http: HttpClient) {}

  search(q: ExposureQuery): Observable<PageResponse<ExposureSummary>> {
    let params = new HttpParams().set('page', q.page).set('size', q.size)
      .set('sort', `${q.sort},${q.sort === 'dueAt' || q.sort === 'reference' ? 'asc' : 'desc'}`);
    if (q.q.trim()) {
      params = params.set('q', q.q.trim());
    }
    if (q.status.length) {
      params = params.set('status', q.status.join(','));
    }
    if (q.severity.length) {
      params = params.set('severity', q.severity.join(','));
    }
    if (q.kind) {
      params = params.set('kind', q.kind);
    }
    if (q.assignee) {
      params = params.set('assignee', q.assignee);
    }
    if (q.overdue) {
      params = params.set('overdue', 'true');
    }
    if (q.assetId) {
      params = params.set('assetId', q.assetId);
    }
    return this.http.get<PageResponse<ExposureSummary>>(`${this.api}/exposures`, { params });
  }

  dashboard(): Observable<ExposureDashboard> {
    return this.http.get<ExposureDashboard>(`${this.api}/exposures/dashboard`);
  }

  get(id: string): Observable<ExposureDetail> {
    return this.http.get<ExposureDetail>(`${this.api}/exposures/${id}`);
  }

  history(id: string): Observable<ExposureEvent[]> {
    return this.http.get<ExposureEvent[]>(`${this.api}/exposures/${id}/history`);
  }

  create(request: { assetId: string; kind: ExposureKind; vulnerabilityId: string | null; title: string | null;
    details: string | null; severity: Severity | null; port: number | null }): Observable<ExposureDetail> {
    return this.http.post<ExposureDetail>(`${this.api}/exposures`, request);
  }

  startRemediation(e: ExposureDetail, assigneeId: string | null): Observable<ExposureDetail> {
    return this.http.post<ExposureDetail>(`${this.api}/exposures/${e.summary.id}/start-remediation`, { version: e.version, assigneeId });
  }

  close(e: ExposureDetail, how: 'remediate' | 'false-positive' | 'reopen', note: string): Observable<ExposureDetail> {
    return this.http.post<ExposureDetail>(`${this.api}/exposures/${e.summary.id}/${how}`, { version: e.version, note: note.trim() });
  }

  acceptRisk(e: ExposureDetail, reason: string, untilDate: string): Observable<ExposureDetail> {
    return this.http.post<ExposureDetail>(`${this.api}/exposures/${e.summary.id}/accept-risk`,
      { version: e.version, reason: reason.trim(), until: `${untilDate}T23:59:00Z` });
  }

  assign(e: ExposureDetail, assigneeId: string | null): Observable<ExposureDetail> {
    return this.http.post<ExposureDetail>(`${this.api}/exposures/${e.summary.id}/assign`, { version: e.version, assigneeId });
  }

  comment(id: string, text: string): Observable<ExposureEvent[]> {
    return this.http.post<ExposureEvent[]>(`${this.api}/exposures/${id}/comments`, { text: text.trim() });
  }

  assignees(): Observable<{ id: string; displayName: string }[]> {
    return this.http.get<{ id: string; displayName: string }[]>(`${this.api}/users/assignees`, { params: { capability: 'EXPOSURES' } });
  }

  vulnerabilities(q = ''): Observable<Vulnerability[]> {
    return this.http.get<Vulnerability[]>(`${this.api}/vulnerabilities`, { params: q.trim() ? { q: q.trim() } : {} });
  }

  createVulnerability(request: VulnerabilityRequest): Observable<Vulnerability> {
    return this.http.post<Vulnerability>(`${this.api}/vulnerabilities`, request);
  }

  scans(): Observable<ScanSummary[]> {
    return this.http.get<ScanSummary[]>(`${this.api}/exposure-scans`);
  }

  scan(assetId: string | null): Observable<ScanSummary> {
    return this.http.post<ScanSummary>(`${this.api}/exposure-scans`, { assetId });
  }
}

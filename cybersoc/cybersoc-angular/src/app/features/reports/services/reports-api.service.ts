import { HttpClient, HttpResponse } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, map } from 'rxjs';

import { environment } from '../../../../environments/environment';
import {
  DashboardData,
  DashboardDetail,
  DashboardSummary,
  ReportDetail,
  ReportRequest,
  ReportSummary,
  ReportTypeView,
  RunDetail,
  Widget
} from '../models/report.models';

/** Typed client for /api/v1/reports, /report-runs, /report-types and /dashboards. */
@Injectable()
export class ReportsApiService {
  private readonly api = environment.apiBaseUrl;

  constructor(private readonly http: HttpClient) {}

  types(): Observable<ReportTypeView[]> {
    return this.http.get<ReportTypeView[]>(`${this.api}/report-types`);
  }

  list(): Observable<ReportSummary[]> {
    return this.http.get<ReportSummary[]>(`${this.api}/reports`);
  }

  get(id: string): Observable<ReportDetail> {
    return this.http.get<ReportDetail>(`${this.api}/reports/${id}`);
  }

  create(request: ReportRequest): Observable<ReportDetail> {
    return this.http.post<ReportDetail>(`${this.api}/reports`, request);
  }

  update(report: ReportDetail, request: ReportRequest): Observable<ReportDetail> {
    return this.http.put<ReportDetail>(`${this.api}/reports/${report.summary.id}`, { ...request, version: report.version });
  }

  delete(report: ReportDetail): Observable<void> {
    return this.http.delete<void>(`${this.api}/reports/${report.summary.id}`, { params: { version: report.version } });
  }

  generate(id: string): Observable<RunDetail> {
    return this.http.post<RunDetail>(`${this.api}/reports/${id}/runs`, {});
  }

  run(id: string): Observable<RunDetail> {
    return this.http.get<RunDetail>(`${this.api}/report-runs/${id}`);
  }

  /** Downloads an export as a Blob (the request carries the bearer token, so a plain link would not work). */
  export(runId: string, format: 'csv' | 'json'): Observable<{ blob: Blob; filename: string }> {
    return this.http.get(`${this.api}/report-runs/${runId}/export`, { params: { format }, responseType: 'blob', observe: 'response' })
      .pipe(map((response: HttpResponse<Blob>) => ({
        blob: response.body ?? new Blob(),
        filename: filenameOf(response.headers.get('Content-Disposition')) ?? `report.${format}`
      })));
  }

  dashboards(): Observable<DashboardSummary[]> {
    return this.http.get<DashboardSummary[]>(`${this.api}/dashboards`);
  }

  dashboard(id: string): Observable<DashboardDetail> {
    return this.http.get<DashboardDetail>(`${this.api}/dashboards/${id}`);
  }

  dashboardData(id: string): Observable<DashboardData> {
    return this.http.get<DashboardData>(`${this.api}/dashboards/${id}/data`);
  }

  saveDashboard(existing: DashboardDetail | null, request: { name: string; description: string | null; shared: boolean;
    widgets: Widget[] }): Observable<DashboardDetail> {
    return existing
      ? this.http.put<DashboardDetail>(`${this.api}/dashboards/${existing.summary.id}`, { ...request, version: existing.version })
      : this.http.post<DashboardDetail>(`${this.api}/dashboards`, request);
  }

  deleteDashboard(d: DashboardDetail): Observable<void> {
    return this.http.delete<void>(`${this.api}/dashboards/${d.summary.id}`, { params: { version: d.version } });
  }
}

/** The file name of a Content-Disposition header (attachment; filename="REP-000001.csv"). */
export function filenameOf(header: string | null): string | null {
  const match = header ? /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(header) : null;
  return match ? decodeURIComponent(match[1]) : null;
}

/** Saves a Blob as a file through a temporary object URL. */
export function saveBlob(blob: Blob, filename: string, doc: Document = document): void {
  const url = URL.createObjectURL(blob);
  const link = doc.createElement('a');
  link.href = url;
  link.download = filename;
  link.rel = 'noopener';
  doc.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

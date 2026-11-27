import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';

import { environment } from '../../../../environments/environment';
import { PageResponse } from '../../../core/models/api.model';
import {
  Coverage,
  CreateRuleRequest,
  DefinitionRequest,
  RuleAction,
  RuleAlert,
  RuleDetail,
  RuleQuery,
  RuleSummary,
  RuleTimelineEntry,
  TestCase,
  TestRun,
  VersionResponse
} from '../models/detection.models';

/** Typed client for /api/v1/detections. */
@Injectable()
export class DetectionApiService {
  private readonly api = `${environment.apiBaseUrl}/detections`;

  constructor(private readonly http: HttpClient) {}

  search(query: RuleQuery): Observable<PageResponse<RuleSummary>> {
    let params = new HttpParams().set('sort', `${query.sort},${query.direction}`).set('page', query.page).set('size', query.size);
    if (query.status.length) {
      params = params.set('status', query.status.join(','));
    }
    if (query.severity.length) {
      params = params.set('severity', query.severity.join(','));
    }
    if (query.q.trim()) {
      params = params.set('q', query.q.trim());
    }
    if (query.technique.trim()) {
      params = params.set('technique', query.technique.trim().toUpperCase());
    }
    return this.http.get<PageResponse<RuleSummary>>(`${this.api}/rules`, { params });
  }

  create(request: CreateRuleRequest): Observable<RuleDetail> {
    return this.http.post<RuleDetail>(`${this.api}/rules`, request);
  }

  get(id: string): Observable<RuleDetail> {
    return this.http.get<RuleDetail>(`${this.api}/rules/${id}`);
  }

  update(rule: RuleDetail, change: { name?: string; description?: string; techniqueIds?: string[] }): Observable<RuleDetail> {
    return this.http.patch<RuleDetail>(`${this.api}/rules/${rule.id}`, { ...change, version: rule.version });
  }

  versions(id: string): Observable<VersionResponse[]> {
    return this.http.get<VersionResponse[]>(`${this.api}/rules/${id}/versions`);
  }

  newVersion(rule: RuleDetail, definition: DefinitionRequest, changeNote: string): Observable<RuleDetail> {
    return this.http.post<RuleDetail>(`${this.api}/rules/${rule.id}/versions`,
      { definition, changeNote: changeNote || null, version: rule.version });
  }

  restore(rule: RuleDetail, versionNo: number): Observable<RuleDetail> {
    return this.http.post<RuleDetail>(`${this.api}/rules/${rule.id}/restore`, { versionNo, version: rule.version });
  }

  lifecycle(rule: RuleDetail, action: RuleAction, note: string): Observable<RuleDetail> {
    return this.http.post<RuleDetail>(`${this.api}/rules/${rule.id}/${action.toLowerCase()}`,
      { version: rule.version, note: note || null });
  }

  testCases(id: string): Observable<TestCase[]> {
    return this.http.get<TestCase[]>(`${this.api}/rules/${id}/test-cases`);
  }

  addTestCase(id: string, name: string, event: Record<string, string>, expectMatch: boolean): Observable<TestCase> {
    return this.http.post<TestCase>(`${this.api}/rules/${id}/test-cases`, { name, event, expectMatch });
  }

  removeTestCase(id: string, caseId: string): Observable<void> {
    return this.http.delete<void>(`${this.api}/rules/${id}/test-cases/${caseId}`);
  }

  testRuns(id: string): Observable<TestRun[]> {
    return this.http.get<TestRun[]>(`${this.api}/rules/${id}/tests`);
  }

  runTest(id: string, versionNo: number | null, backtestDays: number): Observable<TestRun> {
    return this.http.post<TestRun>(`${this.api}/rules/${id}/tests`, { versionNo, backtestDays });
  }

  alerts(id: string): Observable<RuleAlert[]> {
    return this.http.get<RuleAlert[]>(`${this.api}/rules/${id}/alerts`);
  }

  timeline(id: string): Observable<RuleTimelineEntry[]> {
    return this.http.get<RuleTimelineEntry[]>(`${this.api}/rules/${id}/timeline`);
  }

  coverage(): Observable<Coverage> {
    return this.http.get<Coverage>(`${this.api}/coverage`);
  }
}

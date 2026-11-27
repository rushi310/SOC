import { HttpClient } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';

import { environment } from '../../../../environments/environment';
import {
  CatalogEntry,
  HealthCheck,
  IngestBatch,
  IntegrationDetail,
  IntegrationSummary,
  TokenResponse
} from '../models/integration.models';

/** Typed client for /api/v1/integrations. Secrets only ever travel from the browser to the API, never back. */
@Injectable()
export class IntegrationsApiService {
  private readonly api = `${environment.apiBaseUrl}/integrations`;

  constructor(private readonly http: HttpClient) {}

  catalog(): Observable<CatalogEntry[]> {
    return this.http.get<CatalogEntry[]>(`${this.api}/catalog`);
  }

  list(): Observable<IntegrationSummary[]> {
    return this.http.get<IntegrationSummary[]>(this.api);
  }

  get(id: string): Observable<IntegrationDetail> {
    return this.http.get<IntegrationDetail>(`${this.api}/${id}`);
  }

  create(connectorType: string, name: string, config: Record<string, string>, secrets: Record<string, string>):
    Observable<IntegrationDetail> {
    return this.http.post<IntegrationDetail>(this.api, { connectorType, name, config, secrets });
  }

  update(integration: IntegrationDetail, change: { name?: string; config?: Record<string, string>; secrets?: Record<string, string> }):
    Observable<IntegrationDetail> {
    return this.http.patch<IntegrationDetail>(`${this.api}/${integration.summary.id}`, { ...change, version: integration.version });
  }

  setEnabled(integration: IntegrationDetail, enabled: boolean): Observable<IntegrationDetail> {
    return this.http.post<IntegrationDetail>(`${this.api}/${integration.summary.id}/${enabled ? 'enable' : 'disable'}`,
      { version: integration.version });
  }

  checkHealth(id: string): Observable<HealthCheck> {
    return this.http.post<HealthCheck>(`${this.api}/${id}/health-checks`, {});
  }

  health(id: string): Observable<HealthCheck[]> {
    return this.http.get<HealthCheck[]>(`${this.api}/${id}/health-checks`);
  }

  batches(id: string): Observable<IngestBatch[]> {
    return this.http.get<IngestBatch[]>(`${this.api}/${id}/ingestion`);
  }

  rotateToken(integration: IntegrationDetail): Observable<TokenResponse> {
    return this.http.post<TokenResponse>(`${this.api}/${integration.summary.id}/ingest-token`, { version: integration.version });
  }
}

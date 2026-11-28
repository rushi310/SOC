import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';

import { environment } from '../../../../environments/environment';
import { PageResponse } from '../../../core/models/api.model';
import {
  AssetDetail,
  AssetEvent,
  AssetQuery,
  AssetRequest,
  AssetRisk,
  AssetSummary,
  DiscoveryRunDetail,
  DiscoveryRunSummary,
  DiscoverySource,
  Facets,
  LinkTargetType,
  Relations
} from '../models/asset.models';

/** Typed client for /api/v1/assets and /api/v1/asset-discovery (plus the asset risk from the exposure API). */
@Injectable()
export class AssetsApiService {
  private readonly api = environment.apiBaseUrl;

  constructor(private readonly http: HttpClient) {}

  search(q: AssetQuery): Observable<PageResponse<AssetSummary>> {
    let params = new HttpParams().set('page', q.page).set('size', q.size).set('status', q.status)
      .set('sort', `${q.sort},${q.sort === 'hostname' || q.sort === 'reference' ? 'asc' : 'desc'}`);
    if (q.q.trim()) {
      params = params.set('q', q.q.trim());
    }
    for (const [key, values] of [['type', q.type], ['criticality', q.criticality], ['environment', q.environment]] as const) {
      if (values.length) {
        params = params.set(key, values.join(','));
      }
    }
    if (q.internetFacing) {
      params = params.set('internetFacing', q.internetFacing);
    }
    return this.http.get<PageResponse<AssetSummary>>(`${this.api}/assets`, { params });
  }

  facets(): Observable<Facets> {
    return this.http.get<Facets>(`${this.api}/assets/facets`);
  }

  get(id: string): Observable<AssetDetail> {
    return this.http.get<AssetDetail>(`${this.api}/assets/${id}`);
  }

  create(request: AssetRequest): Observable<AssetDetail> {
    return this.http.post<AssetDetail>(`${this.api}/assets`, request);
  }

  update(asset: AssetDetail, request: AssetRequest): Observable<AssetDetail> {
    return this.http.put<AssetDetail>(`${this.api}/assets/${asset.summary.id}`, { ...request, version: asset.version });
  }

  setRetired(asset: AssetDetail, retired: boolean): Observable<AssetDetail> {
    return this.http.post<AssetDetail>(`${this.api}/assets/${asset.summary.id}/${retired ? 'retire' : 'reactivate'}`,
      { version: asset.version });
  }

  history(id: string): Observable<AssetEvent[]> {
    return this.http.get<AssetEvent[]>(`${this.api}/assets/${id}/history`);
  }

  relations(id: string): Observable<Relations> {
    return this.http.get<Relations>(`${this.api}/assets/${id}/relations`);
  }

  link(id: string, type: LinkTargetType, reference: string, note: string): Observable<Relations> {
    return this.http.post<Relations>(`${this.api}/assets/${id}/links`, { type, reference: reference.trim(), note: note.trim() || null });
  }

  unlink(id: string, linkId: string): Observable<Relations> {
    return this.http.delete<Relations>(`${this.api}/assets/${id}/links/${linkId}`);
  }

  risk(id: string): Observable<AssetRisk> {
    return this.http.get<AssetRisk>(`${this.api}/exposures/assets/${id}/risk`);
  }

  owners(): Observable<{ id: string; displayName: string }[]> {
    return this.http.get<{ id: string; displayName: string }[]>(`${this.api}/users/assignees`, { params: { capability: 'ASSET_OWNERS' } });
  }

  runs(): Observable<DiscoveryRunSummary[]> {
    return this.http.get<DiscoveryRunSummary[]>(`${this.api}/asset-discovery/runs`);
  }

  run(id: string): Observable<DiscoveryRunDetail> {
    return this.http.get<DiscoveryRunDetail>(`${this.api}/asset-discovery/runs/${id}`);
  }

  discover(source: DiscoverySource, scope: string): Observable<DiscoveryRunDetail> {
    return this.http.post<DiscoveryRunDetail>(`${this.api}/asset-discovery/runs`, { source, scope: scope.trim() });
  }

  review(runId: string, resultIds: string[], decision: 'ACCEPT' | 'IGNORE', criticality: string | null): Observable<DiscoveryRunDetail> {
    return this.http.post<DiscoveryRunDetail>(`${this.api}/asset-discovery/runs/${runId}/review`, { resultIds, decision, criticality });
  }
}

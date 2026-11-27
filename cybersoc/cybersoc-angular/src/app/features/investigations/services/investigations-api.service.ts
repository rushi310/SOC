import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, catchError, map, of, throwError } from 'rxjs';

import { environment } from '../../../../environments/environment';
import { ApiError, PageResponse } from '../../../core/models/api.model';
import {
  CreateInvestigationRequest,
  InvestigationDetail,
  InvestigationEvidence,
  InvestigationEvidenceKind,
  InvestigationNote,
  InvestigationQuery,
  InvestigationStatus,
  InvestigationSummary,
  InvestigationTimelineEntry,
  LinkedIndicator,
  LinkedRecord,
  ObservableItem,
  ObservableType,
  Priority,
  Promotion,
  Relation,
  Relationship,
  Verdict
} from '../models/investigation.models';

export type LinkKind = 'alerts' | 'incidents';

/** Typed client for /api/v1/investigations (plus reference lookups on the alert and incident APIs). */
@Injectable()
export class InvestigationsApiService {
  private readonly api = `${environment.apiBaseUrl}/investigations`;

  constructor(private readonly http: HttpClient) {}

  search(query: InvestigationQuery): Observable<PageResponse<InvestigationSummary>> {
    let params = new HttpParams()
      .set('sort', `${query.sort},${query.direction}`)
      .set('page', query.page)
      .set('size', query.size);
    const lists: [string, readonly string[]][] = [
      ['status', query.status], ['priority', query.priority], ['verdict', query.verdict]
    ];
    for (const [key, values] of lists) {
      if (values.length) {
        params = params.set(key, values.join(','));
      }
    }
    if (query.q.trim()) {
      params = params.set('q', query.q.trim());
    }
    if (query.owner) {
      params = params.set('owner', query.owner);
    }
    return this.http.get<PageResponse<InvestigationSummary>>(this.api, { params });
  }

  create(request: CreateInvestigationRequest): Observable<InvestigationDetail> {
    return this.http.post<InvestigationDetail>(this.api, request);
  }

  get(id: string): Observable<InvestigationDetail> {
    return this.http.get<InvestigationDetail>(`${this.api}/${id}`);
  }

  update(investigation: InvestigationDetail, change: { title?: string; hypothesis?: string; priority?: Priority }):
    Observable<InvestigationDetail> {
    return this.http.patch<InvestigationDetail>(`${this.api}/${investigation.id}`, { ...change, version: investigation.version });
  }

  assign(investigation: InvestigationDetail, ownerId: string | null): Observable<InvestigationDetail> {
    return this.http.post<InvestigationDetail>(`${this.api}/${investigation.id}/assign`,
      { ownerId, version: investigation.version });
  }

  transition(investigation: InvestigationDetail, status: InvestigationStatus,
             change: { verdict?: Verdict | null; conclusion?: string | null; note?: string }): Observable<InvestigationDetail> {
    return this.http.post<InvestigationDetail>(`${this.api}/${investigation.id}/transition`,
      { status, ...change, version: investigation.version });
  }

  // ---- links -----------------------------------------------------------------------

  linked(id: string, kind: LinkKind): Observable<LinkedRecord[]> {
    return this.http.get<LinkedRecord[]>(`${this.api}/${id}/${kind}`);
  }

  link(id: string, kind: LinkKind, ids: string[]): Observable<LinkedRecord[]> {
    return this.http.post<LinkedRecord[]>(`${this.api}/${id}/${kind}`, { ids });
  }

  unlink(id: string, kind: LinkKind, targetId: string): Observable<void> {
    return this.http.delete<void>(`${this.api}/${id}/${kind}/${targetId}`);
  }

  /** Finds an alert (ALT-…) or incident (INC-…) by its exact reference through its own API. */
  findByReference(kind: LinkKind, reference: string): Observable<{ id: string; reference: string } | null> {
    const wanted = reference.trim().toUpperCase();
    const params: Record<string, string | number> = { q: wanted, size: 5 };
    params['status'] = kind === 'alerts'
      ? 'NEW,IN_PROGRESS,ESCALATED,CLOSED'
      : 'OPEN,INVESTIGATING,CONTAINED,ERADICATED,RECOVERED,IN_REVIEW,CLOSED';
    return this.http
      .get<PageResponse<{ id: string; reference: string }>>(`${environment.apiBaseUrl}/${kind}`, { params })
      .pipe(map((page) => page.content.find((r) => r.reference.toUpperCase() === wanted) ?? null));
  }

  // ---- threat-intel indicators ------------------------------------------------------

  indicators(id: string): Observable<LinkedIndicator[]> {
    return this.http.get<LinkedIndicator[]>(`${this.api}/${id}/indicators`);
  }

  linkIndicators(id: string, indicatorIds: string[]): Observable<LinkedIndicator[]> {
    return this.http.post<LinkedIndicator[]>(`${this.api}/${id}/indicators`, { ids: indicatorIds });
  }

  unlinkIndicator(id: string, indicatorId: string): Observable<void> {
    return this.http.delete<void>(`${this.api}/${id}/indicators/${indicatorId}`);
  }

  /** The indicator for a value through the threat-intel API, or null when there is none (404). */
  findIndicator(type: ObservableType, value: string): Observable<{ id: string } | null> {
    return this.http
      .get<{ id: string }>(`${environment.apiBaseUrl}/intel/indicators/lookup`, { params: { type, value: value.trim() } })
      .pipe(catchError((e: ApiError) => (e.status === 404 ? of(null) : throwError(() => e))));
  }

  promote(id: string, observableId: string): Observable<Promotion> {
    return this.http.post<Promotion>(`${this.api}/${id}/observables/${observableId}/promote`, {});
  }

  // ---- observables and relationships -----------------------------------------------

  observables(id: string): Observable<ObservableItem[]> {
    return this.http.get<ObservableItem[]>(`${this.api}/${id}/observables`);
  }

  addObservable(id: string, observable: { type: ObservableType; value: string; note: string | null }): Observable<ObservableItem> {
    return this.http.post<ObservableItem>(`${this.api}/${id}/observables`, observable);
  }

  removeObservable(id: string, observableId: string): Observable<void> {
    return this.http.delete<void>(`${this.api}/${id}/observables/${observableId}`);
  }

  relationships(id: string): Observable<Relationship[]> {
    return this.http.get<Relationship[]>(`${this.api}/${id}/relationships`);
  }

  addRelationship(id: string, relationship: { sourceId: string; targetId: string; relation: Relation; note: string | null }):
    Observable<Relationship> {
    return this.http.post<Relationship>(`${this.api}/${id}/relationships`, relationship);
  }

  removeRelationship(id: string, relationshipId: string): Observable<void> {
    return this.http.delete<void>(`${this.api}/${id}/relationships/${relationshipId}`);
  }

  // ---- evidence, notes, timeline ---------------------------------------------------

  evidence(id: string): Observable<InvestigationEvidence[]> {
    return this.http.get<InvestigationEvidence[]>(`${this.api}/${id}/evidence`);
  }

  addEvidence(id: string, item: { kind: InvestigationEvidenceKind; label: string; value: string; sha256: string | null }):
    Observable<InvestigationEvidence> {
    return this.http.post<InvestigationEvidence>(`${this.api}/${id}/evidence`, item);
  }

  notes(id: string): Observable<InvestigationNote[]> {
    return this.http.get<InvestigationNote[]>(`${this.api}/${id}/notes`);
  }

  addNote(id: string, text: string): Observable<InvestigationNote> {
    return this.http.post<InvestigationNote>(`${this.api}/${id}/notes`, { text });
  }

  timeline(id: string): Observable<InvestigationTimelineEntry[]> {
    return this.http.get<InvestigationTimelineEntry[]>(`${this.api}/${id}/timeline`);
  }
}

import { HttpClient } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, catchError, shareReplay, throwError } from 'rxjs';

import { environment } from '../../../environments/environment';
import { AttackTactic, EventRow, FieldInfo, QueryResult, ValidationResult } from './telemetry.models';

/**
 * Typed client for /api/v1/telemetry and /api/v1/attack, shared by Threat Hunting and Detection Engineering.
 * The field reference and the ATT&CK matrix are reference data: fetched once per session (again after an error).
 */
@Injectable({ providedIn: 'root' })
export class TelemetryApiService {
  private readonly api = environment.apiBaseUrl;
  private fields$?: Observable<FieldInfo[]>;
  private matrix$?: Observable<AttackTactic[]>;

  constructor(private readonly http: HttpClient) {}

  fields(): Observable<FieldInfo[]> {
    this.fields$ ??= this.cached(this.http.get<FieldInfo[]>(`${this.api}/telemetry/fields`), () => (this.fields$ = undefined));
    return this.fields$;
  }

  matrix(): Observable<AttackTactic[]> {
    this.matrix$ ??= this.cached(this.http.get<AttackTactic[]>(`${this.api}/attack/matrix`), () => (this.matrix$ = undefined));
    return this.matrix$;
  }

  validate(query: string, allowAggregation = true): Observable<ValidationResult> {
    return this.http.post<ValidationResult>(`${this.api}/telemetry/validate`, { query, allowAggregation });
  }

  search(query: string, from?: string, to?: string, limit?: number): Observable<QueryResult> {
    return this.http.post<QueryResult>(`${this.api}/telemetry/search`, { query, from, to, limit });
  }

  event(id: string): Observable<EventRow> {
    return this.http.get<EventRow>(`${this.api}/telemetry/events/${id}`);
  }

  private cached<T>(source: Observable<T>, reset: () => void): Observable<T> {
    return source.pipe(
      catchError((error) => {
        reset();
        return throwError(() => error);
      }),
      shareReplay({ bufferSize: 1, refCount: false })
    );
  }
}

import { HttpClient } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, shareReplay } from 'rxjs';

import { environment } from '../../../environments/environment';
import { AuthService } from '../auth/auth.service';

/** A user who can be given work (GET /users/assignees). Only id and name: no emails or roles. */
export interface Assignee {
  id: string;
  displayName: string;
}

export type AssigneeCapability = 'ALERTS' | 'INCIDENTS' | 'INVESTIGATIONS';

/**
 * Pick-list of assignable users. Lives in core because the alert, incident and investigation features use it
 * (features never import each other).
 *
 * Cached per signed-in user and capability: after sign-out and sign-in as someone else (possibly another
 * tenant) the old list is never reused. The server re-validates every assignment anyway.
 */
@Injectable({ providedIn: 'root' })
export class AssigneeDirectoryService {
  private readonly cache = new Map<string, Observable<Assignee[]>>();

  constructor(private readonly http: HttpClient, private readonly auth: AuthService) {}

  assignees(capability: AssigneeCapability): Observable<Assignee[]> {
    const key = `${this.auth.currentUser?.id ?? 'anonymous'}:${capability}`;
    let cached = this.cache.get(key);
    if (!cached) {
      cached = this.http
        .get<Assignee[]>(`${environment.apiBaseUrl}/users/assignees`, { params: { capability } })
        .pipe(shareReplay({ bufferSize: 1, refCount: false }));
      this.cache.set(key, cached);
    }
    return cached;
  }
}

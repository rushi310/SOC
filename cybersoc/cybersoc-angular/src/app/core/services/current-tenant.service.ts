import { HttpClient } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, catchError, of, shareReplay, switchMap } from 'rxjs';

import { environment } from '../../../environments/environment';
import { AuthService } from '../auth/auth.service';

/** GET /api/v1/tenant: the signed-in user's organisation. */
export interface CurrentTenant {
  id: string;
  slug: string;
  name: string;
  environment: string;
  status: string;
}

/**
 * The signed-in user's organisation (name and environment label), shared by the top bar and the sidebar.
 * Re-read whenever the signed-in user changes (another user may belong to another organisation); null when signed out
 * or on failure.
 */
@Injectable({ providedIn: 'root' })
export class CurrentTenantService {
  readonly tenant$: Observable<CurrentTenant | null> = this.auth.user$.pipe(
    switchMap((user) => (user
      ? this.http.get<CurrentTenant>(`${environment.apiBaseUrl}/tenant`).pipe(catchError(() => of(null)))
      : of(null))),
    shareReplay({ bufferSize: 1, refCount: true })
  );

  constructor(private readonly http: HttpClient, private readonly auth: AuthService) {}
}

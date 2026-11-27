import { HttpClient, HttpXsrfTokenExtractor } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { BehaviorSubject, Observable, catchError, distinctUntilChanged, finalize, map, of, shareReplay, switchMap, tap } from 'rxjs';

import { environment } from '../../../environments/environment';
import { AuthResponse, AuthUser, LoginRequest } from './auth.models';

/**
 * Owns the client-side session.
 *
 * Security model:
 *  - The access token (15 min JWT) is kept ONLY in memory: never localStorage/sessionStorage,
 *    so an XSS payload cannot read a long-lived credential from storage.
 *  - The refresh token lives in an HttpOnly cookie that this code can never read. After a page
 *    reload the session is restored by calling /auth/refresh (see restoreSession()).
 *  - Refresh and logout are cookie-authenticated, so they carry a CSRF token: Angular's built-in
 *    XSRF interceptor copies the XSRF-TOKEN cookie into the X-XSRF-TOKEN header.
 *
 * The UI uses hasPermission() only to hide what the user cannot do. The API enforces every rule itself.
 */
@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly api = `${environment.apiBaseUrl}/auth`;
  private accessToken: string | null = null;
  private readonly userSubject = new BehaviorSubject<AuthUser | null>(null);
  /** Shared by concurrent callers so N parallel 401s trigger exactly one refresh request. */
  private refreshInFlight$: Observable<string> | null = null;

  readonly user$: Observable<AuthUser | null> = this.userSubject.asObservable();
  readonly isAuthenticated$: Observable<boolean> = this.user$.pipe(map(Boolean), distinctUntilChanged());

  constructor(private readonly http: HttpClient, private readonly xsrfTokens: HttpXsrfTokenExtractor) {}

  get token(): string | null {
    return this.accessToken;
  }

  get currentUser(): AuthUser | null {
    return this.userSubject.value;
  }

  isAuthenticated(): boolean {
    return this.accessToken !== null && this.userSubject.value !== null;
  }

  hasPermission(permission: string): boolean {
    return this.userSubject.value?.permissions.includes(permission) ?? false;
  }

  hasAnyPermission(permissions: readonly string[]): boolean {
    return permissions.some((p) => this.hasPermission(p));
  }

  login(credentials: LoginRequest): Observable<AuthUser> {
    return this.http.post<AuthResponse>(`${this.api}/login`, credentials).pipe(
      tap((response) => this.startSession(response)),
      map((response) => response.user)
    );
  }

  /** Rotates the refresh cookie and returns a fresh access token. Concurrent calls share one request. */
  refresh(): Observable<string> {
    if (!this.refreshInFlight$) {
      this.refreshInFlight$ = this.withCsrfToken(() => this.http.post<AuthResponse>(`${this.api}/refresh`, {})).pipe(
        tap((response) => this.startSession(response)),
        map((response) => response.accessToken),
        finalize(() => (this.refreshInFlight$ = null)),
        shareReplay({ bufferSize: 1, refCount: false })
      );
    }
    return this.refreshInFlight$;
  }

  /**
   * Called once at start-up (APP_INITIALIZER). A valid refresh cookie silently restores the session;
   * otherwise the app starts signed out. Never errors.
   */
  restoreSession(): Observable<void> {
    return this.refresh().pipe(
      map(() => undefined),
      catchError(() => {
        this.clearSession();
        return of(undefined);
      })
    );
  }

  /** Revokes the server-side session. Local state is cleared even if the server call fails. */
  logout(): Observable<void> {
    return this.withCsrfToken(() => this.http.post<void>(`${this.api}/logout`, {})).pipe(
      catchError(() => of(undefined)),
      map(() => undefined),
      finalize(() => this.clearSession())
    );
  }

  clearSession(): void {
    this.accessToken = null;
    if (this.userSubject.value !== null) {
      this.userSubject.next(null);
    }
  }

  private startSession(response: AuthResponse): void {
    this.accessToken = response.accessToken;
    this.userSubject.next(response.user);
  }

  /** Makes sure the XSRF-TOKEN cookie exists before a cookie-authenticated POST. */
  private withCsrfToken<T>(request: () => Observable<T>): Observable<T> {
    const prime$: Observable<unknown> = this.xsrfTokens.getToken() ? of(null) : this.http.get<void>(`${this.api}/csrf`);
    return prime$.pipe(switchMap(request));
  }
}

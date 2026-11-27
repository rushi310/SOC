import { HttpErrorResponse, HttpEvent, HttpHandler, HttpInterceptor, HttpRequest } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Router } from '@angular/router';
import { Observable, catchError, switchMap, throwError } from 'rxjs';

import { environment } from '../../../environments/environment';
import { AuthService } from '../auth/auth.service';

/** Auth endpoints that must never carry the bearer token or trigger a refresh loop. */
const AUTH_ENDPOINTS = ['/auth/login', '/auth/refresh', '/auth/logout', '/auth/csrf'];

/**
 * 1. Adds `Authorization: Bearer <token>` to requests for OUR API only (never to third-party URLs).
 * 2. On 401, refreshes the access token once and retries the original request.
 * 3. If the refresh itself fails, the session is over: clear it and send the user to /login.
 *
 * Registered after HttpErrorInterceptor so it sees the raw HttpErrorResponse.
 */
@Injectable()
export class AuthInterceptor implements HttpInterceptor {
  constructor(private readonly auth: AuthService, private readonly router: Router) {}

  intercept(request: HttpRequest<unknown>, next: HttpHandler): Observable<HttpEvent<unknown>> {
    if (!this.isApiRequest(request.url) || this.isAuthEndpoint(request.url)) {
      return next.handle(request);
    }

    const token = this.auth.token;
    return next.handle(token ? withToken(request, token) : request).pipe(
      catchError((error: unknown) => {
        if (!(error instanceof HttpErrorResponse) || error.status !== 401 || token === null) {
          return throwError(() => error);
        }
        return this.auth.refresh().pipe(
          catchError(() => {
            this.endSession();
            return throwError(() => error);
          }),
          // Errors of the retried request (403, 500 ...) propagate normally; they are not session problems.
          switchMap((freshToken) => next.handle(withToken(request, freshToken)))
        );
      })
    );
  }

  private endSession(): void {
    this.auth.clearSession();
    const current = this.router.url;
    if (!current.startsWith('/login')) {
      this.router.navigate(['/login'], { queryParams: { reason: 'expired', returnUrl: current } });
    }
  }

  private isApiRequest(url: string): boolean {
    return url.startsWith(environment.apiBaseUrl);
  }

  private isAuthEndpoint(url: string): boolean {
    const path = url.substring(environment.apiBaseUrl.length).split('?')[0];
    return AUTH_ENDPOINTS.includes(path);
  }
}

function withToken(request: HttpRequest<unknown>, token: string): HttpRequest<unknown> {
  return request.clone({ setHeaders: { Authorization: `Bearer ${token}` } });
}

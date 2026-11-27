import { HTTP_INTERCEPTORS, HttpClient } from '@angular/common/http';
import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { Observable, of, throwError } from 'rxjs';

import { AuthService } from '../auth/auth.service';
import { AuthInterceptor } from './auth.interceptor';

describe('AuthInterceptor', () => {
  let http: HttpClient;
  let backend: HttpTestingController;
  let auth: { token: string | null; refresh: jasmine.Spy<() => Observable<string>>; clearSession: jasmine.Spy };
  let router: { url: string; navigate: jasmine.Spy };

  beforeEach(() => {
    auth = { token: 'old-token', refresh: jasmine.createSpy('refresh'), clearSession: jasmine.createSpy('clearSession') };
    router = { url: '/alerts?page=2', navigate: jasmine.createSpy('navigate') };
    TestBed.configureTestingModule({
      imports: [HttpClientTestingModule],
      providers: [
        { provide: HTTP_INTERCEPTORS, useClass: AuthInterceptor, multi: true },
        { provide: AuthService, useValue: auth },
        { provide: Router, useValue: router }
      ]
    });
    http = TestBed.inject(HttpClient);
    backend = TestBed.inject(HttpTestingController);
  });

  afterEach(() => backend.verify());

  it('adds the bearer token to API requests', () => {
    http.get('/api/v1/dashboard/summary').subscribe();

    expect(backend.expectOne('/api/v1/dashboard/summary').request.headers.get('Authorization')).toBe('Bearer old-token');
  });

  it('never sends the token to other origins', () => {
    http.get('https://cdn.example.com/x.json').subscribe();

    expect(backend.expectOne('https://cdn.example.com/x.json').request.headers.has('Authorization')).toBeFalse();
  });

  it('does not attach the token to auth endpoints (an expired token would break refresh)', () => {
    http.post('/api/v1/auth/refresh', {}).subscribe();

    expect(backend.expectOne('/api/v1/auth/refresh').request.headers.has('Authorization')).toBeFalse();
  });

  it('on 401 refreshes once and retries the original request with the new token', () => {
    auth.refresh.and.returnValue(of('new-token'));
    let body: unknown;
    http.get('/api/v1/dashboard/summary').subscribe((b) => (body = b));

    backend.expectOne('/api/v1/dashboard/summary').flush({ code: 'TOKEN_EXPIRED' }, { status: 401, statusText: 'Unauthorized' });
    const retry = backend.expectOne('/api/v1/dashboard/summary');
    expect(retry.request.headers.get('Authorization')).toBe('Bearer new-token');
    retry.flush({ ok: true });

    expect(body).toEqual({ ok: true });
    expect(auth.refresh).toHaveBeenCalledTimes(1);
  });

  it('when the refresh fails, ends the session and redirects to login with the return URL', () => {
    auth.refresh.and.returnValue(throwError(() => new Error('refresh failed')));
    let status = 0;
    http.get('/api/v1/dashboard/summary').subscribe({ error: (e) => (status = e.status) });

    backend.expectOne('/api/v1/dashboard/summary').flush(null, { status: 401, statusText: 'Unauthorized' });

    expect(status).toBe(401);
    expect(auth.clearSession).toHaveBeenCalled();
    expect(router.navigate).toHaveBeenCalledWith(['/login'], { queryParams: { reason: 'expired', returnUrl: '/alerts?page=2' } });
  });

  it('does not refresh on 403: a permission problem is not a session problem', () => {
    let status = 0;
    http.get('/api/v1/audit-logs').subscribe({ error: (e) => (status = e.status) });

    backend.expectOne('/api/v1/audit-logs').flush({ code: 'FORBIDDEN' }, { status: 403, statusText: 'Forbidden' });

    expect(status).toBe(403);
    expect(auth.refresh).not.toHaveBeenCalled();
  });

  it('does not loop: a 401 on the retried request is returned to the caller', () => {
    auth.refresh.and.returnValue(of('new-token'));
    let status = 0;
    http.get('/api/v1/dashboard/summary').subscribe({ error: (e) => (status = e.status) });

    backend.expectOne('/api/v1/dashboard/summary').flush(null, { status: 401, statusText: 'Unauthorized' });
    backend.expectOne('/api/v1/dashboard/summary').flush(null, { status: 401, statusText: 'Unauthorized' });

    expect(status).toBe(401);
    expect(auth.refresh).toHaveBeenCalledTimes(1);
  });
});

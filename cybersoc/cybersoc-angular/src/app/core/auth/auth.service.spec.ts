import { HttpXsrfTokenExtractor } from '@angular/common/http';
import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { AuthResponse } from './auth.models';
import { AuthService } from './auth.service';

describe('AuthService', () => {
  let service: AuthService;
  let http: HttpTestingController;
  let xsrfToken: string | null;

  const response = (token = 'jwt-1'): AuthResponse => ({
    accessToken: token,
    tokenType: 'Bearer',
    expiresIn: 900,
    user: {
      id: 'u1', tenantId: 't1', email: 'tier1@cybersoc.example', displayName: 'Jordan Kim',
      roles: ['TIER1_ANALYST'], permissions: ['alerts.read', 'dashboard.read']
    }
  });

  beforeEach(() => {
    xsrfToken = 'xsrf-cookie-value';
    TestBed.configureTestingModule({
      imports: [HttpClientTestingModule],
      providers: [{ provide: HttpXsrfTokenExtractor, useValue: { getToken: () => xsrfToken } }]
    });
    service = TestBed.inject(AuthService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('login stores the access token in memory only and exposes the user and permissions', () => {
    let emitted = '';
    service.login({ email: 'tier1@cybersoc.example', password: 'pw' }).subscribe((u) => (emitted = u.displayName));

    const req = http.expectOne('/api/v1/auth/login');
    expect(req.request.method).toBe('POST');
    expect(req.request.body).toEqual({ email: 'tier1@cybersoc.example', password: 'pw' });
    req.flush(response());

    expect(emitted).toBe('Jordan Kim');
    expect(service.token).toBe('jwt-1');
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.hasPermission('alerts.read')).toBeTrue();
    expect(service.hasPermission('users.manage')).toBeFalse();
    expect(service.hasAnyPermission(['users.manage', 'dashboard.read'])).toBeTrue();
    expect(localStorage.length + sessionStorage.length).withContext('no token persisted to web storage').toBe(0);
  });

  it('concurrent refresh calls share ONE request (single flight)', () => {
    const tokens: string[] = [];
    service.refresh().subscribe((t) => tokens.push(t));
    service.refresh().subscribe((t) => tokens.push(t));
    service.refresh().subscribe((t) => tokens.push(t));

    http.expectOne('/api/v1/auth/refresh').flush(response('jwt-2'));

    expect(tokens).toEqual(['jwt-2', 'jwt-2', 'jwt-2']);
    expect(service.token).toBe('jwt-2');
  });

  it('primes the XSRF cookie before refresh when it is missing', () => {
    xsrfToken = null;
    service.refresh().subscribe();

    http.expectOne('/api/v1/auth/csrf').flush(null, { status: 204, statusText: 'No Content' });
    http.expectOne('/api/v1/auth/refresh').flush(response());
    expect(service.isAuthenticated()).toBeTrue();
  });

  it('restoreSession resolves signed-out (never errors) when there is no valid refresh cookie', () => {
    let completed = false;
    service.restoreSession().subscribe({ complete: () => (completed = true) });

    http.expectOne('/api/v1/auth/refresh').flush({ code: 'INVALID_REFRESH_TOKEN' }, { status: 401, statusText: 'Unauthorized' });

    expect(completed).toBeTrue();
    expect(service.isAuthenticated()).toBeFalse();
    expect(service.token).toBeNull();
  });

  it('logout revokes the server session and clears local state', () => {
    service.login({ email: 'a@b.example', password: 'pw' }).subscribe();
    http.expectOne('/api/v1/auth/login').flush(response());

    service.logout().subscribe();
    const req = http.expectOne('/api/v1/auth/logout');
    expect(req.request.method).toBe('POST');
    req.flush(null, { status: 204, statusText: 'No Content' });

    expect(service.isAuthenticated()).toBeFalse();
    expect(service.currentUser).toBeNull();
  });

  it('logout clears local state even if the server is unreachable', () => {
    service.login({ email: 'a@b.example', password: 'pw' }).subscribe();
    http.expectOne('/api/v1/auth/login').flush(response());

    service.logout().subscribe();
    http.expectOne('/api/v1/auth/logout').error(new ProgressEvent('error'), { status: 0 });

    expect(service.isAuthenticated()).toBeFalse();
  });
});

import { TestBed } from '@angular/core/testing';
import { ActivatedRouteSnapshot, Router, RouterStateSnapshot, UrlTree } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';

import { FakeAuthService, makeUser } from '../../testing/auth-testing';
import { AuthService } from '../auth/auth.service';
import { AuthGuard } from './auth.guard';
import { PermissionGuard } from './permission.guard';

describe('Route guards', () => {
  let auth: FakeAuthService;
  let router: Router;

  beforeEach(() => {
    auth = new FakeAuthService();
    TestBed.configureTestingModule({
      imports: [RouterTestingModule],
      providers: [{ provide: AuthService, useValue: auth }]
    });
    router = TestBed.inject(Router);
  });

  const state = (url: string) => ({ url } as RouterStateSnapshot);
  const routeWith = (permissions?: string[]) => ({ data: permissions ? { permissions } : {} } as unknown as ActivatedRouteSnapshot);

  describe('AuthGuard', () => {
    it('lets an authenticated user through', () => {
      auth.signIn(makeUser());

      expect(TestBed.inject(AuthGuard).canActivate(routeWith(), state('/alerts'))).toBeTrue();
    });

    it('redirects a signed-out user to /login and remembers the requested URL', () => {
      const result = TestBed.inject(AuthGuard).canActivate(routeWith(), state('/alerts?severity=HIGH'));

      expect(result instanceof UrlTree).toBeTrue();
      expect(router.serializeUrl(result as UrlTree)).toBe('/login?returnUrl=%2Falerts%3Fseverity%3DHIGH');
    });

    it('also protects child routes', () => {
      const result = TestBed.inject(AuthGuard).canActivateChild(routeWith(), state('/dashboard'));

      expect(result instanceof UrlTree).toBeTrue();
    });
  });

  describe('PermissionGuard', () => {
    it('allows a route with no permission requirement', () => {
      auth.signIn(makeUser([]));

      expect(TestBed.inject(PermissionGuard).canActivate(routeWith())).toBeTrue();
    });

    it('allows when the user holds ANY of the required permissions', () => {
      auth.signIn(makeUser(['incidents.read']));

      expect(TestBed.inject(PermissionGuard).canActivate(routeWith(['alerts.read', 'incidents.read']))).toBeTrue();
    });

    it('sends users without the permission to /forbidden', () => {
      auth.signIn(makeUser(['dashboard.read']));

      const result = TestBed.inject(PermissionGuard).canActivate(routeWith(['audit.read']));

      expect(router.serializeUrl(result as UrlTree)).toBe('/forbidden');
    });
  });
});

import { Injectable } from '@angular/core';
import { ActivatedRouteSnapshot, CanActivate, Router, UrlTree } from '@angular/router';

import { AuthService } from '../auth/auth.service';

/**
 * Route-level permission check. Declare on a route:
 *   { path: 'alerts', canActivate: [PermissionGuard], data: { permissions: ['alerts.read'] } }
 * The user needs ANY of the listed permissions. Otherwise they see /forbidden.
 *
 * UX only: it hides screens the API would refuse anyway.
 */
@Injectable({ providedIn: 'root' })
export class PermissionGuard implements CanActivate {
  constructor(private readonly auth: AuthService, private readonly router: Router) {}

  canActivate(route: ActivatedRouteSnapshot): boolean | UrlTree {
    const required = (route.data['permissions'] as string[] | undefined) ?? [];
    if (required.length === 0 || this.auth.hasAnyPermission(required)) {
      return true;
    }
    return this.router.createUrlTree(['/forbidden']);
  }
}

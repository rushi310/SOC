import { BehaviorSubject, Observable, of } from 'rxjs';

import { AuthUser } from '../core/auth/auth.models';

/** Test-only helpers. Not part of the production bundle (only imported from *.spec.ts files). */
export function makeUser(permissions: string[] = [], roles: string[] = ['TIER1_ANALYST']): AuthUser {
  return {
    id: 'u-1',
    tenantId: 't-1',
    email: 'analyst@test.example',
    displayName: 'Test Analyst',
    roles,
    permissions
  };
}

/** Minimal controllable stand-in for AuthService. */
export class FakeAuthService {
  private readonly subject = new BehaviorSubject<AuthUser | null>(null);
  readonly user$ = this.subject.asObservable();
  token: string | null = null;
  logoutCalls = 0;

  signIn(user: AuthUser, token = 'access-token'): void {
    this.token = token;
    this.subject.next(user);
  }

  signOut(): void {
    this.token = null;
    this.subject.next(null);
  }

  get currentUser(): AuthUser | null {
    return this.subject.value;
  }

  isAuthenticated(): boolean {
    return this.subject.value !== null;
  }

  hasPermission(permission: string): boolean {
    return this.subject.value?.permissions.includes(permission) ?? false;
  }

  hasAnyPermission(permissions: readonly string[]): boolean {
    return permissions.some((p) => this.hasPermission(p));
  }

  logout(): Observable<void> {
    this.logoutCalls++;
    this.signOut();
    return of(undefined);
  }

  clearSession(): void {
    this.signOut();
  }
}

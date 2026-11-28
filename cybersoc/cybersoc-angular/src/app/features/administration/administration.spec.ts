import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { Type } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatTooltipModule } from '@angular/material/tooltip';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { of } from 'rxjs';

import { environment } from '../../../environments/environment';
import { AuthService } from '../../core/auth/auth.service';
import { SharedModule } from '../../shared/shared.module';
import { FakeAuthService, makeUser } from '../../testing/auth-testing';
import { tokenFromFragment } from '../auth/reset-password/reset-password.component';
import { RoleEditorComponent } from './components/roles.component';
import { AdminLandingComponent, PasswordLinkComponent, UserDetailComponent, UserListComponent } from './components/users.component';
import { RoleView, UserDetail, dayToInstant, groupPermissions, passwordLinkUrl } from './models/admin.models';
import { AdminApiService, auditParams } from './services/admin-api.service';

const MATERIAL = [MatButtonModule, MatCheckboxModule, MatIconModule, MatFormFieldModule, MatInputModule, MatSelectModule, MatTooltipModule];

function role(overrides: Partial<RoleView> = {}): RoleView {
  return { id: 'r-1', code: 'TIER1_ANALYST', name: 'Tier 1 Analyst', description: '', system: true, permissions: ['alerts.read'],
    users: 3, version: 0, grantable: true, ...overrides };
}

function user(overrides: Partial<UserDetail> = {}): UserDetail {
  return { summary: { id: 'u-2', email: 'jo@test.example', displayName: 'Jo', status: 'ACTIVE', locked: false,
    roles: [{ id: 'r-1', code: 'TIER1_ANALYST', name: 'Tier 1 Analyst' }], lastLoginAt: null, createdAt: '2026-11-01T00:00:00Z' },
  permissions: ['alerts.read'], activeSessions: 1, passwordChangedAt: '2026-11-01T00:00:00Z',
  capabilities: { manage: true, self: false }, recentActivity: [], ...overrides };
}

describe('Administration', () => {
  it('builds password links with the token in the fragment, and reads it back', () => {
    const url = passwordLinkUrl({ token: 'ab+c/d', purpose: 'RESET', expiresAt: '' }, 'https://soc.test');
    expect(url).toBe('https://soc.test/reset-password#token=ab%2Bc%2Fd');
    expect(tokenFromFragment('token=ab%2Bc%2Fd')).toBe('ab+c/d');
    expect(tokenFromFragment(null)).toBeNull();
    expect(tokenFromFragment('token=' + 'x'.repeat(200))).toBeNull();
  });

  it('groups permissions and turns date filters into UTC day bounds', () => {
    expect(groupPermissions([{ code: 'alerts.read', description: '', group: 'alerts' },
      { code: 'alerts.close', description: '', group: 'alerts' }, { code: 'audit.read', description: '', group: 'audit' }])
      .map((g) => [g.group, g.permissions.length])).toEqual([['alerts', 2], ['audit', 1]]);
    expect(dayToInstant('2026-11-27')).toBe('2026-11-27T00:00:00.000Z');
    expect(dayToInstant('2026-11-27', true)).toBe('2026-11-28T00:00:00.000Z');
    expect(dayToInstant('27/11/2026')).toBeNull();
    const params = auditParams({ q: ' x ', action: 'USER_CREATED', outcome: '', targetType: '', from: '2026-11-01', to: '' });
    expect(params.get('q')).toBe('x');
    expect(params.has('outcome')).toBeFalse();
    expect(params.get('from')).toBe('2026-11-01T00:00:00.000Z');
  });

  it('sends invitations and role changes to the API', () => {
    TestBed.configureTestingModule({ imports: [HttpClientTestingModule], providers: [AdminApiService] });
    const api = TestBed.inject(AdminApiService);
    const http = TestBed.inject(HttpTestingController);
    api.invite(' new@test.example ', ' New ', ['r-1']).subscribe();
    expect(http.expectOne(`${environment.apiBaseUrl}/admin/users`).request.body)
      .toEqual({ email: 'new@test.example', displayName: 'New', roleIds: ['r-1'] });
    api.setRoles('u-2', ['r-1', 'r-2']).subscribe();
    expect(http.expectOne(`${environment.apiBaseUrl}/admin/users/u-2/roles`).request.method).toBe('PUT');
    api.deleteRole(role({ id: 'c-1', version: 4 })).subscribe();
    expect(http.expectOne((r) => r.url === `${environment.apiBaseUrl}/admin/roles/c-1`).request.params.get('version')).toBe('4');
    http.verify();
  });

  async function setup<T>(component: Type<T>, api: Partial<AdminApiService>, permissions: string[],
                          params: Record<string, string> = {}) {
    const auth = new FakeAuthService();
    auth.signIn(makeUser(permissions));
    await TestBed.configureTestingModule({
      declarations: [component, PasswordLinkComponent],
      imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
      providers: [{ provide: AdminApiService, useValue: api }, { provide: AuthService, useValue: auth },
        { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap(params)), snapshot: { paramMap: convertToParamMap(params) } } }]
    }).compileComponents();
    const fixture = TestBed.createComponent(component);
    fixture.detectChanges();
    return fixture;
  }

  it('shows the activation link once after inviting, and refuses roles beyond the inviter', async () => {
    const api = jasmine.createSpyObj<AdminApiService>('api', ['users', 'roles', 'invite']);
    api.users.and.returnValue(of([]));
    api.roles.and.returnValue(of([role(), role({ id: 'r-9', code: 'PLATFORM_OWNER', name: 'Platform Owner', grantable: false })]));
    api.invite.and.returnValue(of({ user: user({ summary: { ...user().summary, email: 'new@test.example', status: 'INVITED' } }),
      activation: { token: 'tok', purpose: 'ACTIVATION', expiresAt: '2026-11-30T00:00:00Z' } }));
    const fixture = await setup(UserListComponent, api, ['users.manage']);
    const c = fixture.componentInstance;
    c.inviting = true;
    c.invite.setValue({ email: 'new@test.example', displayName: 'New', roleIds: ['r-1'] });
    c.send();
    fixture.detectChanges();
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('Activation link');
    expect(text).toContain('/reset-password#token=tok');
    expect(c.inviting).toBeFalse();
    c.invite.setValue({ email: 'not-an-email', displayName: 'x', roleIds: [] });
    c.send();
    expect(api.invite).toHaveBeenCalledTimes(1);
  });

  it('saves only changed roles and hides actions for more privileged users', async () => {
    const api = jasmine.createSpyObj<AdminApiService>('api', ['user', 'roles', 'setRoles', 'rename', 'userAction', 'passwordLink']);
    api.user.and.returnValue(of(user()));
    api.roles.and.returnValue(of([role(), role({ id: 'r-2', code: 'TIER2_RESPONDER', name: 'Tier 2' })]));
    api.setRoles.and.returnValue(of(user()));
    const fixture = await setup(UserDetailComponent, api, ['users.manage'], { id: 'u-2' });
    const c = fixture.componentInstance;
    c.save(user());
    expect(api.setRoles).not.toHaveBeenCalled();
    c.toggle('r-2');
    c.save(user());
    expect(api.setRoles).toHaveBeenCalledWith('u-2', ['r-1', 'r-2']);
    expect(api.rename).not.toHaveBeenCalled();

    TestBed.resetTestingModule();
    api.user.and.returnValue(of(user({ capabilities: { manage: false, self: false } })));
    const locked = await setup(UserDetailComponent, api, ['users.manage'], { id: 'u-2' });
    const text = (locked.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('more privileged administrator');
    expect(text).not.toContain('Disable');
  });

  it('lets custom roles use only held permissions and keeps system roles read-only', async () => {
    const api = jasmine.createSpyObj<AdminApiService>('api', ['permissions', 'role', 'saveRole', 'deleteRole']);
    api.permissions.and.returnValue(of([{ code: 'assets.read', description: '', group: 'assets' },
      { code: 'tenants.manage', description: '', group: 'tenants' }]));
    api.saveRole.and.returnValue(of(role({ id: 'c-1', system: false })));
    const fixture = await setup(RoleEditorComponent, api, ['roles.manage', 'assets.read']);
    spyOn(TestBed.inject(Router), 'navigate').and.resolveTo(true);
    const c = fixture.componentInstance;
    expect(c.held('assets.read')).toBeTrue();
    expect(c.held('tenants.manage')).toBeFalse();
    c.form.setValue({ name: 'Asset steward', description: '' });
    c.toggle('assets.read');
    c.save();
    expect(api.saveRole).toHaveBeenCalledWith(null, 'Asset steward', '', ['assets.read']);

    TestBed.resetTestingModule();
    api.role.and.returnValue(of(role()));
    const system = await setup(RoleEditorComponent, api, ['roles.manage'], { id: 'r-1' });
    expect(system.componentInstance.readOnly).toBeTrue();
    expect(system.componentInstance.form.disabled).toBeTrue();
  });

  it('opens the first administration tab the user may use', async () => {
    const auth = new FakeAuthService();
    auth.signIn(makeUser(['audit.read', 'system.read']));
    await TestBed.configureTestingModule({ declarations: [AdminLandingComponent], imports: [RouterTestingModule],
      providers: [{ provide: AuthService, useValue: auth }] }).compileComponents();
    const navigate = spyOn(TestBed.inject(Router), 'navigate').and.resolveTo(true);
    TestBed.createComponent(AdminLandingComponent);
    expect(navigate.calls.mostRecent().args[0]).toEqual(['system']);
  });
});

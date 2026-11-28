import { ChangeDetectionStrategy, ChangeDetectorRef, Component, Input, OnDestroy } from '@angular/core';
import { FormBuilder, FormControl, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';

import { AuthService } from '../../../core/auth/auth.service';
import { BehaviorSubject, Observable, combineLatest, debounceTime, map, startWith, switchMap } from 'rxjs';

import { Permission } from '../../../core/auth/auth.models';
import { ActionRunner } from '../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../shared/utils/load-state';
import { PasswordLink, RoleView, UserDetail, UserSummary, passwordLinkUrl } from '../models/admin.models';
import { AdminApiService } from '../services/admin-api.service';

/** Sub-navigation of Administration; each tab only for users holding its permission. */
@Component({
  selector: 'app-admin-shell',
  template: `
    <nav class="cs-subnav" aria-label="Administration sections">
      <a routerLink="users" routerLinkActive="active" *appHasPermission="permission.UsersManage">Users</a>
      <a routerLink="roles" routerLinkActive="active" *appHasPermission="[permission.RolesManage, permission.UsersManage]">Roles</a>
      <a routerLink="organisation" routerLinkActive="active" *appHasPermission="[permission.TenantManage, permission.TenantsManage]">Organisation</a>
      <a routerLink="system" routerLinkActive="active" *appHasPermission="permission.SystemRead">System</a>
      <a routerLink="audit" routerLinkActive="active" *appHasPermission="permission.AuditRead">Audit log</a>
    </nav>
    <router-outlet></router-outlet>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AdminShellComponent {
  readonly permission = Permission;
}

/** Shows a one-time password link once, with a copy button. It is never stored by the app. */
@Component({
  selector: 'app-password-link',
  template: `
    <div class="token-box" role="status">
      <p><strong>{{ link.purpose === 'ACTIVATION' ? 'Activation link' : 'Password reset link' }}</strong>
        for {{ who }} · valid until {{ link.expiresAt | date: 'dd MMM yyyy, HH:mm' }}</p>
      <p class="muted small">Shown once. Hand it to the person over a trusted channel; it works one time and replaces earlier links.</p>
      <code class="mono-cell">{{ url }}</code>
      <div class="cs-actions"><button mat-stroked-button type="button" (click)="copy()"><mat-icon>content_copy</mat-icon> {{ copied ? 'Copied' : 'Copy link' }}</button></div>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class PasswordLinkComponent {
  @Input() who = '';
  url = '';
  copied = false;
  private value!: PasswordLink;

  @Input() set link(link: PasswordLink) {
    this.value = link;
    this.url = passwordLinkUrl(link);
    this.copied = false;
  }

  get link(): PasswordLink {
    return this.value;
  }

  constructor(private readonly cdr: ChangeDetectorRef) {}

  copy(): void {
    navigator.clipboard?.writeText(this.url).then(() => {
      this.copied = true;
      this.cdr.markForCheck();
    });
  }
}

/** Users of the organisation, with search, status filter and an invite form. */
@Component({
  selector: 'app-user-list',
  template: `
    <section class="cs-page">
      <header class="cs-page-header"><div><h1>Users</h1><p>Invite people, assign roles, disable access. Role changes apply within 15 minutes.</p></div>
        <div class="cs-actions"><button mat-flat-button color="primary" type="button" (click)="inviting = !inviting"><mat-icon>person_add</mat-icon> Invite user</button></div></header>

      <form class="cs-card cs-form add-card" *ngIf="inviting" [formGroup]="invite" (ngSubmit)="send()">
        <div class="definition-grid">
          <mat-form-field appearance="outline"><mat-label>E-mail</mat-label><input matInput formControlName="email" type="email" maxlength="254" required>
            <mat-error>A valid e-mail is required.</mat-error></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Display name</mat-label><input matInput formControlName="displayName" maxlength="120" required></mat-form-field>
          <mat-form-field appearance="outline" class="wide"><mat-label>Roles</mat-label>
            <mat-select formControlName="roleIds" multiple>
              <mat-option *ngFor="let r of roles$ | async" [value]="r.id" [disabled]="!r.grantable">{{ r.name }}{{ r.grantable ? '' : ' (more than you hold)' }}</mat-option>
            </mat-select></mat-form-field>
        </div>
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
        <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Send invitation</button>
      </form>
      <app-password-link *ngIf="created" [link]="created.link" [who]="created.email"></app-password-link>

      <div class="cs-filters">
        <mat-form-field appearance="outline" class="grow"><mat-label>Search</mat-label><mat-icon matPrefix>search</mat-icon>
          <input matInput [formControl]="search" placeholder="Name or e-mail" maxlength="100"></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>Status</mat-label>
          <mat-select [formControl]="status"><mat-option value="">Any</mat-option><mat-option value="ACTIVE">Active</mat-option>
            <mat-option value="INVITED">Invited</mat-option><mat-option value="DISABLED">Disabled</mat-option></mat-select></mat-form-field>
      </div>
      <div class="cs-card cs-table-card" *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading users..."></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.length" type="empty" message="No users match."></app-state-message>
          <div class="cs-table-scroll" *ngIf="state.data.length">
            <table class="cs-simple-table">
              <tr><th>Name</th><th>E-mail</th><th>Roles</th><th>Status</th><th>Last sign-in</th></tr>
              <tr *ngFor="let u of state.data">
                <td><a [routerLink]="[u.id]">{{ u.displayName }}</a></td>
                <td class="mono-cell">{{ u.email }}</td>
                <td>{{ roleNames(u) }}</td>
                <td><span class="cs-status" [attr.data-status]="u.status">{{ u.status | enumLabel }}</span>
                  <span class="cs-badge pending" *ngIf="u.locked">Locked</span></td>
                <td>{{ u.lastLoginAt ? (u.lastLoginAt | date: 'dd MMM, HH:mm') : '—' }}</td>
              </tr>
            </table>
          </div>
        </ng-container>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class UserListComponent implements OnDestroy {
  readonly runner = new ActionRunner(this.cdr);
  inviting = false;
  created: { email: string; link: PasswordLink } | null = null;
  readonly search = new FormControl('', { nonNullable: true });
  readonly status = new FormControl('', { nonNullable: true });
  readonly invite = this.fb.nonNullable.group({
    email: ['', [Validators.required, Validators.email]], displayName: ['', Validators.required], roleIds: [[] as string[]]
  });
  readonly roles$: Observable<RoleView[]> = this.api.roles();
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<UserSummary[]>> = combineLatest([
    this.search.valueChanges.pipe(startWith(''), debounceTime(250)), this.status.valueChanges.pipe(startWith('')), this.refresh$
  ]).pipe(switchMap(([q, s], n) => reloadState(this.api.users(q, s), n > 0)));

  constructor(private readonly api: AdminApiService, private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  roleNames(u: UserSummary): string {
    return u.roles.map((r) => r.name).join(', ') || '—';
  }

  send(): void {
    if (this.invite.invalid) {
      this.invite.markAllAsTouched();
      return;
    }
    const v = this.invite.getRawValue();
    this.runner.run(this.api.invite(v.email, v.displayName, v.roleIds), (result) => {
      this.created = { email: result.user.summary.email, link: result.activation };
      this.inviting = false;
      this.invite.reset({ email: '', displayName: '', roleIds: [] });
      this.refresh$.next();
    });
  }
}

/** One user: roles, account actions, sessions and recent activity. */
@Component({
  selector: 'app-user-detail',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <a mat-button routerLink="/administration/users" class="back"><mat-icon>arrow_back</mat-icon> Users</a>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading user..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data.user as u">
          <header class="cs-page-header">
            <div><h1>{{ u.summary.displayName }}</h1><p class="mono">{{ u.summary.email }}</p>
              <div class="cs-actions"><span class="cs-status" [attr.data-status]="u.summary.status">{{ u.summary.status | enumLabel }}</span>
                <span class="cs-badge pending" *ngIf="u.summary.locked">Locked after failed sign-ins</span>
                <span class="cs-badge neutral" *ngIf="u.capabilities.self">You</span></div></div>
            <div class="cs-actions lifecycle" *ngIf="u.capabilities.manage">
              <button mat-stroked-button type="button" [disabled]="runner.busy" (click)="link(u)"><mat-icon>key</mat-icon>
                {{ u.summary.status === 'INVITED' ? 'New activation link' : 'Password reset link' }}</button>
              <button mat-stroked-button type="button" *ngIf="u.summary.locked" [disabled]="runner.busy" (click)="act(u, 'unlock')">Unlock</button>
              <button mat-stroked-button type="button" [disabled]="runner.busy || !u.activeSessions" (click)="act(u, 'revoke-sessions')">Sign out everywhere</button>
              <button mat-stroked-button type="button" *ngIf="u.summary.status !== 'DISABLED' && !u.capabilities.self" [disabled]="runner.busy" (click)="act(u, 'disable')">Disable</button>
              <button mat-stroked-button type="button" *ngIf="u.summary.status === 'DISABLED'" [disabled]="runner.busy" (click)="act(u, 'enable')">Enable</button>
            </div>
          </header>
          <p class="muted" *ngIf="!u.capabilities.manage">This user holds permissions you do not have, so a more privileged administrator manages them.</p>
          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
          <app-password-link *ngIf="issued" [link]="issued" [who]="u.summary.email"></app-password-link>
          <div class="cs-grid">
            <div class="side">
              <div class="cs-card" *ngIf="u.capabilities.manage">
                <div class="cs-card-header"><h3>Profile and roles</h3></div>
                <form class="cs-form" (ngSubmit)="save(u)">
                  <mat-form-field appearance="outline"><mat-label>Display name</mat-label><input matInput [formControl]="name" maxlength="120"></mat-form-field>
                  <div class="permission-groups">
                    <mat-checkbox *ngFor="let r of state.data.roles" [checked]="selected.has(r.id)" [disabled]="!r.grantable"
                                  (change)="toggle(r.id)">{{ r.name }} <small class="muted-inline">{{ r.system ? '' : 'custom' }}</small></mat-checkbox>
                  </div>
                  <div class="cs-actions"><button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Save</button></div>
                </form>
              </div>
              <div class="cs-card">
                <div class="cs-card-header"><h3>Effective permissions</h3></div>
                <p class="small mono-cell">{{ u.permissions.join(' · ') || 'None' }}</p>
              </div>
            </div>
            <aside class="side">
              <div class="cs-card"><dl class="cs-facts">
                <dt>Roles</dt><dd>{{ roleNames(u) }}</dd>
                <dt>Active sessions</dt><dd>{{ u.activeSessions }}</dd>
                <dt>Last sign-in</dt><dd>{{ u.summary.lastLoginAt ? (u.summary.lastLoginAt | date: 'dd MMM yyyy, HH:mm') : 'never' }}</dd>
                <dt>Password set</dt><dd>{{ u.passwordChangedAt | date: 'dd MMM yyyy, HH:mm' }}</dd>
                <dt>Created</dt><dd>{{ u.summary.createdAt | date: 'dd MMM yyyy' }}</dd>
              </dl></div>
              <div class="cs-card">
                <div class="cs-card-header"><h3>Recent activity</h3></div>
                <ol class="cs-timeline">
                  <li *ngFor="let a of u.recentActivity"><strong>{{ a.action | enumLabel }}</strong>&nbsp;<small>{{ a.createdAt | date: 'dd MMM, HH:mm' }} · {{ a.actorEmail || 'system' }}{{ a.outcome === 'FAILURE' ? ' · failed' : '' }}</small></li>
                </ol>
              </div>
            </aside>
          </div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class UserDetailComponent implements OnDestroy {
  readonly runner = new ActionRunner(this.cdr);
  readonly name = new FormControl('', { nonNullable: true });
  readonly selected = new Set<string>();
  issued: PasswordLink | null = null;
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<{ user: UserDetail; roles: RoleView[] }>> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? ''),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(
      combineLatest({ user: this.api.user(id), roles: this.api.roles() }).pipe(map((v) => {
        this.name.setValue(v.user.summary.displayName);
        this.selected.clear();
        v.user.summary.roles.forEach((r) => this.selected.add(r.id));
        return v;
      })), n > 0)))));

  constructor(private readonly api: AdminApiService, private readonly route: ActivatedRoute, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  roleNames(u: UserDetail): string {
    return u.summary.roles.map((r) => r.name).join(', ') || 'No role';
  }

  toggle(id: string): void {
    if (this.selected.has(id)) {
      this.selected.delete(id);
    } else {
      this.selected.add(id);
    }
  }

  save(u: UserDetail): void {
    const roleIds = [...this.selected];
    const before = u.summary.roles.map((r) => r.id).sort().join();
    const rename = this.name.value.trim() && this.name.value.trim() !== u.summary.displayName
      ? this.api.rename(u.summary.id, this.name.value) : null;
    const roles = roleIds.slice().sort().join() !== before ? this.api.setRoles(u.summary.id, roleIds) : null;
    const first = rename ?? roles;
    if (!first) {
      return;
    }
    this.runner.run(first, () => {
      if (rename && roles) {
        this.runner.run(roles, () => this.refresh$.next());
      } else {
        this.refresh$.next();
      }
    });
  }

  act(u: UserDetail, action: 'disable' | 'enable' | 'unlock' | 'revoke-sessions'): void {
    this.runner.run(this.api.userAction(u.summary.id, action), () => this.refresh$.next());
  }

  link(u: UserDetail): void {
    this.runner.run(this.api.passwordLink(u.summary.id), (link) => {
      this.issued = link;
      this.refresh$.next();
    });
  }
}

/** /administration opens the first tab the user may use. */
@Component({ selector: 'app-admin-landing', template: '', changeDetection: ChangeDetectionStrategy.OnPush })
export class AdminLandingComponent {
  constructor(auth: AuthService, router: Router, route: ActivatedRoute) {
    const tabs: [string, string[]][] = [['users', [Permission.UsersManage]], ['roles', [Permission.RolesManage]],
      ['organisation', [Permission.TenantManage, Permission.TenantsManage]], ['system', [Permission.SystemRead]],
      ['audit', [Permission.AuditRead]]];
    const first = tabs.find(([, permissions]) => auth.hasAnyPermission(permissions));
    router.navigate(first ? [first[0]] : ['/forbidden'], { relativeTo: route, replaceUrl: true });
  }
}

import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy, OnInit } from '@angular/core';
import { FormBuilder, FormControl, Validators } from '@angular/forms';
import { BehaviorSubject, Observable, of, switchMap } from 'rxjs';

import { Permission } from '../../../core/auth/auth.models';
import { AuthService } from '../../../core/auth/auth.service';
import { ActionRunner } from '../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../shared/utils/load-state';
import { ENVIRONMENTS, PasswordLink, SystemStatus, TenantSettings, TenantSummary } from '../models/admin.models';
import { AdminApiService } from '../services/admin-api.service';

/** The organisation's settings and, in the platform operator organisation, every organisation. */
@Component({
  selector: 'app-organisation',
  template: `
    <section class="cs-page">
      <header class="cs-page-header"><div><h1>Organisation</h1><p>Settings of your organisation; platform operators also manage other organisations.</p></div></header>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
      <form class="cs-card cs-form narrow" *ngIf="settings" [formGroup]="form" (ngSubmit)="save()">
        <div class="cs-card-header"><h3>Settings</h3><small class="muted mono">{{ settings.slug }}{{ settings.operator ? ' · platform operator' : '' }}</small></div>
        <mat-form-field appearance="outline"><mat-label>Name</mat-label><input matInput formControlName="name" maxlength="200" required></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>Environment label</mat-label>
          <mat-select formControlName="environment"><mat-option *ngFor="let e of environments" [value]="e">{{ e | enumLabel }}</mat-option></mat-select>
          <mat-hint>Shown in everyone's top bar.</mat-hint></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>Minimum password length</mat-label>
          <input matInput type="number" formControlName="passwordMinLength" min="12" max="64"><mat-hint>12–64; applies to new passwords</mat-hint></mat-form-field>
        <div class="cs-actions"><button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Save settings</button>
          <span class="muted small">{{ settings.users }} user(s) · created {{ settings.createdAt | date: 'dd MMM yyyy' }}</span></div>
      </form>

      <ng-container *ngIf="tenants$ | async as state">
        <ng-container *ngIf="state.status === 'ready'">
          <header class="cs-page-header"><div><h2>Organisations</h2><p class="muted small">Metadata only: no business data of other organisations is visible here.</p></div>
            <div class="cs-actions"><button mat-stroked-button type="button" (click)="creating = !creating"><mat-icon>add_business</mat-icon> New organisation</button></div></header>
          <form class="cs-card cs-form add-card" *ngIf="creating" [formGroup]="tenantForm" (ngSubmit)="create()">
            <div class="definition-grid">
              <mat-form-field appearance="outline"><mat-label>Slug</mat-label><input matInput formControlName="slug" placeholder="acme-corp" maxlength="63" required></mat-form-field>
              <mat-form-field appearance="outline"><mat-label>Name</mat-label><input matInput formControlName="name" maxlength="200" required></mat-form-field>
              <mat-form-field appearance="outline"><mat-label>Owner e-mail</mat-label><input matInput type="email" formControlName="ownerEmail" maxlength="254" required></mat-form-field>
              <mat-form-field appearance="outline"><mat-label>Owner name</mat-label><input matInput formControlName="ownerName" maxlength="120" required></mat-form-field>
            </div>
            <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Create and invite owner</button>
          </form>
          <app-password-link *ngIf="created" [link]="created.link" [who]="created.email"></app-password-link>
          <div class="cs-card cs-table-card">
            <div class="cs-table-scroll">
              <table class="cs-simple-table">
                <tr><th>Organisation</th><th>Slug</th><th>Status</th><th>Environment</th><th class="num">Users</th><th>Created</th><th></th></tr>
                <tr *ngFor="let t of state.data">
                  <td>{{ t.name }} <span class="cs-badge neutral" *ngIf="t.operator">Operator</span></td>
                  <td class="mono-cell">{{ t.slug }}</td>
                  <td><span class="cs-status" [attr.data-status]="t.status">{{ t.status | enumLabel }}</span>
                    <small class="muted-inline" *ngIf="t.suspendedReason"> {{ t.suspendedReason }}</small></td>
                  <td>{{ t.environment | enumLabel }}</td>
                  <td class="num">{{ t.users }}</td>
                  <td>{{ t.createdAt | date: 'dd MMM yyyy' }}</td>
                  <td>
                    <ng-container *ngIf="!t.operator">
                      <ng-container *ngIf="t.status === 'ACTIVE'">
                        <input class="reason-input" [formControl]="reason" placeholder="Reason" maxlength="500" aria-label="Suspension reason">
                        <button mat-button type="button" [disabled]="runner.busy || !reason.value.trim()" (click)="suspend(t)">Suspend</button>
                      </ng-container>
                      <button mat-button type="button" *ngIf="t.status === 'SUSPENDED'" [disabled]="runner.busy" (click)="reactivate(t)">Reactivate</button>
                    </ng-container>
                  </td>
                </tr>
              </table>
            </div>
          </div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class OrganisationComponent implements OnInit, OnDestroy {
  readonly environments = ENVIRONMENTS;
  readonly runner = new ActionRunner(this.cdr);
  settings: TenantSettings | null = null;
  creating = false;
  created: { email: string; link: PasswordLink } | null = null;
  readonly reason = new FormControl('', { nonNullable: true });
  readonly form = this.fb.nonNullable.group({ name: ['', Validators.required], environment: 'PRODUCTION',
    passwordMinLength: [12, [Validators.min(12), Validators.max(64)]] });
  readonly tenantForm = this.fb.nonNullable.group({ slug: ['', [Validators.required, Validators.pattern(/^[a-z0-9]+(-[a-z0-9]+)*$/)]],
    name: ['', Validators.required], ownerEmail: ['', [Validators.required, Validators.email]], ownerName: ['', Validators.required] });
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  /** Only for the platform permission (the API also requires the operator organisation). */
  readonly tenants$: Observable<LoadState<TenantSummary[]> | null> = this.refresh$.pipe(switchMap((_, n) =>
    this.auth.hasPermission(Permission.TenantsManage) ? reloadState(this.api.tenants(), n > 0) : of(null)));

  constructor(private readonly api: AdminApiService, private readonly auth: AuthService, private readonly fb: FormBuilder,
              private readonly cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    if (this.auth.hasPermission(Permission.TenantManage)) {
      this.runner.run(this.api.settings(), (s) => this.apply(s));
    }
  }

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  private apply(s: TenantSettings): void {
    this.settings = s;
    this.form.setValue({ name: s.name, environment: s.environment, passwordMinLength: s.passwordMinLength });
  }

  save(): void {
    if (!this.settings || this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(this.api.saveSettings(this.settings, v.name, v.environment, Number(v.passwordMinLength)), (s) => this.apply(s));
  }

  create(): void {
    if (this.tenantForm.invalid) {
      this.tenantForm.markAllAsTouched();
      return;
    }
    const v = this.tenantForm.getRawValue();
    this.runner.run(this.api.createTenant(v.slug, v.name, v.ownerEmail, v.ownerName), (r) => {
      this.created = { email: r.ownerEmail, link: r.activation };
      this.creating = false;
      this.tenantForm.reset();
      this.refresh$.next();
    });
  }

  suspend(t: TenantSummary): void {
    this.runner.run(this.api.suspend(t, this.reason.value), () => {
      this.reason.reset();
      this.refresh$.next();
    });
  }

  reactivate(t: TenantSummary): void {
    this.runner.run(this.api.reactivate(t), () => this.refresh$.next());
  }
}

/** Read-only system status. */
@Component({
  selector: 'app-system-status',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <header class="cs-page-header"><div><h1>System</h1><p>Version, database, background jobs and data volumes of your organisation.</p></div>
        <div class="cs-actions"><button mat-icon-button type="button" aria-label="Refresh" (click)="refresh$.next()"><mat-icon>refresh</mat-icon></button></div></header>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading system status..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data as s">
          <div class="kpi-row">
            <div class="cs-card kpi"><small>API version</small><span class="big small-big">{{ s.version }}</span></div>
            <div class="cs-card kpi"><small>Uptime</small><span class="big">{{ uptime(s.uptimeSeconds) }}</span></div>
            <div class="cs-card kpi"><small>Database</small><span class="big small-big">{{ s.database }}</span></div>
            <div class="cs-card kpi"><small>Database size</small><span class="big">{{ (s.databaseSizeBytes / 1048576) | number: '1.0-0' }} MB</span></div>
          </div>
          <div class="dash-grid">
            <div class="cs-card"><div class="cs-card-header"><h3>Background jobs</h3></div>
              <ul class="plain-rows"><li *ngFor="let j of s.jobs"><span>{{ j.name }}</span>
                <small><span class="cs-status" [attr.data-status]="j.enabled ? 'HEALTH_HEALTHY' : 'HEALTH_DISABLED'">{{ j.enabled ? 'Enabled' : 'Off' }}</span> · {{ j.schedule }}<ng-container *ngIf="j.lastFinishedAt">
                  · last run {{ j.lastFinishedAt | date: 'dd MMM, HH:mm:ss' }} {{ j.lastOutcome === 'FAILED' ? '(failed)' : '' }}
                  on {{ j.lastInstance }}</ng-container></small></li></ul></div>
            <div class="cs-card"><div class="cs-card-header"><h3>Your organisation's data</h3></div>
              <ul class="plain-rows"><li *ngFor="let e of entries(s.tenantData)"><span>{{ e[0] | enumLabel }}</span><small>{{ e[1] | number }}</small></li></ul>
              <p class="section-title">Integrations (all SIMULATED)</p>
              <ul class="plain-rows"><li *ngFor="let e of entries(s.integrationHealth)"><span>{{ e[0] | enumLabel }}</span><small>{{ e[1] }}</small></li></ul></div>
            <div class="cs-card"><div class="cs-card-header"><h3>Runtime</h3></div>
              <dl class="cs-facts"><dt>Java</dt><dd>{{ s.javaVersion }}</dd><dt>Profiles</dt><dd>{{ s.profiles.join(', ') }}</dd>
                <dt>Started</dt><dd>{{ s.startedAt | date: 'dd MMM yyyy, HH:mm' }}</dd></dl></div>
          </div>
          <div class="cs-card cs-table-card results-card">
            <div class="cs-table-scroll"><table class="cs-simple-table">
              <tr><th>Migration</th><th>Description</th><th>Type</th><th>Installed</th><th>Result</th></tr>
              <tr *ngFor="let m of s.migrations"><td class="mono">{{ m.version || 'repeatable' }}</td><td>{{ m.description }}</td><td>{{ m.type }}</td>
                <td>{{ m.installedOn | date: 'dd MMM yyyy, HH:mm' }}</td><td>{{ m.success ? 'Applied' : 'Failed' }}</td></tr>
            </table></div>
          </div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class SystemStatusComponent {
  readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<SystemStatus>> = this.refresh$.pipe(switchMap((_, n) => reloadState(this.api.system(), n > 0)));

  constructor(private readonly api: AdminApiService) {}

  entries(record: Record<string, number>): [string, number][] {
    return Object.entries(record);
  }

  uptime(seconds: number): string {
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    return d > 0 ? `${d} d ${h} h` : h > 0 ? `${h} h ${m} min` : `${m} min`;
  }
}

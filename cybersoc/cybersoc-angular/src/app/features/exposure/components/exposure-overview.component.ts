import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { BehaviorSubject, Observable, switchMap } from 'rxjs';

import { Permission } from '../../../core/auth/auth.models';
import { ActionRunner } from '../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../shared/utils/load-state';
import { ExposureDashboard, SEVERITIES, ScanSummary } from '../models/exposure.models';
import { ExposureApiService } from '../services/exposure-api.service';

/** Sub-navigation of the Exposure section. */
@Component({
  selector: 'app-exposure-shell',
  template: `
    <nav class="cs-subnav" aria-label="Exposure sections">
      <a routerLink="overview" routerLinkActive="active">Overview</a>
      <a routerLink="exposures" routerLinkActive="active">Exposures</a>
      <a routerLink="vulnerabilities" routerLinkActive="active">Vulnerabilities</a>
    </nav>
    <router-outlet></router-outlet>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ExposureShellComponent {}

/** Exposure posture: open work by severity, SLA, acceptances, trend, riskiest assets and SIMULATED scans. */
@Component({
  selector: 'app-exposure-overview',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <header class="cs-page-header">
        <div><h1>Exposure management</h1>
          <p>Vulnerabilities, misconfigurations and exposed services across the inventory, ranked by risk.</p></div>
        <div class="cs-actions">
          <button mat-flat-button color="primary" type="button" *appHasPermission="permission.ExposuresManage"
                  [disabled]="runner.busy" (click)="scan()"><mat-icon>radar</mat-icon> Scan all assets (simulated)</button>
          <button mat-icon-button type="button" aria-label="Refresh" (click)="reload()"><mat-icon>refresh</mat-icon></button>
        </div>
      </header>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
      <p class="simulated-note" *ngIf="lastScan"><mat-icon>check_circle</mat-icon>{{ lastScan.reference }}: {{ lastScan.assetsScanned }}
        asset(s) scanned, {{ lastScan.newFindings }} new finding(s), {{ lastScan.seenAgain }} seen again (SIMULATED).</p>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading exposure posture..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data as d">
          <div class="kpi-row">
            <a class="cs-card kpi" routerLink="../exposures"><small>Open</small><span class="big">{{ d.open }}</span></a>
            <a class="cs-card kpi" [routerLink]="['../exposures']" [queryParams]="{ status: 'IN_REMEDIATION' }"><small>In remediation</small><span class="big">{{ d.inRemediation }}</span></a>
            <a class="cs-card kpi" [routerLink]="['../exposures']" [queryParams]="{ overdue: 'true' }"><small>Past due date</small><span class="big overdue">{{ d.overdue }}</span></a>
            <a class="cs-card kpi" [routerLink]="['../exposures']" [queryParams]="{ status: 'RISK_ACCEPTED' }"><small>Risk accepted ({{ d.acceptancesExpiringSoon }} ending in 30 d)</small><span class="big">{{ d.riskAccepted }}</span></a>
            <div class="cs-card kpi"><small>Remediated (30 d)</small><span class="big">{{ d.remediatedLast30Days }}</span></div>
            <div class="cs-card kpi"><small>Mean time to remediate</small><span class="big">{{ d.meanDaysToRemediate === null ? '—' : d.meanDaysToRemediate + ' d' }}</span></div>
          </div>
          <div class="dash-grid">
            <div class="cs-card">
              <div class="cs-card-header"><h3>Open by severity</h3></div>
              <div class="hbar" *ngFor="let s of severities">
                <a class="label" [routerLink]="['../exposures']" [queryParams]="{ severity: s }">{{ s | enumLabel }}</a>
                <span class="track"><span class="fill" [style.width.%]="pct(d.openBySeverity[s], max(d))"></span></span>
                <span class="value">{{ d.openBySeverity[s] }}</span>
              </div>
            </div>
            <div class="cs-card">
              <div class="cs-card-header"><h3>Opened vs remediated (8 weeks)</h3></div>
              <div class="hbar" *ngFor="let w of d.trend">
                <span class="label">{{ w.week | date: 'dd MMM' }}</span>
                <span class="track"><span class="fill" [style.width.%]="pct(w.opened, trendMax(d))"></span></span>
                <span class="value">+{{ w.opened }} / −{{ w.remediated }}</span>
              </div>
            </div>
            <div class="cs-card">
              <div class="cs-card-header"><h3>Riskiest assets</h3></div>
              <app-state-message *ngIf="!d.riskiestAssets.length" type="empty" message="No scored assets yet."></app-state-message>
              <ul class="plain-rows">
                <li *ngFor="let a of d.riskiestAssets">
                  <a [routerLink]="['/assets/inventory', a.id]">{{ a.hostname }} <span class="mono">{{ a.reference }}</span></a>
                  <small>{{ a.criticality | enumLabel }}{{ a.internetFacing ? ' · internet-facing' : '' }} · risk <strong>{{ a.riskScore }}</strong></small>
                </li>
              </ul>
            </div>
            <div class="cs-card">
              <div class="cs-card-header"><h3>Most widespread vulnerabilities</h3></div>
              <div class="hbar" *ngFor="let v of d.topVulnerabilities">
                <span class="label" [title]="v.label">{{ v.label }}</span>
                <span class="track"><span class="fill" [style.width.%]="pct(v.value, d.topVulnerabilities[0].value)"></span></span>
                <span class="value">{{ v.value }} assets</span>
              </div>
            </div>
            <div class="cs-card">
              <div class="cs-card-header"><h3>Recent scans</h3></div>
              <ul class="plain-rows">
                <li *ngFor="let s of d.recentScans"><span><span class="mono">{{ s.reference }}</span> {{ s.hostname || 'All assets' }}</span>
                  <small>{{ s.startedAt | date: 'dd MMM, HH:mm' }} · {{ s.newFindings }} new · {{ s.seenAgain }} seen again · SIMULATED</small></li>
              </ul>
            </div>
          </div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ExposureOverviewComponent implements OnDestroy {
  readonly permission = Permission;
  readonly severities = SEVERITIES;
  readonly runner = new ActionRunner(this.cdr);
  lastScan: ScanSummary | null = null;
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<ExposureDashboard>> = this.refresh$.pipe(
    switchMap((_, n) => reloadState(this.api.dashboard(), n > 0)));

  constructor(private readonly api: ExposureApiService, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  scan(): void {
    this.runner.run(this.api.scan(null), (scan) => {
      this.lastScan = scan;
      this.reload();
    });
  }

  max(d: ExposureDashboard): number {
    return Math.max(1, ...SEVERITIES.map((s) => d.openBySeverity[s] ?? 0));
  }

  trendMax(d: ExposureDashboard): number {
    return Math.max(1, ...d.trend.map((w) => w.opened));
  }

  pct(value: number, max: number): number {
    return max > 0 ? Math.round((value / max) * 100) : 0;
  }
}

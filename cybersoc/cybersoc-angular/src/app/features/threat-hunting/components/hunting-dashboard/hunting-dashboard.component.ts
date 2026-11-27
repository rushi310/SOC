import { ChangeDetectionStrategy, Component } from '@angular/core';
import { BehaviorSubject, Observable, switchMap } from 'rxjs';

import { Permission } from '../../../../core/auth/auth.models';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { Dashboard, DayCount, barHeights } from '../../models/hunting.models';
import { HuntingApiService } from '../../services/hunting-api.service';

/**
 * Hunting dashboard: hunt activity, findings turned into alerts and investigations, synthetic telemetry volume,
 * recent runs, and the ATT&CK techniques being hunted, flagging those no active detection rule covers yet.
 */
@Component({
  selector: 'app-hunting-dashboard',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <header class="cs-page-header">
        <div>
          <h1>Threat hunting</h1>
          <p>Hypothesis-driven searches over telemetry. Findings become alerts, investigations or detection rules.</p>
        </div>
        <div class="cs-actions">
          <a mat-flat-button color="primary" routerLink="/threat-hunting/hunts/new" *appHasPermission="permission.HuntsManage">
            <mat-icon>add</mat-icon> New hunt</a>
          <a mat-stroked-button routerLink="/threat-hunting/console" *appHasPermission="permission.HuntsManage">
            <mat-icon>terminal</mat-icon> Query console</a>
          <button mat-icon-button type="button" aria-label="Refresh dashboard" (click)="reload()"><mat-icon>refresh</mat-icon></button>
        </div>
      </header>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading hunting dashboard..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>

      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data as d">
          <div class="kpi-row">
            <a class="cs-card kpi" routerLink="/threat-hunting/hunts"><span class="big">{{ d.hunts.active }}</span><small>active hunts</small></a>
            <a class="cs-card kpi" routerLink="/threat-hunting/hunts" [queryParams]="{ status: 'CONCLUDED', outcome: 'THREAT_FOUND' }">
              <span class="big">{{ d.hunts.threatFound }}</span><small>threats found ({{ d.hunts.concluded }} concluded)</small></a>
            <div class="cs-card kpi"><span class="big">{{ d.runsLast7Days }}</span><small>runs in the last 7 days</small></div>
            <div class="cs-card kpi"><span class="big">{{ d.alertsRaised }}</span><small>alerts raised from findings</small></div>
            <div class="cs-card kpi"><span class="big">{{ d.investigationsLinked }}</span><small>investigations from hunts</small></div>
          </div>

          <div class="dash-grid">
            <div class="cs-card">
              <div class="cs-card-header">
                <div><h3>Telemetry volume</h3><p>Events per day, last 14 days</p></div>
                <span class="cs-badge simulated" *ngIf="d.simulated">SIMULATED</span>
              </div>
              <div class="bars" role="img" [attr.aria-label]="'Telemetry events per day: ' + summary(d.telemetryByDay)">
                <div class="bar" *ngFor="let day of d.telemetryByDay; let i = index"
                     [style.height.%]="heights(d.telemetryByDay)[i]" [title]="(day.day | date: 'dd MMM') + ': ' + day.count"></div>
              </div>
              <div class="bar-axis"><span>{{ d.telemetryByDay.length ? (d.telemetryByDay[0].day | date: 'dd MMM') : '' }}</span><span>today</span></div>
              <ul class="type-volume">
                <li *ngFor="let t of types(d)"><span>{{ t.type | enumLabel }}</span><strong>{{ t.count }}</strong></li>
              </ul>
              <p class="muted small">Last 24 hours by event type.</p>
            </div>

            <div class="cs-card">
              <div class="cs-card-header"><div><h3>Hunt runs</h3><p>Per day, last 7 days</p></div></div>
              <div class="bars short" role="img" [attr.aria-label]="'Hunt runs per day: ' + summary(d.runsByDay)">
                <div class="bar runs" *ngFor="let day of d.runsByDay; let i = index"
                     [style.height.%]="heights(d.runsByDay)[i]" [title]="(day.day | date: 'dd MMM') + ': ' + day.count"></div>
              </div>
              <h4 class="section-title">Recent runs</h4>
              <app-state-message *ngIf="!d.recentRuns.length" type="empty" message="No hunt has been run yet."></app-state-message>
              <ul class="plain-rows">
                <li *ngFor="let r of d.recentRuns">
                  <a [routerLink]="['/threat-hunting/hunts', r.huntId]"><span class="mono">{{ r.reference }}</span> {{ r.title }}</a>
                  <small>{{ r.matchCount }} match(es) · {{ r.runByName || '—' }} · {{ r.createdAt | date: 'dd MMM, HH:mm' }}</small>
                </li>
              </ul>
            </div>

            <div class="cs-card">
              <div class="cs-card-header"><div><h3>Techniques hunted</h3><p>And whether a deployed rule detects them</p></div></div>
              <app-state-message *ngIf="!d.techniques.length" type="empty" message="No hunt is mapped to ATT&CK yet."></app-state-message>
              <ul class="plain-rows">
                <li *ngFor="let t of d.techniques">
                  <span><span class="mono">{{ t.id }}</span> {{ t.name }}</span>
                  <small>{{ t.hunts }} hunt(s) ·
                    <span [class.gap]="!t.activeRules">{{ t.activeRules ? t.activeRules + ' active rule(s)' : 'no active detection' }}</span></small>
                </li>
              </ul>
            </div>
          </div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class HuntingDashboardComponent {
  readonly permission = Permission;
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<Dashboard>> = this.refresh$.pipe(
    switchMap((_, n) => reloadState(this.api.dashboard(), n > 0)));

  constructor(private readonly api: HuntingApiService) {}

  reload(): void {
    this.refresh$.next();
  }

  heights(days: DayCount[]): number[] {
    return barHeights(days.map((d) => d.count));
  }

  summary(days: DayCount[]): string {
    return days.map((d) => d.count).join(', ');
  }

  types(d: Dashboard): { type: string; count: number }[] {
    return Object.entries(d.telemetryLast24h).map(([type, count]) => ({ type, count }));
  }
}

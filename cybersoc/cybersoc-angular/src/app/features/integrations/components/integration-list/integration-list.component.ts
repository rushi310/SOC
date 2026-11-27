import { ChangeDetectionStrategy, Component } from '@angular/core';
import { BehaviorSubject, Observable, switchMap } from 'rxjs';

import { Permission } from '../../../../core/auth/auth.models';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { IntegrationSummary, categoryIcon } from '../../models/integration.models';
import { IntegrationsApiService } from '../../services/integrations-api.service';

/** Every connector of the organisation with its health and ingestion. All connectors are SIMULATED. */
@Component({
  selector: 'app-integration-list',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <header class="cs-page-header">
        <div>
          <h1>Integrations</h1>
          <p>SIEM, EDR, firewall, identity, e-mail, threat-intelligence and log-source connectors. Every connector is
            SIMULATED: no real system is contacted until real connectors are approved.</p>
        </div>
        <div class="cs-actions">
          <a mat-flat-button color="primary" routerLink="new" *appHasPermission="permission.IntegrationsManage">
            <mat-icon>add</mat-icon> Add integration</a>
          <button mat-icon-button type="button" aria-label="Refresh integrations" (click)="reload()"><mat-icon>refresh</mat-icon></button>
        </div>
      </header>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading integrations..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <app-state-message *ngIf="!state.data.length" type="empty" message="No integrations yet."></app-state-message>
        <div class="integration-grid">
          <a class="cs-card integration-card" *ngFor="let i of state.data; trackBy: trackById" [routerLink]="[i.id]"
             [attr.data-status]="i.status">
            <div class="integration-head">
              <mat-icon>{{ icon(i.category) }}</mat-icon>
              <span class="grow"><strong>{{ i.name }}</strong><small>{{ i.category | enumLabel }} · {{ i.vendor }}</small></span>
              <span class="cs-badge simulated" *ngIf="i.simulated">SIMULATED</span>
            </div>
            <span class="cs-status" [attr.data-status]="'HEALTH_' + i.status">{{ i.status | enumLabel }}</span>
            <small class="health">{{ i.healthMessage || 'Not checked yet' }}</small>
            <dl class="integration-facts">
              <div><dt>Last event</dt><dd>{{ i.lastEventAt ? (i.lastEventAt | date: 'dd MMM, HH:mm') : '—' }}</dd></div>
              <div><dt>Events</dt><dd>{{ i.eventsIngested | number }}</dd></div>
              <div><dt>Alerts (24 h)</dt><dd>{{ i.alertsLast24h }}</dd></div>
            </dl>
          </a>
        </div>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IntegrationListComponent {
  readonly permission = Permission;
  readonly icon = categoryIcon;
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<IntegrationSummary[]>> = this.refresh$.pipe(
    switchMap((_, n) => reloadState(this.api.list(), n > 0)));

  constructor(private readonly api: IntegrationsApiService) {}

  reload(): void {
    this.refresh$.next();
  }

  trackById(_: number, i: IntegrationSummary): string {
    return i.id;
  }
}

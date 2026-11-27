import { ChangeDetectionStrategy, Component } from '@angular/core';
import { BehaviorSubject, Observable, switchMap } from 'rxjs';

import { Permission } from '../../../../core/auth/auth.models';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { PlaybookSummary } from '../../models/playbook.models';
import { PlaybooksApiService } from '../../services/playbooks-api.service';

/** Sub-navigation of the Automation section. */
@Component({
  selector: 'app-playbooks-shell',
  template: `
    <nav class="cs-subnav" aria-label="Automation sections">
      <a routerLink="playbooks" routerLinkActive="active">Playbooks</a>
      <a routerLink="runs" routerLinkActive="active">Runs</a>
    </nav>
    <router-outlet></router-outlet>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class PlaybooksShellComponent {}

/** Response playbooks with their trigger and recent activity. */
@Component({
  selector: 'app-playbook-list',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <header class="cs-page-header">
        <div>
          <h1>Response playbooks</h1>
          <p>Automated workflows: connector actions, approval gates and notifications, run by hand or for matching alerts.
            Connector actions are SIMULATED.</p>
        </div>
        <div class="cs-actions">
          <a mat-flat-button color="primary" routerLink="new" *appHasPermission="permission.PlaybooksManage">
            <mat-icon>add</mat-icon> New playbook</a>
          <button mat-icon-button type="button" aria-label="Refresh playbooks" (click)="reload()"><mat-icon>refresh</mat-icon></button>
        </div>
      </header>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading playbooks..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
      <div class="cs-card cs-table-card" *ngIf="state.status === 'ready'">
        <app-state-message *ngIf="!state.data.length" type="empty" message="No playbooks yet."></app-state-message>
        <div class="cs-table-scroll" *ngIf="state.data.length">
          <table class="cs-simple-table">
            <tr><th>Playbook</th><th>Name</th><th>Status</th><th>Trigger</th><th class="num">Steps</th><th class="num">Runs (7 d)</th><th>Last run</th></tr>
            <tr *ngFor="let p of state.data; trackBy: trackById">
              <td><a class="mono" [routerLink]="[p.id]">{{ p.reference }}</a></td>
              <td><a [routerLink]="[p.id]">{{ p.name }}</a></td>
              <td><span class="cs-status" [attr.data-status]="'PB_' + p.status">{{ p.status | enumLabel }}</span></td>
              <td>{{ p.triggerType === 'ALERT' ? 'Matching alerts' : 'Manual' }}</td>
              <td class="num">{{ p.stepCount }}</td>
              <td class="num">{{ p.runsLast7Days }}</td>
              <td>{{ p.lastRunAt ? (p.lastRunAt | date: 'dd MMM, HH:mm') : '—' }}
                <span *ngIf="p.lastRunStatus" class="run-status" [attr.data-status]="p.lastRunStatus">{{ p.lastRunStatus | enumLabel }}</span></td>
            </tr>
          </table>
        </div>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class PlaybookListComponent {
  readonly permission = Permission;
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<PlaybookSummary[]>> = this.refresh$.pipe(
    switchMap((_, n) => reloadState(this.api.list(), n > 0)));

  constructor(private readonly api: PlaybooksApiService) {}

  reload(): void {
    this.refresh$.next();
  }

  trackById(_: number, p: PlaybookSummary): string {
    return p.id;
  }
}

import { ChangeDetectionStrategy, Component } from '@angular/core';
import { BehaviorSubject, Observable, switchMap } from 'rxjs';

import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { Coverage, TechniqueCoverage, coverageLevel } from '../../models/detection.models';
import { DetectionApiService } from '../../services/detection-api.service';

/**
 * MITRE ATT&CK coverage of the tenant's detection rules: one column per tactic, one cell per technique (sub-techniques
 * indented). Covered = an ACTIVE rule maps to it (or to a sub-technique); planned = only draft or disabled rules.
 * A cell opens the rule list filtered by that technique.
 */
@Component({
  selector: 'app-coverage',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <header class="cs-page-header">
        <div>
          <h1>ATT&CK coverage</h1>
          <p>Which techniques the deployed detection rules cover. MITRE ATT&CK® Enterprise, subset of techniques.</p>
        </div>
        <button mat-icon-button type="button" aria-label="Refresh coverage" (click)="reload()"><mat-icon>refresh</mat-icon></button>
      </header>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading coverage..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>

      <ng-container *ngIf="state.status === 'ready'">
        <div class="kpi-row">
          <div class="cs-card kpi"><span class="big">{{ state.data.summary.coveredPercent }}%</span><small>techniques covered</small></div>
          <div class="cs-card kpi"><span class="big">{{ state.data.summary.covered }} / {{ state.data.summary.techniques }}</span><small>covered by active rules</small></div>
          <div class="cs-card kpi"><span class="big">{{ state.data.summary.planned }}</span><small>planned (draft or disabled only)</small></div>
          <div class="cs-card kpi"><span class="big">{{ state.data.summary.activeRules }} / {{ state.data.summary.rules }}</span><small>rules active</small></div>
        </div>
        <p class="legend">
          <span class="cell-swatch" data-level="covered"></span> Covered
          <span class="cell-swatch" data-level="planned"></span> Planned
          <span class="cell-swatch" data-level="none"></span> No rule
        </p>
        <div class="coverage-matrix" role="table" aria-label="ATT&CK coverage matrix">
          <div class="tactic" role="rowgroup" *ngFor="let tactic of state.data.tactics; trackBy: trackById">
            <div class="tactic-head" role="columnheader">
              <strong>{{ tactic.name }}</strong><small>{{ tactic.covered }}/{{ tactic.techniques }} · {{ tactic.id }}</small>
            </div>
            <a *ngFor="let t of tactic.items; trackBy: trackById" class="technique-cell" role="cell"
               [class.sub]="t.parentId" [attr.data-level]="level(t)" [routerLink]="['../rules']"
               [queryParams]="{ technique: t.id }" [title]="tooltip(t)">
              <span class="tid">{{ t.id }}</span> {{ t.name }}
              <small *ngIf="t.activeRules + t.otherRules">{{ t.activeRules }} active{{ t.otherRules ? ' · ' + t.otherRules + ' other' : '' }}</small>
            </a>
          </div>
        </div>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class CoverageComponent {
  readonly level = coverageLevel;
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<Coverage>> = this.refresh$.pipe(
    switchMap((_, n) => reloadState(this.api.coverage(), n > 0)));

  constructor(private readonly api: DetectionApiService) {}

  reload(): void {
    this.refresh$.next();
  }

  tooltip(t: TechniqueCoverage): string {
    return t.rules.length ? t.rules.map((r) => `${r.reference} ${r.name} (${r.status.toLowerCase()})`).join('\n') : 'No detection rule';
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}

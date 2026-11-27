import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { Observable, ReplaySubject, switchMap } from 'rxjs';

import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { RuleAlert, RuleDetail, RuleTimelineEntry, VersionResponse } from '../../models/detection.models';
import { DetectionApiService } from '../../services/detection-api.service';

/** Every version of the rule, newest first, with its test status; an earlier one can be restored as a new version. */
@Component({
  selector: 'app-rule-versions',
  template: `
    <div class="tab" *ngIf="state$ | async as state">
      <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
      <ul class="rows version-list" *ngIf="state.status === 'ready'">
        <li *ngFor="let v of state.data; trackBy: trackByNo">
          <strong>v{{ v.definition.versionNo }}</strong>
          <span class="cs-badge sev-low" *ngIf="v.deployed">Deployed</span>
          <span class="test-result" [attr.data-passed]="v.testPassed">{{ v.testPassed === null ? 'Not tested' : (v.testPassed ? 'Passed' : 'Failed') }}</span>
          <span class="grow">
            <code class="query-inline">{{ v.definition.query }}</code>
            <small>{{ v.definition.changeNote || 'No note' }} · group by {{ v.definition.groupBy.join(', ') || '—' }} ·
              ≥ {{ v.definition.threshold }} in {{ v.definition.windowMinutes }} min · {{ v.definition.severity | enumLabel }} ·
              {{ v.definition.createdByName || '—' }}, {{ v.definition.createdAt | date: 'dd MMM, HH:mm' }}</small>
          </span>
          <button mat-stroked-button type="button" *ngIf="current?.capabilities?.manage && v.definition.versionNo !== current?.latestVersion"
                  [disabled]="runner.busy" (click)="restore(v)">Restore as v{{ (current?.latestVersion ?? 0) + 1 }}</button>
        </li>
      </ul>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RuleVersionsComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();
  current: RuleDetail | null = null;
  readonly runner = new ActionRunner(this.cdr);
  private readonly rule$ = new ReplaySubject<RuleDetail>(1);
  readonly state$: Observable<LoadState<VersionResponse[]>> = this.rule$.pipe(
    switchMap((rule, n) => reloadState(this.api.versions(rule.id), n > 0)));

  @Input() set rule(value: RuleDetail) {
    this.current = value;
    this.rule$.next(value);
  }

  constructor(private readonly api: DetectionApiService, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  restore(v: VersionResponse): void {
    if (this.current) {
      this.runner.run(this.api.restore(this.current, v.definition.versionNo), () => this.changed.emit());
    }
  }

  trackByNo(_: number, v: VersionResponse): number {
    return v.definition.versionNo;
  }
}

/** Alerts the detection engine raised with this rule, newest first. */
@Component({
  selector: 'app-rule-alerts',
  template: `
    <div class="tab" *ngIf="state$ | async as state">
      <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <app-state-message *ngIf="!state.data.length" type="empty" message="This rule has not raised any alerts."></app-state-message>
        <ul class="rows">
          <li *ngFor="let a of state.data; trackBy: trackById">
            <span class="cs-badge" [ngClass]="'sev-' + a.severity.toLowerCase()">{{ a.severity | enumLabel }}</span>
            <a class="mono" [routerLink]="['/alerts', a.alertId]">{{ a.reference }}</a>
            <span class="grow">{{ a.groupKey }}<small>{{ a.eventCount }} event(s), {{ a.firstEventAt | date: 'dd MMM, HH:mm' }} –
              {{ a.lastEventAt | date: 'HH:mm' }} · version {{ a.versionNo }} · raised {{ a.createdAt | date: 'dd MMM, HH:mm' }}</small></span>
            <span class="cs-status" [attr.data-status]="a.status">{{ a.status | enumLabel }}</span>
          </li>
        </ul>
      </ng-container>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RuleAlertsComponent {
  private readonly rule$ = new ReplaySubject<RuleDetail>(1);
  readonly state$: Observable<LoadState<RuleAlert[]>> = this.rule$.pipe(
    switchMap((rule, n) => reloadState(this.api.alerts(rule.id), n > 0)));

  @Input() set rule(value: RuleDetail) {
    this.rule$.next(value);
  }

  constructor(private readonly api: DetectionApiService) {}

  trackById(_: number, a: RuleAlert): string {
    return a.alertId;
  }
}

/** Everything that happened to the rule, newest first. */
@Component({
  selector: 'app-rule-timeline',
  template: `
    <div class="tab" *ngIf="state$ | async as state">
      <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
      <ol class="cs-timeline" *ngIf="state.status === 'ready'">
        <li *ngFor="let e of state.data; trackBy: trackById">
          <div class="meta">{{ e.createdAt | date: 'medium' }} · {{ e.actorName || 'Detection engine' }} · {{ e.type | enumLabel }}</div>
          <div class="text">{{ e.summary }}</div>
        </li>
      </ol>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RuleTimelineComponent {
  private readonly rule$ = new ReplaySubject<RuleDetail>(1);
  readonly state$: Observable<LoadState<RuleTimelineEntry[]>> = this.rule$.pipe(
    switchMap((rule, n) => reloadState(this.api.timeline(rule.id), n > 0)));

  @Input() set rule(value: RuleDetail) {
    this.rule$.next(value);
  }

  constructor(private readonly api: DetectionApiService) {}

  trackById(_: number, e: RuleTimelineEntry): string {
    return e.id;
  }
}

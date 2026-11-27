import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { BehaviorSubject, Observable, ReplaySubject, combineLatest, map, of, switchMap } from 'rxjs';

import { EventRow, SEVERITY_LEVELS, SeverityLevel, TIME_RANGES, rangeStart } from '../../../../shared/telemetry/telemetry.models';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { HuntAlert, HuntDetail, HuntInvestigation, HuntRule, HuntTimelineEntry, RunDetail, RunSummary } from '../../models/hunting.models';
import { HuntingApiService } from '../../services/hunting-api.service';

interface ResultsView {
  runs: RunSummary[];
  selected: RunDetail | null;
}

/**
 * Run the hunt and read its results. Each run is stored with a snapshot of up to 100 rows, so earlier runs stay
 * readable after the telemetry is purged. An event can be turned into an alert ("Raise alert").
 */
@Component({
  selector: 'app-hunt-results',
  template: `
    <div class="tab">
      <form class="inline" *ngIf="current?.capabilities?.manage && current?.status === 'ACTIVE'" [formGroup]="runForm" (ngSubmit)="run()">
        <mat-form-field appearance="outline">
          <mat-label>Time range</mat-label>
          <mat-select formControlName="hours">
            <mat-option *ngFor="let r of ranges" [value]="r.hours">{{ r.label }}</mat-option>
          </mat-select>
        </mat-form-field>
        <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy"><mat-icon>play_arrow</mat-icon> Run hunt</button>
      </form>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
      <p class="run-note" role="status" *ngIf="raised">
        Alert <a class="mono" [routerLink]="['/alerts', raised.alertId]">{{ raised.reference }}</a> raised and linked to the hunt.</p>

      <ng-container *ngIf="view$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.runs.length" type="empty" message="This hunt has not been run yet."></app-state-message>
          <ng-container *ngIf="state.data.selected as detail">
            <div class="run-header">
              <mat-form-field appearance="outline" class="run-select" *ngIf="state.data.runs.length > 1">
                <mat-label>Run</mat-label>
                <mat-select [value]="detail.run.id" (selectionChange)="select($event.value)">
                  <mat-option *ngFor="let r of state.data.runs" [value]="r.id">
                    {{ r.createdAt | date: 'dd MMM, HH:mm' }} · {{ r.matchCount }} match(es) · {{ r.runByName || '—' }}</mat-option>
                </mat-select>
              </mat-form-field>
              <p class="muted">{{ detail.run.matchCount }} matching event(s){{ detail.run.aggregated ? ' in ' + detail.groups.length + ' group(s)' : '' }}
                · {{ detail.run.from | date: 'dd MMM, HH:mm' }} – {{ detail.run.to | date: 'dd MMM, HH:mm' }}
                · run {{ detail.run.createdAt | date: 'dd MMM, HH:mm' }} by {{ detail.run.runByName || '—' }}
                {{ detail.run.truncated ? '· snapshot keeps the first 100 rows' : '' }}</p>
              <p class="muted" *ngIf="detail.run.query !== current?.query">Query at the time: <code class="query-inline">{{ detail.run.query }}</code></p>
            </div>

            <div class="cs-card raise-card" *ngIf="pending as e">
              <form class="cs-form" [formGroup]="raiseForm" (ngSubmit)="raise(e)">
                <h3>Raise an alert from this event</h3>
                <p class="muted">{{ e.occurredAt | date: 'medium' }} · {{ e.hostName || '—' }} · {{ e.eventType | enumLabel }}</p>
                <mat-form-field appearance="outline">
                  <mat-label>Severity</mat-label>
                  <mat-select formControlName="severity">
                    <mat-option *ngFor="let s of severities" [value]="s">{{ s | enumLabel }}</mat-option>
                  </mat-select>
                </mat-form-field>
                <mat-form-field appearance="outline">
                  <mat-label>Title</mat-label>
                  <input matInput formControlName="title" maxlength="200">
                </mat-form-field>
                <mat-form-field appearance="outline">
                  <mat-label>Note for the analyst</mat-label>
                  <textarea matInput formControlName="note" rows="2" maxlength="2000"></textarea>
                </mat-form-field>
                <div class="cs-actions">
                  <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Raise alert</button>
                  <button mat-button type="button" (click)="pending = null">Cancel</button>
                </div>
              </form>
            </div>

            <app-telemetry-results [aggregated]="detail.run.aggregated" [events]="detail.events" [groups]="detail.groups"
                                   [groupBy]="detail.groupBy" [actionLabel]="canRaise() ? 'Raise alert' : null"
                                   [actionDisabled]="runner.busy" (action)="choose($event)"></app-telemetry-results>
          </ng-container>
        </ng-container>
      </ng-container>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class HuntResultsComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();

  readonly ranges = TIME_RANGES;
  readonly severities = SEVERITY_LEVELS;
  current: HuntDetail | null = null;
  pending: EventRow | null = null;
  raised: HuntAlert | null = null;
  readonly runForm = this.fb.nonNullable.group({ hours: 24 * 7 });
  readonly raiseForm = this.fb.nonNullable.group({
    severity: ['HIGH' as SeverityLevel, Validators.required],
    title: ['', Validators.maxLength(200)],
    note: ['', Validators.maxLength(2000)]
  });
  readonly runner = new ActionRunner(this.cdr);

  private readonly hunt$ = new ReplaySubject<HuntDetail>(1);
  /** The run to show: null = the latest one. */
  private readonly selected$ = new BehaviorSubject<string | null>(null);
  readonly view$: Observable<LoadState<ResultsView>> = combineLatest([this.hunt$, this.selected$]).pipe(
    switchMap(([hunt, selected], n) => reloadState(this.api.runs(hunt.id).pipe(
      switchMap((runs) => {
        const id = selected && runs.some((r) => r.id === selected) ? selected : runs[0]?.id;
        return id ? this.api.runDetail(hunt.id, id).pipe(map((detail) => ({ runs, selected: detail })))
          : of({ runs, selected: null });
      })
    ), n > 0))
  );

  @Input() set hunt(value: HuntDetail) {
    this.current = value;
    this.hunt$.next(value);
  }

  constructor(private readonly api: HuntingApiService, private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  canRaise(): boolean {
    return !!this.current?.capabilities.manage && this.current.status === 'ACTIVE';
  }

  run(): void {
    if (!this.current) {
      return;
    }
    this.runner.run(this.api.run(this.current.id, rangeStart(this.runForm.getRawValue().hours)), () => {
      this.pending = null;
      this.selected$.next(null);
      this.changed.emit();
    });
  }

  select(runId: string): void {
    this.pending = null;
    this.selected$.next(runId);
  }

  choose(event: EventRow): void {
    this.pending = event;
    this.raised = null;
    this.raiseForm.reset({ severity: 'HIGH', title: this.current ? `Hunt finding: ${this.current.title}` : '', note: '' });
  }

  raise(event: EventRow): void {
    if (!this.current) {
      return;
    }
    const v = this.raiseForm.getRawValue();
    this.runner.run(this.api.raiseAlert(this.current.id, event.id, v.severity, v.title.trim(), v.note.trim()), (alert) => {
      this.pending = null;
      this.raised = alert;
      this.changed.emit();
    });
  }
}

/** What the hunt led to: alerts (raised from findings or linked), investigations and detection rules. */
@Component({
  selector: 'app-hunt-findings',
  template: `
    <div class="tab" *ngIf="state$ | async as state">
      <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
        <p class="cs-error" role="alert" *ngIf="notFound">No {{ notFound.kind }} with reference {{ notFound.reference }} was found.</p>

        <h4 class="section-title">Alerts ({{ state.data.alerts.length }})</h4>
        <form class="inline" *ngIf="editable()" [formGroup]="alertForm" (ngSubmit)="link('alerts')">
          <mat-form-field appearance="outline">
            <mat-label>Link alert by reference</mat-label>
            <input matInput formControlName="reference" placeholder="ALT-000123" maxlength="20">
          </mat-form-field>
          <button mat-stroked-button type="submit" [disabled]="runner.busy">Link</button>
        </form>
        <app-state-message *ngIf="!state.data.alerts.length" type="empty"
                           message="No alerts yet. Raise one from an event on the Results tab."></app-state-message>
        <ul class="rows">
          <li *ngFor="let a of state.data.alerts; trackBy: trackByAlert">
            <span class="cs-badge" [ngClass]="'sev-' + a.severity.toLowerCase()">{{ a.severity | enumLabel }}</span>
            <a class="mono" [routerLink]="['/alerts', a.alertId]">{{ a.reference }}</a>
            <span class="grow">{{ a.title }}<small>{{ a.origin === 'RAISED' ? 'Raised from a finding' : 'Linked' }} by
              {{ a.linkedByName || '—' }}, {{ a.linkedAt | date: 'dd MMM, HH:mm' }}</small></span>
            <span class="cs-status" [attr.data-status]="a.status">{{ a.status | enumLabel }}</span>
            <button mat-icon-button type="button" *ngIf="editable()" [disabled]="runner.busy" (click)="unlinkAlert(a)"
                    [attr.aria-label]="'Unlink ' + a.reference"><mat-icon>link_off</mat-icon></button>
          </li>
        </ul>

        <h4 class="section-title">Investigations ({{ state.data.investigations.length }})</h4>
        <form class="inline" *ngIf="editable() && current?.capabilities?.investigate" [formGroup]="investigationForm"
              (ngSubmit)="link('investigations')">
          <mat-form-field appearance="outline">
            <mat-label>Link investigation by reference</mat-label>
            <input matInput formControlName="reference" placeholder="INV-000123" maxlength="20">
          </mat-form-field>
          <button mat-stroked-button type="submit" [disabled]="runner.busy">Link</button>
        </form>
        <app-state-message *ngIf="!state.data.investigations.length" type="empty" message="No linked investigations."></app-state-message>
        <ul class="rows">
          <li *ngFor="let i of state.data.investigations; trackBy: trackByInvestigation">
            <a class="mono" [routerLink]="['/investigations', i.investigationId]">{{ i.reference }}</a>
            <span class="grow">{{ i.title }}<small>{{ i.linkedByName || '—' }}, {{ i.linkedAt | date: 'dd MMM, HH:mm' }}</small></span>
            <span class="cs-status" [attr.data-status]="i.status">{{ i.status | enumLabel }}</span>
            <span *ngIf="i.verdict" class="cs-badge" [ngClass]="'verdict-' + i.verdict.toLowerCase()">{{ i.verdict | enumLabel }}</span>
            <button mat-icon-button type="button" *ngIf="editable() && current?.capabilities?.investigate" [disabled]="runner.busy"
                    (click)="unlinkInvestigation(i)" [attr.aria-label]="'Unlink ' + i.reference"><mat-icon>link_off</mat-icon></button>
          </li>
        </ul>

        <h4 class="section-title">Detection rules ({{ state.data.rules.length }})</h4>
        <app-state-message *ngIf="!state.data.rules.length" type="empty" message="Not promoted to a detection rule yet."></app-state-message>
        <ul class="rows">
          <li *ngFor="let r of state.data.rules; trackBy: trackByRule">
            <a class="mono" [routerLink]="['/detection-engineering/rules', r.ruleId]">{{ r.reference }}</a>
            <span class="grow">{{ r.name }}<small>Promoted by {{ r.createdByName || '—' }}, {{ r.createdAt | date: 'dd MMM, HH:mm' }}</small></span>
            <span class="cs-status" [attr.data-status]="'RULE_' + r.status">{{ r.status | enumLabel }}</span>
          </li>
        </ul>
      </ng-container>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class HuntFindingsComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();
  current: HuntDetail | null = null;
  notFound: { kind: string; reference: string } | null = null;
  readonly alertForm = this.fb.nonNullable.group({ reference: ['', [Validators.required, Validators.pattern(/^ALT-\d+$/i)]] });
  readonly investigationForm = this.fb.nonNullable.group({ reference: ['', [Validators.required, Validators.pattern(/^INV-\d+$/i)]] });
  readonly runner = new ActionRunner(this.cdr);

  private readonly hunt$ = new ReplaySubject<HuntDetail>(1);
  readonly state$: Observable<LoadState<{ alerts: HuntAlert[]; investigations: HuntInvestigation[]; rules: HuntRule[] }>> =
    this.hunt$.pipe(switchMap((hunt, n) => reloadState(combineLatest({
      alerts: this.api.alerts(hunt.id), investigations: this.api.investigations(hunt.id), rules: this.api.rules(hunt.id)
    }), n > 0)));

  @Input() set hunt(value: HuntDetail) {
    this.current = value;
    this.hunt$.next(value);
  }

  constructor(private readonly api: HuntingApiService, private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  editable(): boolean {
    return !!this.current?.capabilities.manage && this.current.status === 'ACTIVE';
  }

  link(kind: 'alerts' | 'investigations'): void {
    const form = kind === 'alerts' ? this.alertForm : this.investigationForm;
    if (!this.current || form.invalid) {
      form.markAllAsTouched();
      return;
    }
    const huntId = this.current.id;
    const reference = form.getRawValue().reference.trim().toUpperCase();
    this.notFound = null;
    this.runner.run(this.api.findByReference(kind, reference).pipe(switchMap((found) => {
      if (!found) {
        return of(null);
      }
      return kind === 'alerts' ? this.api.linkAlerts(huntId, [found.id]) : this.api.linkInvestigations(huntId, [found.id]);
    })), (result) => {
      if (result === null) {
        this.notFound = { kind: kind === 'alerts' ? 'alert' : 'investigation', reference };
        return;
      }
      form.reset();
      this.changed.emit();
    });
  }

  unlinkAlert(a: HuntAlert): void {
    if (this.current) {
      this.runner.run(this.api.unlinkAlert(this.current.id, a.alertId), () => this.changed.emit());
    }
  }

  unlinkInvestigation(i: HuntInvestigation): void {
    if (this.current) {
      this.runner.run(this.api.unlinkInvestigation(this.current.id, i.investigationId), () => this.changed.emit());
    }
  }

  trackByAlert(_: number, a: HuntAlert): string {
    return a.alertId;
  }

  trackByInvestigation(_: number, i: HuntInvestigation): string {
    return i.investigationId;
  }

  trackByRule(_: number, r: HuntRule): string {
    return r.ruleId;
  }
}

/** Everything that happened to the hunt, newest first. */
@Component({
  selector: 'app-hunt-timeline',
  template: `
    <div class="tab" *ngIf="state$ | async as state">
      <app-state-message *ngIf="state.status === 'loading'" type="loading"></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" [retryable]="false"></app-state-message>
      <ol class="cs-timeline" *ngIf="state.status === 'ready'">
        <li *ngFor="let e of state.data; trackBy: trackById">
          <div class="meta">{{ e.createdAt | date: 'medium' }} · {{ e.actorName || 'System' }} · {{ e.type | enumLabel }}</div>
          <div class="text">{{ e.summary }}</div>
        </li>
      </ol>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class HuntTimelineComponent {
  private readonly hunt$ = new ReplaySubject<HuntDetail>(1);
  readonly state$: Observable<LoadState<HuntTimelineEntry[]>> = this.hunt$.pipe(
    switchMap((hunt, n) => reloadState(this.api.timeline(hunt.id), n > 0)));

  @Input() set hunt(value: HuntDetail) {
    this.hunt$.next(value);
  }

  constructor(private readonly api: HuntingApiService) {}

  trackById(_: number, e: HuntTimelineEntry): string {
    return e.id;
  }
}

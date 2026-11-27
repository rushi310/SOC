import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormControl } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Observable, combineLatest, map, startWith, switchMap, tap } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { FINISHED, RUN_STATUSES, RunDetail, RunStatus, RunStep, RunSummary } from '../../models/playbook.models';
import { PlaybooksApiService } from '../../services/playbooks-api.service';

/** Every run, newest first, filterable by status (e.g. the ones waiting for approval). */
@Component({
  selector: 'app-run-list',
  template: `
    <section class="cs-page">
      <header class="cs-page-header">
        <div>
          <h1>Playbook runs</h1>
          <p>Execution history: every step, attempt, retry and decision is kept.</p>
        </div>
        <div class="cs-actions">
          <mat-form-field appearance="outline" class="range-field">
            <mat-label>Status</mat-label>
            <mat-select [formControl]="status" multiple>
              <mat-option *ngFor="let s of statuses" [value]="s">{{ s | enumLabel }}</mat-option>
            </mat-select>
          </mat-form-field>
          <button mat-icon-button type="button" aria-label="Refresh runs" (click)="reload()"><mat-icon>refresh</mat-icon></button>
        </div>
      </header>
      <ng-container *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading runs..."></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
        <div class="cs-card cs-table-card" *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.length" type="empty" message="No runs match."></app-state-message>
          <div class="cs-table-scroll" *ngIf="state.data.length">
            <table class="cs-simple-table">
              <tr><th>Run</th><th>Playbook</th><th>Status</th><th>Current step</th><th>Trigger</th><th>Started</th></tr>
              <tr *ngFor="let r of state.data; trackBy: trackById">
                <td><a class="mono" [routerLink]="[r.id]">{{ r.reference }}</a></td>
                <td>{{ r.playbookName }}</td>
                <td><span class="run-status" [attr.data-status]="r.status">{{ r.status | enumLabel }}</span></td>
                <td>{{ r.currentStep || '—' }}</td>
                <td>{{ r.triggerType === 'ALERT' ? (r.alertReference || 'Alert') : 'Manual' }}</td>
                <td>{{ r.startedAt | date: 'dd MMM, HH:mm' }} · {{ r.startedByName || 'automatic' }}</td>
              </tr>
            </table>
          </div>
        </div>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RunListComponent {
  readonly statuses = RUN_STATUSES;
  readonly status = new FormControl<RunStatus[]>([], { nonNullable: true });
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<RunSummary[]>> = combineLatest([
    this.status.valueChanges.pipe(startWith(this.status.value)), this.refresh$
  ]).pipe(switchMap(([status], n) => reloadState(this.api.runs({ status }), n > 0)));

  constructor(private readonly api: PlaybooksApiService) {}

  reload(): void {
    this.refresh$.next();
  }

  trackById(_: number, r: RunSummary): string {
    return r.id;
  }
}

/**
 * One run: every step with its status, attempts (retries included) and output, the approval decision for a waiting
 * gate, and cancel/retry. While the run is active the page refreshes itself every few seconds.
 */
@Component({
  selector: 'app-run-detail',
  templateUrl: './run-detail.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RunDetailComponent implements OnDestroy {
  static readonly POLL_MS = 4000;
  readonly runner = new ActionRunner(this.cdr);
  readonly note = new FormControl('', { nonNullable: true });
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  private timer: ReturnType<typeof setTimeout> | null = null;

  readonly state$: Observable<LoadState<RunDetail>> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? ''),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(this.api.run(id), n > 0)))),
    tap((state) => this.schedule(state))
  );

  constructor(private readonly api: PlaybooksApiService, private readonly route: ActivatedRoute,
              private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
    this.clearTimer();
  }

  reload(): void {
    this.refresh$.next();
  }

  finished(run: RunDetail): boolean {
    return FINISHED.includes(run.summary.status);
  }

  decide(run: RunDetail, step: RunStep, approve: boolean): void {
    this.execute(this.api.decide(run.summary.id, step.id, approve, this.note.value.trim()), () => this.note.reset());
  }

  cancel(run: RunDetail): void {
    this.execute(this.api.cancel(run.summary.id));
  }

  retry(run: RunDetail): void {
    this.execute(this.api.retry(run.summary.id));
  }

  outputText(step: RunStep): string {
    const output = { ...(step.output ?? {}) };
    delete output['message'];
    delete output['simulated'];
    return Object.entries(output).map(([k, v]) => `${k}: ${v}`).join(' · ');
  }

  contextEntries(run: RunDetail): [string, string][] {
    return Object.entries(run.context);
  }

  private execute(request: Observable<unknown>, onSuccess?: () => void): void {
    this.runner.run(request, () => {
      onSuccess?.();
      this.reload();
    }, (error: ApiError) => {
      if (error.code === 'CONCURRENT_MODIFICATION') {
        this.reload();
      }
    });
  }

  /** Polls while the run is still moving (running or waiting for a retry), not while it waits for a person. */
  private schedule(state: LoadState<RunDetail>): void {
    this.clearTimer();
    if (state.status === 'ready' && (state.data.summary.status === 'RUNNING' || state.data.summary.status === 'RETRY_WAIT')) {
      this.timer = setTimeout(() => this.reload(), RunDetailComponent.POLL_MS);
    }
  }

  private clearTimer(): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }
}

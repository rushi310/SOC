import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Observable, catchError, combineLatest, map, of, switchMap } from 'rxjs';

import { ActionRunner } from '../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../shared/utils/load-state';
import { ExposureAction, ExposureDetail, ExposureEvent, maxAcceptanceDate } from '../models/exposure.models';
import { ExposureApiService } from '../services/exposure-api.service';

type Panel = 'remediate' | 'false-positive' | 'accept' | 'reopen' | null;

/** One exposure: risk factors, the asset, the vulnerability, remediation actions allowed now, and history. */
@Component({
  selector: 'app-exposure-detail',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <a mat-button routerLink="/exposure/exposures" class="back"><mat-icon>arrow_back</mat-icon> Exposures</a>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading exposure..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data.exposure as e">
          <header class="cs-page-header">
            <div>
              <p class="mono">{{ e.summary.reference }}{{ e.summary.externalId ? ' · ' + e.summary.externalId : '' }}</p>
              <h1>{{ e.summary.title }}</h1>
              <div class="cs-actions">
                <span class="cs-badge" [ngClass]="'sev-' + e.summary.severity.toLowerCase()">{{ e.summary.severity | enumLabel }}</span>
                <span class="cs-status" [attr.data-status]="e.summary.status">{{ e.summary.status | enumLabel }}</span>
                <span class="cs-badge neutral">{{ e.summary.kind | enumLabel }}{{ e.summary.port ? ' · port ' + e.summary.port : '' }}</span>
                <span class="cs-badge neutral" *ngIf="e.source === 'SIMULATED_SCAN'">Found by SIMULATED scan</span>
              </div>
            </div>
            <div class="cs-actions lifecycle">
              <button mat-flat-button color="primary" type="button" *ngIf="can(e, 'START_REMEDIATION')" [disabled]="runner.busy"
                      (click)="start(e)">Start remediation</button>
              <button mat-stroked-button type="button" *ngIf="can(e, 'REMEDIATE')" (click)="open('remediate')">Mark remediated</button>
              <button mat-stroked-button type="button" *ngIf="can(e, 'ACCEPT_RISK')" (click)="open('accept')">Accept risk</button>
              <button mat-stroked-button type="button" *ngIf="can(e, 'MARK_FALSE_POSITIVE')" (click)="open('false-positive')">False positive</button>
              <button mat-stroked-button type="button" *ngIf="can(e, 'REOPEN')" (click)="open('reopen')">Reopen</button>
            </div>
          </header>
          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>

          <form class="cs-card cs-form confirm narrow" *ngIf="panel" [formGroup]="noteForm" (ngSubmit)="submit(e)">
            <h3>{{ panelTitle() }}</h3>
            <mat-form-field appearance="outline" *ngIf="panel === 'accept'"><mat-label>Accepted until</mat-label>
              <input matInput type="date" formControlName="until" [max]="maxDate(e)" required>
              <mat-hint>At most {{ e.summary.severity === 'CRITICAL' ? '90 days' : 'one year' }}; the exposure reopens afterwards.</mat-hint></mat-form-field>
            <mat-form-field appearance="outline"><mat-label>{{ panel === 'accept' ? 'Justification' : 'Note' }}</mat-label>
              <textarea matInput formControlName="note" rows="3" maxlength="2000" required></textarea>
              <mat-error>Required.</mat-error></mat-form-field>
            <div class="cs-actions">
              <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Confirm</button>
              <button mat-button type="button" (click)="open(null)">Cancel</button>
            </div>
          </form>

          <div class="cs-grid">
            <div class="side">
              <div class="cs-card">
                <div class="cs-card-header"><h3>Risk {{ e.summary.riskScore }}</h3></div>
                <ul class="plain-rows"><li *ngFor="let f of e.riskFactors"><span>{{ f.label }}</span><small>{{ f.effect }}</small></li></ul>
                <dl class="cs-facts">
                  <dt>Asset</dt><dd><a [routerLink]="['/assets/inventory', e.summary.assetId]">{{ e.summary.hostname }}</a>
                    ({{ e.summary.assetCriticality | enumLabel }})</dd>
                  <dt>Due</dt><dd [class.overdue]="e.summary.overdue">{{ e.summary.dueAt | date: 'dd MMM yyyy' }}{{ e.summary.overdue ? ' (past due)' : '' }}</dd>
                  <dt>First seen</dt><dd>{{ e.summary.firstSeenAt | date: 'dd MMM yyyy' }}</dd>
                  <dt>Last seen</dt><dd>{{ e.summary.lastSeenAt | date: 'dd MMM, HH:mm' }}</dd>
                  <ng-container *ngIf="e.summary.status === 'RISK_ACCEPTED'">
                    <dt>Accepted until</dt><dd>{{ e.summary.acceptedUntil | date: 'dd MMM yyyy' }} by {{ e.acceptedByName }}</dd>
                    <dt>Justification</dt><dd>{{ e.acceptanceReason }}</dd>
                  </ng-container>
                  <ng-container *ngIf="e.resolvedAt"><dt>Resolved</dt><dd>{{ e.resolvedAt | date: 'dd MMM yyyy' }}: {{ e.resolutionNote }}</dd></ng-container>
                </dl>
                <p class="text" *ngIf="e.details">{{ e.details }}</p>
              </div>
              <div class="cs-card" *ngIf="e.vulnerability as v">
                <div class="cs-card-header"><h3>{{ v.externalId }}</h3></div>
                <p class="text">{{ v.description }}</p>
                <dl class="cs-facts">
                  <dt>CVSS</dt><dd>{{ v.cvssScore ?? '—' }}</dd>
                  <dt>Exploited</dt><dd>{{ v.knownExploited ? 'Known to be exploited' : 'No known exploitation' }}</dd>
                  <dt>Product</dt><dd>{{ v.affectedProduct || '—' }}</dd>
                  <dt>Fix</dt><dd>{{ v.remediation || '—' }}</dd>
                </dl>
              </div>
            </div>
            <aside class="side">
              <div class="cs-card" *ngIf="can(e, 'ASSIGN')">
                <div class="cs-card-header"><h3>Assignee</h3></div>
                <form class="cs-form" [formGroup]="assignForm" (ngSubmit)="assign(e)">
                  <mat-form-field appearance="outline"><mat-label>Assign to</mat-label>
                    <mat-select formControlName="assigneeId"><mat-option value="">Nobody</mat-option>
                      <mat-option *ngFor="let u of assignees$ | async" [value]="u.id">{{ u.displayName }}</mat-option></mat-select></mat-form-field>
                  <button mat-stroked-button type="submit" [disabled]="runner.busy">Save</button>
                </form>
                <p class="muted small">Currently: {{ e.summary.assigneeName || 'nobody' }}</p>
              </div>
              <div class="cs-card">
                <div class="cs-card-header"><h3>History</h3></div>
                <form class="cs-form" [formGroup]="commentForm" (ngSubmit)="comment(e)" *ngIf="can(e, 'COMMENT')">
                  <mat-form-field appearance="outline"><mat-label>Comment</mat-label>
                    <input matInput formControlName="text" maxlength="4000"></mat-form-field>
                </form>
                <ol class="cs-timeline">
                  <li *ngFor="let h of state.data.history">
                    <strong>{{ h.type | enumLabel }}</strong>&nbsp;<small>{{ h.createdAt | date: 'dd MMM, HH:mm' }} · {{ h.actorName || 'system' }}</small>
                    <div class="muted small" *ngIf="h.type === 'STATUS_CHANGED'">{{ h.fromValue | enumLabel }} → {{ h.toValue | enumLabel }}</div>
                    <div class="small" *ngIf="h.note">{{ h.note }}</div>
                  </li>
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
export class ExposureDetailComponent implements OnDestroy {
  readonly runner = new ActionRunner(this.cdr);
  panel: Panel = null;
  readonly noteForm = this.fb.nonNullable.group({ note: ['', [Validators.required, Validators.maxLength(2000)]], until: '' });
  readonly assignForm = this.fb.nonNullable.group({ assigneeId: '' });
  readonly commentForm = this.fb.nonNullable.group({ text: ['', Validators.required] });
  readonly assignees$ = this.api.assignees().pipe(catchError(() => of([])));
  private readonly refresh$ = new BehaviorSubject<void>(undefined);

  readonly state$: Observable<LoadState<{ exposure: ExposureDetail; history: ExposureEvent[] }>> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? ''),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(
      combineLatest({ exposure: this.api.get(id), history: this.api.history(id) }), n > 0)))));

  constructor(private readonly api: ExposureApiService, private readonly route: ActivatedRoute, private readonly fb: FormBuilder,
              private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  can(e: ExposureDetail, action: ExposureAction): boolean {
    return e.allowedActions.includes(action);
  }

  maxDate(e: ExposureDetail): string {
    return maxAcceptanceDate(e.summary.severity);
  }

  open(panel: Panel): void {
    this.panel = panel;
    this.noteForm.reset({ note: '', until: '' });
  }

  panelTitle(): string {
    return { remediate: 'Mark as remediated', 'false-positive': 'Mark as a false positive', accept: 'Accept the risk',
      reopen: 'Reopen' }[this.panel ?? 'reopen'];
  }

  start(e: ExposureDetail): void {
    this.runner.run(this.api.startRemediation(e, null), () => this.reload());
  }

  submit(e: ExposureDetail): void {
    const v = this.noteForm.getRawValue();
    if (this.noteForm.invalid || (this.panel === 'accept' && !v.until)) {
      this.noteForm.markAllAsTouched();
      if (this.panel === 'accept' && !v.until) {
        this.runner.fail('Choose the date the acceptance ends.');
      }
      return;
    }
    const request = this.panel === 'accept' ? this.api.acceptRisk(e, v.note, v.until)
      : this.api.close(e, this.panel as 'remediate' | 'false-positive' | 'reopen', v.note);
    this.runner.run(request, () => {
      this.panel = null;
      this.reload();
    });
  }

  assign(e: ExposureDetail): void {
    this.runner.run(this.api.assign(e, this.assignForm.getRawValue().assigneeId || null), () => this.reload());
  }

  comment(e: ExposureDetail): void {
    const text = this.commentForm.getRawValue().text;
    if (!text.trim()) {
      return;
    }
    this.runner.run(this.api.comment(e.summary.id, text), () => {
      this.commentForm.reset({ text: '' });
      this.reload();
    });
  }
}

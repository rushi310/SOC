import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder } from '@angular/forms';
import { BehaviorSubject, Observable, catchError, combineLatest, debounceTime, of, startWith, switchMap } from 'rxjs';

import { PageResponse } from '../../../core/models/api.model';
import { ActionRunner } from '../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../shared/utils/load-state';
import { AuditFilter, AuditLog } from '../models/admin.models';
import { AdminApiService } from '../services/admin-api.service';

/** The organisation's audit trail: filters, paging, details and a bounded CSV export (which is itself audited). */
@Component({
  selector: 'app-audit-log',
  template: `
    <section class="cs-page">
      <header class="cs-page-header"><div><h1>Audit log</h1><p>Every security-relevant action in your organisation, newest first.</p></div>
        <div class="cs-actions"><button mat-stroked-button type="button" [disabled]="runner.busy" (click)="export()"><mat-icon>download</mat-icon> Export CSV</button></div></header>
      <form class="cs-filters" [formGroup]="filters">
        <mat-form-field appearance="outline" class="grow"><mat-label>Search</mat-label><mat-icon matPrefix>search</mat-icon>
          <input matInput formControlName="q" placeholder="Actor, action, target id or detail" maxlength="200"></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>Action</mat-label>
          <mat-select formControlName="action"><mat-option value="">Any</mat-option>
            <mat-option *ngFor="let a of actions$ | async" [value]="a">{{ a }}</mat-option></mat-select></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>Outcome</mat-label>
          <mat-select formControlName="outcome"><mat-option value="">Any</mat-option><mat-option value="SUCCESS">Success</mat-option>
            <mat-option value="FAILURE">Failure</mat-option></mat-select></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>Target type</mat-label><input matInput formControlName="targetType" placeholder="asset, user ..." maxlength="50"></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>From</mat-label><input matInput type="date" formControlName="from"></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>To</mat-label><input matInput type="date" formControlName="to"></mat-form-field>
      </form>
      <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
      <div class="cs-card cs-table-card" *ngIf="state$ | async as state">
        <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading audit events..."></app-state-message>
        <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message"></app-state-message>
        <ng-container *ngIf="state.status === 'ready'">
          <app-state-message *ngIf="!state.data.content.length" type="empty" message="No audit events match."></app-state-message>
          <div class="cs-table-scroll" *ngIf="state.data.content.length">
            <table class="cs-simple-table">
              <tr><th>Time</th><th>Action</th><th>Outcome</th><th>Actor</th><th>Target</th><th>IP</th></tr>
              <ng-container *ngFor="let e of state.data.content">
                <tr class="clickable" (click)="toggle(e.id)">
                  <td>{{ e.createdAt | date: 'dd MMM yyyy, HH:mm:ss' }}</td>
                  <td class="mono-cell">{{ e.action }}</td>
                  <td><span [class.bad-text]="e.outcome === 'FAILURE'">{{ e.outcome | enumLabel }}</span></td>
                  <td>{{ e.actorEmail || 'system' }}</td>
                  <td class="mono-cell">{{ e.targetType }}{{ e.targetId ? ' · ' + e.targetId : '' }}</td>
                  <td class="mono-cell">{{ e.ipAddress || '—' }}</td>
                </tr>
                <tr *ngIf="open === e.id"><td colspan="6"><pre class="json-details">{{ e.details | json }}</pre>
                  <small class="muted">Trace {{ e.traceId || '—' }}</small></td></tr>
              </ng-container>
            </table>
          </div>
          <div class="pager">
            <span class="muted small">{{ state.data.totalElements }} event(s)</span>
            <button mat-button type="button" [disabled]="page$.value === 0" (click)="page$.next(page$.value - 1)">Previous</button>
            <button mat-button type="button" [disabled]="page$.value + 1 >= state.data.totalPages" (click)="page$.next(page$.value + 1)">Next</button>
          </div>
        </ng-container>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AuditLogComponent implements OnDestroy {
  readonly runner = new ActionRunner(this.cdr);
  open: string | null = null;
  readonly filters = this.fb.nonNullable.group({ q: '', action: '', outcome: '' as AuditFilter['outcome'], targetType: '', from: '', to: '' });
  readonly page$ = new BehaviorSubject<number>(0);
  readonly actions$: Observable<string[]> = this.api.auditActions().pipe(catchError(() => of([])));
  readonly state$: Observable<LoadState<PageResponse<AuditLog>>> = combineLatest([
    this.filters.valueChanges.pipe(startWith(this.filters.getRawValue()), debounceTime(300)), this.page$
  ]).pipe(switchMap(([, page], n) => reloadState(this.api.audit(this.filters.getRawValue(), page), n > 0)));

  constructor(private readonly api: AdminApiService, private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {
    this.filters.valueChanges.subscribe(() => {
      if (this.page$.value !== 0) {
        this.page$.next(0);
      }
    });
  }

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  toggle(id: string): void {
    this.open = this.open === id ? null : id;
  }

  export(): void {
    this.runner.run(this.api.exportAudit(this.filters.getRawValue()), (blob) => {
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'audit-log.csv';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 0);
    });
  }
}

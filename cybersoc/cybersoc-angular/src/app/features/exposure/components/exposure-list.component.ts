import { ChangeDetectionStrategy, Component, OnDestroy, OnInit } from '@angular/core';
import { FormBuilder } from '@angular/forms';
import { ActivatedRoute, Params, Router } from '@angular/router';
import { Observable, Subject, debounceTime, map, startWith, switchMap, takeUntil, tap } from 'rxjs';

import { PageResponse } from '../../../core/models/api.model';
import { LoadState, toLoadState } from '../../../shared/utils/load-state';
import {
  DEFAULT_EXPOSURE_QUERY,
  EXPOSURE_KINDS,
  EXPOSURE_STATUSES,
  ExposureQuery,
  ExposureSummary,
  LIVE_STATUSES,
  SEVERITIES,
  parseExposureQuery
} from '../models/exposure.models';
import { ExposureApiService } from '../services/exposure-api.service';

export function toExposureParams(q: ExposureQuery): Params {
  const defaultStatus = q.status.length === LIVE_STATUSES.length && LIVE_STATUSES.every((s) => q.status.includes(s));
  return {
    q: q.q.trim() || null,
    status: defaultStatus ? null : q.status.join(','),
    severity: q.severity.join(',') || null,
    kind: q.kind || null,
    assignee: q.assignee || null,
    overdue: q.overdue ? 'true' : null,
    assetId: q.assetId || null,
    sort: q.sort === 'riskScore' ? null : q.sort,
    page: q.page || null
  };
}

/** The remediation queue: open work first, ranked by risk; filters live in the URL. */
@Component({
  selector: 'app-exposure-list',
  template: `
    <section class="cs-page" *ngIf="vm$ | async as vm">
      <header class="cs-page-header"><div><h1>Exposures</h1>
        <p>Every finding on an asset with its risk, due date and remediation status.</p></div>
        <div class="cs-actions"><button mat-icon-button type="button" aria-label="Refresh exposures" (click)="refresh()"><mat-icon>refresh</mat-icon></button></div>
      </header>
      <form class="cs-filters" [formGroup]="filters" role="search">
        <mat-form-field appearance="outline" class="grow"><mat-label>Search</mat-label><mat-icon matPrefix>search</mat-icon>
          <input matInput formControlName="q" placeholder="Title, EXP-…, host or SYN-/CVE- id" maxlength="100"></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>Status</mat-label>
          <mat-select formControlName="status" multiple><mat-option *ngFor="let s of statuses" [value]="s">{{ s | enumLabel }}</mat-option></mat-select></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>Severity</mat-label>
          <mat-select formControlName="severity" multiple><mat-option *ngFor="let s of severities" [value]="s">{{ s | enumLabel }}</mat-option></mat-select></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>Kind</mat-label>
          <mat-select formControlName="kind"><mat-option value="">Any</mat-option>
            <mat-option *ngFor="let k of kinds" [value]="k">{{ k | enumLabel }}</mat-option></mat-select></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>Assignee</mat-label>
          <mat-select formControlName="assignee"><mat-option value="">Anyone</mat-option><mat-option value="me">Mine</mat-option>
            <mat-option value="unassigned">Unassigned</mat-option></mat-select></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>Sort by</mat-label>
          <mat-select formControlName="sort"><mat-option value="riskScore">Risk</mat-option><mat-option value="dueAt">Due date</mat-option>
            <mat-option value="severity">Severity</mat-option><mat-option value="firstSeenAt">Newest</mat-option></mat-select></mat-form-field>
        <mat-checkbox formControlName="overdue">Past due only</mat-checkbox>
        <button mat-button type="button" (click)="clear()">Reset</button>
      </form>
      <p class="filter-chip" *ngIf="vm.query.assetId"><span class="cs-badge neutral">One asset</span>
        <button mat-button type="button" (click)="navigate({ assetId: '', page: 0 })">Show all assets</button></p>
      <div class="cs-card cs-table-card">
        <app-state-message *ngIf="vm.state.status === 'loading'" type="loading" message="Loading exposures..."></app-state-message>
        <app-state-message *ngIf="vm.state.status === 'error'" type="error" [message]="vm.state.error.message" (retry)="refresh()"></app-state-message>
        <ng-container *ngIf="vm.state.status === 'ready'">
          <app-state-message *ngIf="!vm.state.data.content.length" type="empty" message="No exposures match these filters."></app-state-message>
          <div class="cs-table-scroll" *ngIf="vm.state.data.content.length">
            <table class="cs-simple-table">
              <tr><th>Exposure</th><th>Finding</th><th>Asset</th><th>Severity</th><th>Status</th><th class="num">Risk</th><th>Due</th><th>Assignee</th></tr>
              <tr *ngFor="let e of vm.state.data.content; trackBy: trackById">
                <td><a class="mono" [routerLink]="[e.id]">{{ e.reference }}</a></td>
                <td><a [routerLink]="[e.id]">{{ e.title }}</a> <small class="muted-inline">{{ e.externalId || (e.kind | enumLabel) }}{{ e.port ? ' · port ' + e.port : '' }}</small></td>
                <td><a [routerLink]="['/assets/inventory', e.assetId]">{{ e.hostname }}</a></td>
                <td><span class="cs-badge" [ngClass]="'sev-' + e.severity.toLowerCase()">{{ e.severity | enumLabel }}</span></td>
                <td><span class="cs-status" [attr.data-status]="e.status">{{ e.status | enumLabel }}</span></td>
                <td class="num"><strong>{{ e.riskScore }}</strong></td>
                <td [class.overdue]="e.overdue">{{ e.status === 'RISK_ACCEPTED' ? 'accepted until ' + (e.acceptedUntil | date: 'dd MMM') : (e.dueAt | date: 'dd MMM yyyy') }}</td>
                <td>{{ e.assigneeName || '—' }}</td>
              </tr>
            </table>
          </div>
          <div class="pager" *ngIf="vm.state.data.totalElements > vm.query.size">
            <span class="muted small">{{ vm.query.page * vm.query.size + 1 }}–{{ vm.query.page * vm.query.size + vm.state.data.content.length }} of {{ vm.state.data.totalElements }}</span>
            <button mat-button type="button" [disabled]="vm.query.page === 0" (click)="navigate({ page: vm.query.page - 1 })">Previous</button>
            <button mat-button type="button" [disabled]="vm.query.page + 1 >= vm.state.data.totalPages" (click)="navigate({ page: vm.query.page + 1 })">Next</button>
          </div>
        </ng-container>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ExposureListComponent implements OnInit, OnDestroy {
  readonly statuses = EXPOSURE_STATUSES;
  readonly severities = SEVERITIES;
  readonly kinds = EXPOSURE_KINDS;
  readonly filters = this.fb.nonNullable.group({
    q: '', status: [LIVE_STATUSES as ExposureQuery['status']], severity: [[] as ExposureQuery['severity']],
    kind: '' as ExposureQuery['kind'], assignee: '' as ExposureQuery['assignee'], sort: 'riskScore' as ExposureQuery['sort'],
    overdue: false
  });
  private readonly reload$ = new Subject<void>();
  private readonly destroy$ = new Subject<void>();

  readonly vm$: Observable<{ query: ExposureQuery; state: LoadState<PageResponse<ExposureSummary>> }> = this.route.queryParamMap.pipe(
    map((p) => parseExposureQuery((k) => p.get(k))),
    tap((q) => this.filters.patchValue({ q: q.q, status: q.status, severity: q.severity, kind: q.kind, assignee: q.assignee,
      sort: q.sort, overdue: q.overdue }, { emitEvent: false })),
    switchMap((query) => this.reload$.pipe(startWith(undefined), switchMap(() => toLoadState(this.api.search(query))),
      map((state) => ({ query, state })))));

  constructor(private readonly api: ExposureApiService, private readonly route: ActivatedRoute, private readonly router: Router,
              private readonly fb: FormBuilder) {}

  ngOnInit(): void {
    this.filters.valueChanges.pipe(debounceTime(300), takeUntil(this.destroy$))
      .subscribe(() => this.navigate({ ...this.filters.getRawValue(), page: 0 }));
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  refresh(): void {
    this.reload$.next();
  }

  clear(): void {
    this.router.navigate([], { relativeTo: this.route, queryParams: {} });
  }

  navigate(change: Partial<ExposureQuery>): void {
    const current = parseExposureQuery((k) => this.route.snapshot.queryParamMap.get(k));
    this.router.navigate([], { relativeTo: this.route, queryParams: toExposureParams({ ...DEFAULT_EXPOSURE_QUERY, ...current, ...change }) });
  }

  trackById(_: number, e: ExposureSummary): string {
    return e.id;
  }
}

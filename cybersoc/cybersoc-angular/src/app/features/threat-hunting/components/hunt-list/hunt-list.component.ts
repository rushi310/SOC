import { ChangeDetectionStrategy, Component, OnDestroy, OnInit } from '@angular/core';
import { FormBuilder } from '@angular/forms';
import { PageEvent } from '@angular/material/paginator';
import { Sort } from '@angular/material/sort';
import { ActivatedRoute, ParamMap, Params, Router } from '@angular/router';
import { Observable, Subject, debounceTime, distinctUntilChanged, map, startWith, switchMap, takeUntil, tap } from 'rxjs';

import { Permission } from '../../../../core/auth/auth.models';
import { PageResponse } from '../../../../core/models/api.model';
import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { DEFAULT_HUNT_QUERY, HUNT_STATUSES, HuntQuery, HuntStatus, HuntSummary, OUTCOMES, Outcome } from '../../models/hunting.models';
import { HuntingApiService } from '../../services/hunting-api.service';

const SORTS: readonly HuntQuery['sort'][] = ['updatedAt', 'createdAt', 'lastRunAt', 'reference', 'title'];
const PAGE_SIZES = [10, 25, 50, 100];

export function parseHuntQuery(params: ParamMap): HuntQuery {
  const list = <T extends string>(key: string, allowed: readonly T[], fallback: T[]): T[] => {
    const raw = params.get(key);
    return raw === null ? fallback : raw.split(',').filter((v): v is T => (allowed as readonly string[]).includes(v));
  };
  const page = Number(params.get('page'));
  const size = Number(params.get('size'));
  const sort = params.get('sort') as HuntQuery['sort'] | null;
  return {
    q: params.get('q') ?? '',
    status: list('status', HUNT_STATUSES, DEFAULT_HUNT_QUERY.status),
    outcome: list('outcome', OUTCOMES, []),
    sort: sort && SORTS.includes(sort) ? sort : DEFAULT_HUNT_QUERY.sort,
    direction: params.get('dir') === 'asc' ? 'asc' : 'desc',
    page: Number.isInteger(page) && page > 0 ? page : 0,
    size: PAGE_SIZES.includes(size) ? size : DEFAULT_HUNT_QUERY.size
  };
}

function toParams(q: HuntQuery): Params {
  return {
    q: q.q || null,
    status: q.status.join(','),
    outcome: q.outcome.join(',') || null,
    sort: q.sort === DEFAULT_HUNT_QUERY.sort ? null : q.sort,
    dir: q.direction === 'desc' ? null : q.direction,
    page: q.page || null,
    size: q.size === DEFAULT_HUNT_QUERY.size ? null : q.size
  };
}

/** Saved hunts with server-side search, filters, sorting and paging; the URL holds the query. */
@Component({
  selector: 'app-hunt-list',
  template: `
    <section class="cs-page" *ngIf="vm$ | async as vm">
      <header class="cs-page-header">
        <div>
          <h1>Hunts</h1>
          <p>Saved hypotheses with their query, runs and findings. Active hunts are shown by default.</p>
        </div>
        <div class="cs-actions">
          <a mat-flat-button color="primary" routerLink="new" *appHasPermission="permission.HuntsManage">
            <mat-icon>add</mat-icon> New hunt</a>
          <button mat-icon-button type="button" aria-label="Refresh hunts" (click)="refresh()"><mat-icon>refresh</mat-icon></button>
        </div>
      </header>

      <form class="cs-filters" [formGroup]="filters" role="search">
        <mat-form-field appearance="outline" class="grow">
          <mat-label>Search</mat-label>
          <mat-icon matPrefix>search</mat-icon>
          <input matInput formControlName="q" placeholder="Title, reference, hypothesis or query" maxlength="100">
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Status</mat-label>
          <mat-select formControlName="status" multiple>
            <mat-option *ngFor="let s of statuses" [value]="s">{{ s | enumLabel }}</mat-option>
          </mat-select>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Outcome</mat-label>
          <mat-select formControlName="outcome" multiple>
            <mat-option *ngFor="let o of outcomes" [value]="o">{{ o | enumLabel }}</mat-option>
          </mat-select>
        </mat-form-field>
        <button mat-button type="button" (click)="clearFilters()">Reset</button>
      </form>

      <div class="cs-card cs-table-card">
        <app-state-message *ngIf="vm.state.status === 'loading'" type="loading" message="Loading hunts..."></app-state-message>
        <app-state-message *ngIf="vm.state.status === 'error'" type="error" [message]="vm.state.error.message"
                           (retry)="refresh()"></app-state-message>
        <ng-container *ngIf="vm.state.status === 'ready'">
          <app-state-message *ngIf="!vm.state.data.content.length" type="empty" message="No hunts match these filters."></app-state-message>
          <div class="cs-table-scroll" *ngIf="vm.state.data.content.length">
            <table mat-table [dataSource]="vm.state.data.content" [trackBy]="trackById" matSort matSortDisableClear
                   [matSortActive]="vm.query.sort" [matSortDirection]="vm.query.direction" (matSortChange)="onSort($event)">
              <ng-container matColumnDef="reference">
                <th mat-header-cell *matHeaderCellDef mat-sort-header>Hunt</th>
                <td mat-cell *matCellDef="let h"><a class="mono" [routerLink]="[h.id]" (click)="$event.stopPropagation()">{{ h.reference }}</a></td>
              </ng-container>
              <ng-container matColumnDef="title">
                <th mat-header-cell *matHeaderCellDef mat-sort-header>Title</th>
                <td mat-cell *matCellDef="let h">{{ h.title }}</td>
              </ng-container>
              <ng-container matColumnDef="status">
                <th mat-header-cell *matHeaderCellDef>Status</th>
                <td mat-cell *matCellDef="let h">
                  <span class="cs-status" [attr.data-status]="h.status">{{ h.status | enumLabel }}</span>
                  <small class="outcome" *ngIf="h.outcome" [attr.data-outcome]="h.outcome">{{ h.outcome | enumLabel }}</small>
                </td>
              </ng-container>
              <ng-container matColumnDef="techniques">
                <th mat-header-cell *matHeaderCellDef>ATT&CK</th>
                <td mat-cell *matCellDef="let h" class="mono-cell">{{ h.techniqueIds.join(', ') || '—' }}</td>
              </ng-container>
              <ng-container matColumnDef="lastRunAt">
                <th mat-header-cell *matHeaderCellDef mat-sort-header>Last run</th>
                <td mat-cell *matCellDef="let h">{{ h.lastRunAt ? (h.lastRunAt | date: 'dd MMM, HH:mm') : 'Never' }}
                  <small class="muted-inline" *ngIf="h.lastMatchCount !== null">· {{ h.lastMatchCount }} match(es)</small></td>
              </ng-container>
              <ng-container matColumnDef="findings">
                <th mat-header-cell *matHeaderCellDef>Alerts · Investigations · Rules</th>
                <td mat-cell *matCellDef="let h">{{ h.alertCount }} · {{ h.investigationCount }} · {{ h.ruleCount }}</td>
              </ng-container>
              <ng-container matColumnDef="owner">
                <th mat-header-cell *matHeaderCellDef>Owner</th>
                <td mat-cell *matCellDef="let h">{{ h.ownerName || '—' }}</td>
              </ng-container>
              <ng-container matColumnDef="updatedAt">
                <th mat-header-cell *matHeaderCellDef mat-sort-header>Updated</th>
                <td mat-cell *matCellDef="let h">{{ h.updatedAt | date: 'dd MMM, HH:mm' }}</td>
              </ng-container>
              <tr mat-header-row *matHeaderRowDef="columns; sticky: true"></tr>
              <tr mat-row *matRowDef="let row; columns: columns" class="clickable" (click)="open(row)"></tr>
            </table>
          </div>
          <mat-paginator [length]="vm.state.data.totalElements" [pageIndex]="vm.query.page" [pageSize]="vm.query.size"
                         [pageSizeOptions]="pageSizes" showFirstLastButtons (page)="onPage($event)"
                         aria-label="Hunt pages"></mat-paginator>
        </ng-container>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class HuntListComponent implements OnInit, OnDestroy {
  readonly permission = Permission;
  readonly statuses = HUNT_STATUSES;
  readonly outcomes = OUTCOMES;
  readonly pageSizes = PAGE_SIZES;
  readonly columns = ['reference', 'title', 'status', 'techniques', 'lastRunAt', 'findings', 'owner', 'updatedAt'];

  readonly filters = this.fb.nonNullable.group({ q: '', status: [[] as HuntStatus[]], outcome: [[] as Outcome[]] });

  private readonly reload$ = new Subject<void>();
  private readonly destroy$ = new Subject<void>();

  readonly vm$: Observable<{ query: HuntQuery; state: LoadState<PageResponse<HuntSummary>> }> =
    this.route.queryParamMap.pipe(
      map(parseHuntQuery),
      tap((q) => this.filters.patchValue({ q: q.q, status: q.status, outcome: q.outcome }, { emitEvent: false })),
      switchMap((query) => this.reload$.pipe(
        startWith(undefined),
        switchMap(() => toLoadState(this.api.search(query))),
        map((state) => ({ query, state }))
      ))
    );

  constructor(
    private readonly api: HuntingApiService,
    private readonly route: ActivatedRoute,
    private readonly router: Router,
    private readonly fb: FormBuilder
  ) {}

  ngOnInit(): void {
    this.filters.valueChanges
      .pipe(debounceTime(300), map((v) => JSON.stringify(v)), distinctUntilChanged(), takeUntil(this.destroy$))
      .subscribe(() => this.navigate({ ...this.filters.getRawValue(), page: 0 }));
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  refresh(): void {
    this.reload$.next();
  }

  onSort(sort: Sort): void {
    this.navigate({ sort: sort.active as HuntQuery['sort'], direction: sort.direction === 'asc' ? 'asc' : 'desc', page: 0 });
  }

  onPage(event: PageEvent): void {
    this.navigate({ page: event.pageIndex, size: event.pageSize });
  }

  clearFilters(): void {
    this.router.navigate([], { relativeTo: this.route, queryParams: {} });
  }

  open(hunt: HuntSummary): void {
    this.router.navigate([hunt.id], { relativeTo: this.route });
  }

  trackById(_: number, hunt: HuntSummary): string {
    return hunt.id;
  }

  private navigate(change: Partial<HuntQuery>): void {
    const current = parseHuntQuery(this.route.snapshot.queryParamMap);
    const next = { ...current, ...change, q: (change.q ?? current.q).trim() };
    this.router.navigate([], { relativeTo: this.route, queryParams: toParams(next) });
  }
}

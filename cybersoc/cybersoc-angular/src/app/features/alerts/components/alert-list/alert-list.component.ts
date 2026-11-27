import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy, OnInit } from '@angular/core';
import { FormBuilder } from '@angular/forms';
import { PageEvent } from '@angular/material/paginator';
import { Sort } from '@angular/material/sort';
import { ActivatedRoute, ParamMap, Params, Router } from '@angular/router';
import {
  Observable,
  Subject,
  debounceTime,
  distinctUntilChanged,
  map,
  shareReplay,
  startWith,
  switchMap,
  takeUntil,
  tap
} from 'rxjs';

import { Permission } from '../../../../core/auth/auth.models';
import { PageResponse } from '../../../../core/models/api.model';
import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import {
  ALERT_STATUSES,
  AlertQuery,
  AlertSortField,
  AlertStatus,
  AlertSummary,
  DEFAULT_ALERT_QUERY,
  SEVERITIES,
  Severity
} from '../../models/alert.models';
import { AlertsApiService } from '../../services/alerts-api.service';

const SORT_FIELDS: readonly AlertSortField[] = ['detectedAt', 'severity', 'status', 'riskScore', 'reference', 'title'];
const PAGE_SIZES = [10, 25, 50, 100];

/** Reads the queue state from URL query parameters, ignoring anything invalid. */
export function parseAlertQuery(params: ParamMap): AlertQuery {
  const list = <T extends string>(key: string, allowed: readonly T[]): T[] | null => {
    const raw = params.get(key);
    if (raw === null) {
      return null;
    }
    return raw.split(',').filter((v): v is T => (allowed as readonly string[]).includes(v));
  };
  const int = (key: string, fallback: number) => {
    const n = Number(params.get(key));
    return Number.isInteger(n) && n >= 0 ? n : fallback;
  };
  const sort = params.get('sort') as AlertSortField | null;
  const size = int('size', DEFAULT_ALERT_QUERY.size);
  return {
    q: params.get('q') ?? '',
    severity: list('severity', SEVERITIES) ?? DEFAULT_ALERT_QUERY.severity,
    status: list('status', ALERT_STATUSES) ?? DEFAULT_ALERT_QUERY.status,
    assignee: params.get('assignee') ?? '',
    sort: sort && SORT_FIELDS.includes(sort) ? sort : DEFAULT_ALERT_QUERY.sort,
    direction: params.get('dir') === 'asc' ? 'asc' : 'desc',
    page: int('page', 0),
    size: PAGE_SIZES.includes(size) ? size : DEFAULT_ALERT_QUERY.size
  };
}

/** The inverse: only non-default values go into the URL, so links stay short. */
export function toQueryParams(query: AlertQuery): Params {
  return {
    q: query.q || null,
    severity: query.severity.length ? query.severity.join(',') : null,
    status: query.status.join(','),
    assignee: query.assignee || null,
    sort: query.sort === DEFAULT_ALERT_QUERY.sort ? null : query.sort,
    dir: query.direction === DEFAULT_ALERT_QUERY.direction ? null : query.direction,
    page: query.page || null,
    size: query.size === DEFAULT_ALERT_QUERY.size ? null : query.size
  };
}

interface ViewModel {
  query: AlertQuery;
  state: LoadState<PageResponse<AlertSummary>>;
}

/**
 * The alert queue. Search, filters, sorting and paging run on the server; the page URL holds the query
 * (shareable, survives reloads), and `switchMap` cancels a request that a newer query has made obsolete.
 */
@Component({
  selector: 'app-alert-list',
  templateUrl: './alert-list.component.html',
  styleUrls: ['./alert-list.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AlertListComponent implements OnInit, OnDestroy {
  readonly permission = Permission;
  readonly severities = SEVERITIES;
  readonly statuses = ALERT_STATUSES;
  readonly pageSizes = PAGE_SIZES;
  readonly columns = ['select', 'reference', 'title', 'severity', 'status', 'assignee', 'source', 'detectedAt'];

  readonly filters = this.fb.nonNullable.group({
    q: '',
    severity: [[] as Severity[]],
    status: [[] as AlertStatus[]],
    assignee: ''
  });

  /** Alerts ticked for "Create incident" (kept across pages). */
  readonly selected = new Set<string>();

  private readonly reload$ = new Subject<void>();
  private readonly destroy$ = new Subject<void>();

  readonly query$: Observable<AlertQuery> = this.route.queryParamMap.pipe(
    map(parseAlertQuery),
    tap((query) => this.filters.patchValue(
      { q: query.q, severity: query.severity, status: query.status, assignee: query.assignee },
      { emitEvent: false }
    )),
    shareReplay({ bufferSize: 1, refCount: true })
  );

  readonly vm$: Observable<ViewModel> = this.query$.pipe(
    switchMap((query) =>
      // Load once for each query, and again on every manual refresh.
      this.reload$.pipe(
        startWith(undefined),
        switchMap(() => toLoadState(this.api.search(query))),
        map((state) => ({ query, state }))
      )
    )
  );

  constructor(
    private readonly api: AlertsApiService,
    private readonly route: ActivatedRoute,
    private readonly router: Router,
    private readonly fb: FormBuilder,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnInit(): void {
    // Typing in the search box or changing a filter updates the URL (debounced); the URL drives the request.
    this.filters.valueChanges
      .pipe(
        debounceTime(300),
        map((value) => JSON.stringify(value)),
        distinctUntilChanged(),
        takeUntil(this.destroy$)
      )
      .subscribe(() => {
        const value = this.filters.getRawValue();
        this.navigate({ q: value.q.trim(), severity: value.severity, status: value.status, assignee: value.assignee, page: 0 });
      });
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  refresh(): void {
    this.reload$.next();
  }

  onSort(sort: Sort): void {
    const field = sort.active as AlertSortField;
    this.navigate({ sort: field, direction: sort.direction === 'asc' ? 'asc' : 'desc', page: 0 });
  }

  onPage(event: PageEvent): void {
    this.navigate({ page: event.pageIndex, size: event.pageSize });
  }

  clearFilters(): void {
    this.router.navigate([], { relativeTo: this.route, queryParams: {} });
  }

  toggle(alert: AlertSummary): void {
    if (this.selected.has(alert.id)) {
      this.selected.delete(alert.id);
    } else {
      this.selected.add(alert.id);
    }
    this.cdr.markForCheck();
  }

  /** Hands the selection to the incident feature through the URL (features never import each other). */
  createIncident(): void {
    this.router.navigate(['/incidents/new'], { queryParams: { alerts: [...this.selected].join(',') } });
  }

  open(alert: AlertSummary): void {
    this.router.navigate([alert.id], { relativeTo: this.route });
  }

  trackById(_: number, alert: AlertSummary): string {
    return alert.id;
  }

  private navigate(change: Partial<AlertQuery>): void {
    const current = parseAlertQuery(this.route.snapshot.queryParamMap);
    this.router.navigate([], { relativeTo: this.route, queryParams: toQueryParams({ ...current, ...change }) });
  }
}

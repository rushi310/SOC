import { ChangeDetectionStrategy, Component, OnDestroy, OnInit } from '@angular/core';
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
  startWith,
  switchMap,
  takeUntil,
  tap
} from 'rxjs';

import { Permission } from '../../../../core/auth/auth.models';
import { PageResponse } from '../../../../core/models/api.model';
import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import {
  CATEGORIES,
  Category,
  DEFAULT_INCIDENT_QUERY,
  INCIDENT_STATUSES,
  IncidentQuery,
  IncidentStatus,
  IncidentSummary,
  SEVERITIES,
  Severity
} from '../../models/incident.models';
import { IncidentsApiService } from '../../services/incidents-api.service';

const SORTS: readonly IncidentQuery['sort'][] = ['createdAt', 'updatedAt', 'severity', 'status', 'slaDueAt', 'reference', 'title'];
const PAGE_SIZES = [10, 25, 50, 100];

export function parseIncidentQuery(params: ParamMap): IncidentQuery {
  const list = <T extends string>(key: string, allowed: readonly T[], fallback: T[]): T[] => {
    const raw = params.get(key);
    return raw === null ? fallback : raw.split(',').filter((v): v is T => (allowed as readonly string[]).includes(v));
  };
  const page = Number(params.get('page'));
  const size = Number(params.get('size'));
  const sort = params.get('sort') as IncidentQuery['sort'] | null;
  return {
    q: params.get('q') ?? '',
    status: list('status', INCIDENT_STATUSES, DEFAULT_INCIDENT_QUERY.status),
    severity: list('severity', SEVERITIES, []),
    category: list('category', CATEGORIES, []),
    assignee: params.get('assignee') ?? '',
    sort: sort && SORTS.includes(sort) ? sort : DEFAULT_INCIDENT_QUERY.sort,
    direction: params.get('dir') === 'asc' ? 'asc' : 'desc',
    page: Number.isInteger(page) && page > 0 ? page : 0,
    size: PAGE_SIZES.includes(size) ? size : DEFAULT_INCIDENT_QUERY.size
  };
}

function toParams(q: IncidentQuery): Params {
  return {
    q: q.q || null,
    status: q.status.join(','),
    severity: q.severity.join(',') || null,
    category: q.category.join(',') || null,
    assignee: q.assignee || null,
    sort: q.sort === DEFAULT_INCIDENT_QUERY.sort ? null : q.sort,
    dir: q.direction === 'desc' ? null : q.direction,
    page: q.page || null,
    size: q.size === DEFAULT_INCIDENT_QUERY.size ? null : q.size
  };
}

/** Incident list with server-side search, filters, sorting and paging; the URL holds the query. */
@Component({
  selector: 'app-incident-list',
  templateUrl: './incident-list.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IncidentListComponent implements OnInit, OnDestroy {
  readonly permission = Permission;
  readonly statuses = INCIDENT_STATUSES;
  readonly severities = SEVERITIES;
  readonly categories = CATEGORIES;
  readonly pageSizes = PAGE_SIZES;
  readonly columns = ['reference', 'title', 'severity', 'status', 'category', 'owner', 'sla', 'alerts', 'createdAt'];

  readonly filters = this.fb.nonNullable.group({
    q: '',
    status: [[] as IncidentStatus[]],
    severity: [[] as Severity[]],
    category: [[] as Category[]],
    assignee: ''
  });

  private readonly reload$ = new Subject<void>();
  private readonly destroy$ = new Subject<void>();

  readonly vm$: Observable<{ query: IncidentQuery; state: LoadState<PageResponse<IncidentSummary>> }> =
    this.route.queryParamMap.pipe(
      map(parseIncidentQuery),
      tap((q) => this.filters.patchValue(
        { q: q.q, status: q.status, severity: q.severity, category: q.category, assignee: q.assignee },
        { emitEvent: false }
      )),
      switchMap((query) => this.reload$.pipe(
        startWith(undefined),
        switchMap(() => toLoadState(this.api.search(query))),
        map((state) => ({ query, state }))
      ))
    );

  constructor(
    private readonly api: IncidentsApiService,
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
    this.navigate({ sort: sort.active as IncidentQuery['sort'], direction: sort.direction === 'asc' ? 'asc' : 'desc', page: 0 });
  }

  onPage(event: PageEvent): void {
    this.navigate({ page: event.pageIndex, size: event.pageSize });
  }

  clearFilters(): void {
    this.router.navigate([], { relativeTo: this.route, queryParams: {} });
  }

  open(incident: IncidentSummary): void {
    this.router.navigate([incident.id], { relativeTo: this.route });
  }

  trackById(_: number, incident: IncidentSummary): string {
    return incident.id;
  }

  private navigate(change: Partial<IncidentQuery>): void {
    const current = parseIncidentQuery(this.route.snapshot.queryParamMap);
    const next = { ...current, ...change, q: (change.q ?? current.q).trim() };
    this.router.navigate([], { relativeTo: this.route, queryParams: toParams(next) });
  }
}

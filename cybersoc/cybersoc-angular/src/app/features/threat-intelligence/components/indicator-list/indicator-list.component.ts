import { ChangeDetectionStrategy, Component, OnDestroy, OnInit } from '@angular/core';
import { FormBuilder } from '@angular/forms';
import { PageEvent } from '@angular/material/paginator';
import { Sort } from '@angular/material/sort';
import { ActivatedRoute, ParamMap, Params, Router } from '@angular/router';
import { Observable, Subject, debounceTime, distinctUntilChanged, map, startWith, switchMap, takeUntil, tap } from 'rxjs';

import { Permission } from '../../../../core/auth/auth.models';
import { PageResponse } from '../../../../core/models/api.model';
import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import {
  DEFAULT_INDICATOR_QUERY,
  INDICATOR_STATUSES,
  INDICATOR_TYPES,
  INTEL_VERDICTS,
  IndicatorQuery,
  IndicatorStatus,
  IndicatorSummary,
  IndicatorType,
  IntelVerdict,
  TLPS,
  Tlp
} from '../../models/intel.models';
import { IntelApiService } from '../../services/intel-api.service';

const SORTS: readonly IndicatorQuery['sort'][] = ['updatedAt', 'reputation', 'confidence', 'value', 'type', 'lastEnrichedAt'];
const PAGE_SIZES = [10, 25, 50, 100];

export function parseIndicatorQuery(params: ParamMap): IndicatorQuery {
  const list = <T extends string>(key: string, allowed: readonly T[], fallback: T[]): T[] => {
    const raw = params.get(key);
    return raw === null ? fallback : raw.split(',').filter((v): v is T => (allowed as readonly string[]).includes(v));
  };
  const page = Number(params.get('page'));
  const size = Number(params.get('size'));
  const sort = params.get('sort') as IndicatorQuery['sort'] | null;
  return {
    q: params.get('q') ?? '',
    type: list('type', INDICATOR_TYPES, []),
    status: list('status', INDICATOR_STATUSES, DEFAULT_INDICATOR_QUERY.status),
    verdict: list('verdict', INTEL_VERDICTS, []),
    tlp: list('tlp', TLPS, []),
    sort: sort && SORTS.includes(sort) ? sort : DEFAULT_INDICATOR_QUERY.sort,
    direction: params.get('dir') === 'asc' ? 'asc' : 'desc',
    page: Number.isInteger(page) && page > 0 ? page : 0,
    size: PAGE_SIZES.includes(size) ? size : DEFAULT_INDICATOR_QUERY.size
  };
}

function toParams(q: IndicatorQuery): Params {
  return {
    q: q.q || null,
    type: q.type.join(',') || null,
    status: q.status.join(','),
    verdict: q.verdict.join(',') || null,
    tlp: q.tlp.join(',') || null,
    sort: q.sort === DEFAULT_INDICATOR_QUERY.sort ? null : q.sort,
    dir: q.direction === 'desc' ? null : q.direction,
    page: q.page || null,
    size: q.size === DEFAULT_INDICATOR_QUERY.size ? null : q.size
  };
}

/** Indicator catalogue with server-side search, filters, sorting and paging; the URL holds the query. */
@Component({
  selector: 'app-indicator-list',
  templateUrl: './indicator-list.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IndicatorListComponent implements OnInit, OnDestroy {
  readonly permission = Permission;
  readonly types = INDICATOR_TYPES;
  readonly statuses = INDICATOR_STATUSES;
  readonly verdicts = INTEL_VERDICTS;
  readonly tlps = TLPS;
  readonly pageSizes = PAGE_SIZES;
  readonly columns = ['value', 'type', 'verdict', 'reputation', 'confidence', 'tlp', 'attribution', 'links', 'updatedAt'];

  readonly filters = this.fb.nonNullable.group({
    q: '',
    type: [[] as IndicatorType[]],
    status: [[] as IndicatorStatus[]],
    verdict: [[] as IntelVerdict[]],
    tlp: [[] as Tlp[]]
  });

  private readonly reload$ = new Subject<void>();
  private readonly destroy$ = new Subject<void>();

  readonly vm$: Observable<{ query: IndicatorQuery; state: LoadState<PageResponse<IndicatorSummary>> }> =
    this.route.queryParamMap.pipe(
      map(parseIndicatorQuery),
      tap((q) => this.filters.patchValue(
        { q: q.q, type: q.type, status: q.status, verdict: q.verdict, tlp: q.tlp }, { emitEvent: false })),
      switchMap((query) => this.reload$.pipe(
        startWith(undefined),
        switchMap(() => toLoadState(this.api.searchIndicators(query))),
        map((state) => ({ query, state }))
      ))
    );

  constructor(
    private readonly api: IntelApiService,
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
    this.navigate({ sort: sort.active as IndicatorQuery['sort'], direction: sort.direction === 'asc' ? 'asc' : 'desc', page: 0 });
  }

  onPage(event: PageEvent): void {
    this.navigate({ page: event.pageIndex, size: event.pageSize });
  }

  clearFilters(): void {
    this.router.navigate([], { relativeTo: this.route, queryParams: {} });
  }

  open(indicator: IndicatorSummary): void {
    this.router.navigate([indicator.id], { relativeTo: this.route });
  }

  trackById(_: number, indicator: IndicatorSummary): string {
    return indicator.id;
  }

  private navigate(change: Partial<IndicatorQuery>): void {
    const current = parseIndicatorQuery(this.route.snapshot.queryParamMap);
    const next = { ...current, ...change, q: (change.q ?? current.q).trim() };
    this.router.navigate([], { relativeTo: this.route, queryParams: toParams(next) });
  }
}

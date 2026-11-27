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
  DEFAULT_INVESTIGATION_QUERY,
  INVESTIGATION_STATUSES,
  InvestigationQuery,
  InvestigationStatus,
  InvestigationSummary,
  PRIORITIES,
  Priority,
  VERDICTS,
  Verdict
} from '../../models/investigation.models';
import { InvestigationsApiService } from '../../services/investigations-api.service';

const SORTS: readonly InvestigationQuery['sort'][] = ['createdAt', 'updatedAt', 'priority', 'status', 'reference', 'title'];
const PAGE_SIZES = [10, 25, 50, 100];

export function parseInvestigationQuery(params: ParamMap): InvestigationQuery {
  const list = <T extends string>(key: string, allowed: readonly T[], fallback: T[]): T[] => {
    const raw = params.get(key);
    return raw === null ? fallback : raw.split(',').filter((v): v is T => (allowed as readonly string[]).includes(v));
  };
  const page = Number(params.get('page'));
  const size = Number(params.get('size'));
  const sort = params.get('sort') as InvestigationQuery['sort'] | null;
  return {
    q: params.get('q') ?? '',
    status: list('status', INVESTIGATION_STATUSES, DEFAULT_INVESTIGATION_QUERY.status),
    priority: list('priority', PRIORITIES, []),
    verdict: list('verdict', VERDICTS, []),
    owner: params.get('owner') ?? '',
    sort: sort && SORTS.includes(sort) ? sort : DEFAULT_INVESTIGATION_QUERY.sort,
    direction: params.get('dir') === 'asc' ? 'asc' : 'desc',
    page: Number.isInteger(page) && page > 0 ? page : 0,
    size: PAGE_SIZES.includes(size) ? size : DEFAULT_INVESTIGATION_QUERY.size
  };
}

function toParams(q: InvestigationQuery): Params {
  return {
    q: q.q || null,
    status: q.status.join(','),
    priority: q.priority.join(',') || null,
    verdict: q.verdict.join(',') || null,
    owner: q.owner || null,
    sort: q.sort === DEFAULT_INVESTIGATION_QUERY.sort ? null : q.sort,
    dir: q.direction === 'desc' ? null : q.direction,
    page: q.page || null,
    size: q.size === DEFAULT_INVESTIGATION_QUERY.size ? null : q.size
  };
}

/** Investigation list with server-side search, filters, sorting and paging; the URL holds the query. */
@Component({
  selector: 'app-investigation-list',
  templateUrl: './investigation-list.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class InvestigationListComponent implements OnInit, OnDestroy {
  readonly permission = Permission;
  readonly statuses = INVESTIGATION_STATUSES;
  readonly priorities = PRIORITIES;
  readonly verdicts = VERDICTS;
  readonly pageSizes = PAGE_SIZES;
  readonly columns = ['reference', 'title', 'priority', 'status', 'verdict', 'owner', 'links', 'updatedAt'];

  readonly filters = this.fb.nonNullable.group({
    q: '',
    status: [[] as InvestigationStatus[]],
    priority: [[] as Priority[]],
    verdict: [[] as Verdict[]],
    owner: ''
  });

  private readonly reload$ = new Subject<void>();
  private readonly destroy$ = new Subject<void>();

  readonly vm$: Observable<{ query: InvestigationQuery; state: LoadState<PageResponse<InvestigationSummary>> }> =
    this.route.queryParamMap.pipe(
      map(parseInvestigationQuery),
      tap((q) => this.filters.patchValue(
        { q: q.q, status: q.status, priority: q.priority, verdict: q.verdict, owner: q.owner },
        { emitEvent: false }
      )),
      switchMap((query) => this.reload$.pipe(
        startWith(undefined),
        switchMap(() => toLoadState(this.api.search(query))),
        map((state) => ({ query, state }))
      ))
    );

  constructor(
    private readonly api: InvestigationsApiService,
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
    this.navigate({ sort: sort.active as InvestigationQuery['sort'], direction: sort.direction === 'asc' ? 'asc' : 'desc', page: 0 });
  }

  onPage(event: PageEvent): void {
    this.navigate({ page: event.pageIndex, size: event.pageSize });
  }

  clearFilters(): void {
    this.router.navigate([], { relativeTo: this.route, queryParams: {} });
  }

  open(investigation: InvestigationSummary): void {
    this.router.navigate([investigation.id], { relativeTo: this.route });
  }

  trackById(_: number, investigation: InvestigationSummary): string {
    return investigation.id;
  }

  private navigate(change: Partial<InvestigationQuery>): void {
    const current = parseInvestigationQuery(this.route.snapshot.queryParamMap);
    const next = { ...current, ...change, q: (change.q ?? current.q).trim() };
    this.router.navigate([], { relativeTo: this.route, queryParams: toParams(next) });
  }
}

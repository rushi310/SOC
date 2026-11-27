import { ChangeDetectionStrategy, Component, OnDestroy, OnInit } from '@angular/core';
import { FormBuilder } from '@angular/forms';
import { PageEvent } from '@angular/material/paginator';
import { Sort } from '@angular/material/sort';
import { ActivatedRoute, ParamMap, Params, Router } from '@angular/router';
import { Observable, Subject, debounceTime, distinctUntilChanged, map, startWith, switchMap, takeUntil, tap } from 'rxjs';

import { Permission } from '../../../../core/auth/auth.models';
import { PageResponse } from '../../../../core/models/api.model';
import { SEVERITY_LEVELS, SeverityLevel } from '../../../../shared/telemetry/telemetry.models';
import { LoadState, toLoadState } from '../../../../shared/utils/load-state';
import { DEFAULT_RULE_QUERY, RULE_STATUSES, RuleQuery, RuleStatus, RuleSummary } from '../../models/detection.models';
import { DetectionApiService } from '../../services/detection-api.service';

const SORTS: readonly RuleQuery['sort'][] = ['updatedAt', 'name', 'reference', 'severity', 'status'];
const PAGE_SIZES = [10, 25, 50, 100];

export function parseRuleQuery(params: ParamMap): RuleQuery {
  const list = <T extends string>(key: string, allowed: readonly T[]): T[] => {
    const raw = params.get(key);
    return raw === null ? [] : raw.split(',').filter((v): v is T => (allowed as readonly string[]).includes(v));
  };
  const page = Number(params.get('page'));
  const size = Number(params.get('size'));
  const sort = params.get('sort') as RuleQuery['sort'] | null;
  const technique = params.get('technique') ?? '';
  return {
    q: params.get('q') ?? '',
    status: list('status', RULE_STATUSES),
    severity: list('severity', SEVERITY_LEVELS),
    technique: /^T\d{4}(\.\d{3})?$/i.test(technique) ? technique.toUpperCase() : '',
    sort: sort && SORTS.includes(sort) ? sort : DEFAULT_RULE_QUERY.sort,
    direction: params.get('dir') === 'asc' ? 'asc' : 'desc',
    page: Number.isInteger(page) && page > 0 ? page : 0,
    size: PAGE_SIZES.includes(size) ? size : DEFAULT_RULE_QUERY.size
  };
}

function toParams(q: RuleQuery): Params {
  return {
    q: q.q || null,
    status: q.status.join(',') || null,
    severity: q.severity.join(',') || null,
    technique: q.technique || null,
    sort: q.sort === DEFAULT_RULE_QUERY.sort ? null : q.sort,
    dir: q.direction === 'desc' ? null : q.direction,
    page: q.page || null,
    size: q.size === DEFAULT_RULE_QUERY.size ? null : q.size
  };
}

/** Detection rules with server-side search, filters, sorting and paging; the URL holds the query. */
@Component({
  selector: 'app-rule-list',
  templateUrl: './rule-list.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RuleListComponent implements OnInit, OnDestroy {
  readonly permission = Permission;
  readonly statuses = RULE_STATUSES;
  readonly severities = SEVERITY_LEVELS;
  readonly pageSizes = PAGE_SIZES;
  readonly columns = ['reference', 'name', 'status', 'severity', 'version', 'test', 'techniques', 'alerts', 'updatedAt'];

  readonly filters = this.fb.nonNullable.group({
    q: '',
    status: [[] as RuleStatus[]],
    severity: [[] as SeverityLevel[]]
  });

  private readonly reload$ = new Subject<void>();
  private readonly destroy$ = new Subject<void>();

  readonly vm$: Observable<{ query: RuleQuery; state: LoadState<PageResponse<RuleSummary>> }> =
    this.route.queryParamMap.pipe(
      map(parseRuleQuery),
      tap((q) => this.filters.patchValue({ q: q.q, status: q.status, severity: q.severity }, { emitEvent: false })),
      switchMap((query) => this.reload$.pipe(
        startWith(undefined),
        switchMap(() => toLoadState(this.api.search(query))),
        map((state) => ({ query, state }))
      ))
    );

  constructor(
    private readonly api: DetectionApiService,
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
    this.navigate({ sort: sort.active as RuleQuery['sort'], direction: sort.direction === 'asc' ? 'asc' : 'desc', page: 0 });
  }

  onPage(event: PageEvent): void {
    this.navigate({ page: event.pageIndex, size: event.pageSize });
  }

  clearFilters(): void {
    this.router.navigate([], { relativeTo: this.route, queryParams: {} });
  }

  clearTechnique(): void {
    this.navigate({ technique: '', page: 0 });
  }

  open(rule: RuleSummary): void {
    this.router.navigate([rule.id], { relativeTo: this.route });
  }

  trackById(_: number, rule: RuleSummary): string {
    return rule.id;
  }

  private navigate(change: Partial<RuleQuery>): void {
    const current = parseRuleQuery(this.route.snapshot.queryParamMap);
    const next = { ...current, ...change, q: (change.q ?? current.q).trim() };
    this.router.navigate([], { relativeTo: this.route, queryParams: toParams(next) });
  }
}

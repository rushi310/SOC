import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { BehaviorSubject, Observable, catchError, combineLatest, map, of, switchMap, tap } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import {
  ActorSummary,
  CampaignSummary,
  INDICATOR_TYPES,
  IndicatorSummary,
  IndicatorType,
  ReportDetail,
  ReportRequest,
  TLPS,
  Tlp
} from '../../models/intel.models';
import { IntelApiService } from '../../services/intel-api.service';

interface ReportView {
  report: ReportDetail | null;
  indicators: IndicatorSummary[];
}

/**
 * Report editor and reader. `/reports/new` starts an empty draft. A draft is editable by writers (intel.manage);
 * publishing freezes it, so everyone then sees the same read-only report.
 */
@Component({
  selector: 'app-report-detail',
  templateUrl: './report-detail.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ReportDetailComponent implements OnDestroy {
  readonly tlps = TLPS;
  readonly types = INDICATOR_TYPES;
  notFound: string | null = null;

  readonly form = this.fb.nonNullable.group({
    title: ['', [Validators.required, Validators.maxLength(200)]],
    tlp: ['AMBER' as Tlp],
    actorId: '',
    campaignId: '',
    summary: ['', Validators.maxLength(2000)],
    body: ['', Validators.maxLength(100_000)]
  });
  readonly indicatorForm = this.fb.nonNullable.group({
    type: ['DOMAIN' as IndicatorType],
    value: ['', [Validators.required, Validators.maxLength(2048)]]
  });
  readonly runner = new ActionRunner(this.cdr);
  private readonly refresh$ = new BehaviorSubject<void>(undefined);

  readonly state$: Observable<LoadState<ReportView>> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? 'new'),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(
      id === 'new'
        ? of<ReportView>({ report: null, indicators: [] })
        : combineLatest({ report: this.api.report(id), indicators: this.api.reportIndicators(id) }), n > 0)))),
    tap((state) => {
      if (state.status === 'ready' && state.data.report) {
        const r = state.data.report;
        this.form.reset({ title: r.title, tlp: r.tlp, actorId: r.actorId ?? '', campaignId: r.campaignId ?? '',
          summary: r.summary ?? '', body: r.body ?? '' });
      }
    })
  );

  readonly actors$: Observable<ActorSummary[]> = this.api.actors().pipe(catchError(() => of([])));
  readonly campaigns$: Observable<CampaignSummary[]> = this.api.campaigns().pipe(catchError(() => of([])));

  constructor(
    private readonly api: IntelApiService,
    private readonly route: ActivatedRoute,
    private readonly router: Router,
    private readonly fb: FormBuilder,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  editable(report: ReportDetail | null): boolean {
    return report === null || (report.capabilities.manage && report.status === 'DRAFT');
  }

  save(report: ReportDetail | null): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    const request: ReportRequest = {
      title: v.title.trim(), tlp: v.tlp, actorId: v.actorId || null, campaignId: v.campaignId || null,
      summary: v.summary.trim() || null, body: v.body.trim() || null
    };
    if (report === null) {
      this.runner.run(this.api.createReport(request), (created) => this.router.navigate(['..', created.id], { relativeTo: this.route }));
    } else {
      this.execute(this.api.updateReport(report, request));
    }
  }

  publish(report: ReportDetail): void {
    if (this.form.dirty) {
      this.runner.fail('Save your changes before publishing.');
      return;
    }
    this.execute(this.api.publishReport(report));
  }

  addIndicator(report: ReportDetail): void {
    if (this.indicatorForm.invalid) {
      this.indicatorForm.markAllAsTouched();
      return;
    }
    const v = this.indicatorForm.getRawValue();
    this.notFound = null;
    this.runner.run(
      this.api.lookup(v.type, v.value).pipe(switchMap((found) => (found ? this.api.addReportIndicators(report.id, [found.id]) : of(null)))),
      (result) => {
        if (result === null) {
          this.notFound = v.value.trim();
          return;
        }
        this.indicatorForm.reset({ type: v.type, value: '' });
        this.reload();
      }
    );
  }

  removeIndicator(report: ReportDetail, indicator: IndicatorSummary): void {
    this.execute(this.api.removeReportIndicator(report.id, indicator.id));
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }

  private execute(request: Observable<unknown>): void {
    this.runner.run(request, () => this.reload(), (error: ApiError) => {
      if (error.code === 'CONCURRENT_MODIFICATION') {
        this.reload();
      }
    });
  }
}

import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Observable, catchError, combineLatest, map, of, shareReplay, switchMap, tap } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import {
  ActorSummary,
  CampaignSummary,
  EnrichmentResult,
  IndicatorAlert,
  IndicatorDetail,
  IndicatorInvestigation,
  IndicatorReport,
  IndicatorStatus,
  TLPS,
  Tlp,
  splitList
} from '../../models/intel.models';
import { IntelApiService } from '../../services/intel-api.service';

export interface IndicatorWorkspace {
  enrichments: EnrichmentResult[];
  alerts: IndicatorAlert[];
  investigations: IndicatorInvestigation[];
  reports: IndicatorReport[];
}

/** Status changes an analyst can make from a given status. */
export function statusActions(status: IndicatorStatus): { target: IndicatorStatus; label: string }[] {
  switch (status) {
    case 'ACTIVE': return [{ target: 'REVOKED', label: 'Revoke' }, { target: 'EXPIRED', label: 'Mark expired' }];
    case 'EXPIRED': return [{ target: 'ACTIVE', label: 'Reactivate' }, { target: 'REVOKED', label: 'Revoke' }];
    case 'REVOKED': return [{ target: 'ACTIVE', label: 'Reinstate' }];
  }
}

/**
 * One indicator: its score (and where the score came from), enrichment history (all results SIMULATED until real
 * providers are integrated), alerts that are linked or match on IP, and the investigations and reports using it.
 */
@Component({
  selector: 'app-indicator-detail',
  templateUrl: './indicator-detail.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IndicatorDetailComponent implements OnDestroy {
  readonly tlps = TLPS;
  readonly statusActions = statusActions;
  lastRun: { applied: boolean; count: number } | null = null;

  readonly editForm = this.fb.nonNullable.group({
    tlp: ['AMBER' as Tlp],
    actorId: '',
    campaignId: '',
    tags: '',
    expiresOn: '',
    description: ['', Validators.maxLength(10_000)]
  });
  readonly scoreForm = this.fb.nonNullable.group({
    reputation: [50, [Validators.required, Validators.min(0), Validators.max(100)]],
    confidence: [50, [Validators.required, Validators.min(0), Validators.max(100)]]
  });
  readonly alertForm = this.fb.nonNullable.group({ reference: ['', [Validators.required, Validators.pattern(/^ALT-\d+$/i)]] });

  readonly runner = new ActionRunner(this.cdr);
  notFound: string | null = null;
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  private readonly id$ = this.route.paramMap.pipe(map((p) => p.get('id') ?? ''), shareReplay(1));

  readonly state$: Observable<LoadState<IndicatorDetail>> = this.id$.pipe(
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(this.api.indicator(id), n > 0)))),
    tap((state) => {
      if (state.status === 'ready') {
        const i = state.data;
        this.editForm.reset({
          tlp: i.tlp, actorId: i.actorId ?? '', campaignId: i.campaignId ?? '', tags: i.tags.join(', '),
          expiresOn: i.expiresAt ? i.expiresAt.slice(0, 10) : '', description: i.description ?? ''
        });
        this.scoreForm.reset({ reputation: i.reputation, confidence: i.confidence || 50 });
      }
    })
  );

  readonly workspace$: Observable<LoadState<IndicatorWorkspace>> = this.id$.pipe(
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(combineLatest({
      enrichments: this.api.enrichments(id),
      alerts: this.api.indicatorAlerts(id),
      investigations: this.api.indicatorInvestigations(id),
      reports: this.api.indicatorReports(id)
    }), n > 0))))
  );

  readonly actors$: Observable<ActorSummary[]> = this.api.actors().pipe(catchError(() => of([])));
  readonly campaigns$: Observable<CampaignSummary[]> = this.api.campaigns().pipe(catchError(() => of([])));

  constructor(
    private readonly api: IntelApiService,
    private readonly route: ActivatedRoute,
    private readonly fb: FormBuilder,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  enrich(indicator: IndicatorDetail): void {
    this.runner.run(this.api.enrich(indicator.id), (run) => {
      this.lastRun = { applied: run.scoreApplied, count: run.results.length };
      this.reload();
    });
  }

  pinScore(indicator: IndicatorDetail): void {
    if (this.scoreForm.invalid) {
      this.scoreForm.markAllAsTouched();
      return;
    }
    const v = this.scoreForm.getRawValue();
    this.execute(this.api.score(indicator, { reputation: Number(v.reputation), confidence: Number(v.confidence) }));
  }

  useEnrichmentScore(indicator: IndicatorDetail): void {
    this.execute(this.api.score(indicator, { useEnrichment: true }));
  }

  changeStatus(indicator: IndicatorDetail, target: IndicatorStatus): void {
    this.execute(this.api.changeStatus(indicator, target, ''));
  }

  saveDetails(indicator: IndicatorDetail): void {
    const v = this.editForm.getRawValue();
    this.execute(this.api.updateIndicator(indicator, {
      tlp: v.tlp,
      description: v.description.trim() || null,
      tags: splitList(v.tags),
      actorId: v.actorId || null,
      campaignId: v.campaignId || null,
      expiresAt: v.expiresOn ? new Date(`${v.expiresOn}T23:59:59Z`).toISOString() : null
    }));
  }

  linkAlert(indicator: IndicatorDetail): void {
    if (this.alertForm.invalid) {
      this.alertForm.markAllAsTouched();
      return;
    }
    const reference = this.alertForm.getRawValue().reference.trim().toUpperCase();
    this.notFound = null;
    this.runner.run(
      this.api.findAlert(reference).pipe(switchMap((a) => (a ? this.api.linkAlerts(indicator.id, [a.id]) : of(null)))),
      (result) => {
        if (result === null) {
          this.notFound = reference;
          return;
        }
        this.alertForm.reset();
        this.reload();
      }
    );
  }

  linkSighting(indicator: IndicatorDetail, alert: IndicatorAlert): void {
    this.execute(this.api.linkAlerts(indicator.id, [alert.id]));
  }

  unlinkAlert(indicator: IndicatorDetail, alert: IndicatorAlert): void {
    this.execute(this.api.unlinkAlert(indicator.id, alert.id));
  }

  /** The most recent result of each provider (the history table shows every run). */
  latest(results: EnrichmentResult[]): EnrichmentResult[] {
    const seen = new Set<string>();
    return results.filter((r) => !seen.has(r.provider) && seen.add(r.provider) !== undefined);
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

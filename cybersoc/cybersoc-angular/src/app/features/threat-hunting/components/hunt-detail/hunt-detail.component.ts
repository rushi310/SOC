import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { BehaviorSubject, Observable, map, switchMap, tap } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { SEVERITY_LEVELS, SeverityLevel } from '../../../../shared/telemetry/telemetry.models';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { HuntDetail, OUTCOMES, Outcome } from '../../models/hunting.models';
import { HuntingApiService } from '../../services/hunting-api.service';

export type HuntPanel = 'conclude' | 'reopen' | 'investigate' | 'promote';

/**
 * The hunt workspace. Owns the hunt (details, query, ATT&CK mapping, conclude/reopen, opening an investigation,
 * promoting to a detection rule) and hands it to the tabs (results, findings, timeline). Buttons follow the API's
 * `capabilities`; a concluded hunt is read-only until reopened.
 */
@Component({
  selector: 'app-hunt-detail',
  templateUrl: './hunt-detail.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class HuntDetailComponent implements OnDestroy {
  readonly outcomes = OUTCOMES;
  readonly severities = SEVERITY_LEVELS;
  panel: HuntPanel | null = null;
  created: { kind: 'investigation' | 'rule'; id: string; reference: string } | null = null;

  readonly concludeForm = this.fb.nonNullable.group({
    outcome: ['' as Outcome | '', Validators.required],
    conclusion: ['', [Validators.required, Validators.maxLength(10_000)]]
  });
  readonly reopenForm = this.fb.nonNullable.group({ note: ['', Validators.maxLength(500)] });
  readonly investigateForm = this.fb.nonNullable.group({
    title: ['', Validators.maxLength(200)],
    priority: ['HIGH' as SeverityLevel, Validators.required]
  });
  readonly promoteForm = this.fb.nonNullable.group({
    name: ['', Validators.maxLength(150)],
    severity: ['HIGH' as SeverityLevel, Validators.required],
    threshold: [1, [Validators.required, Validators.min(1), Validators.max(10_000)]],
    windowMinutes: [60, [Validators.required, Validators.min(1), Validators.max(1440)]]
  });
  readonly editForm = this.fb.nonNullable.group({
    title: ['', [Validators.required, Validators.maxLength(200)]],
    hypothesis: ['', Validators.maxLength(10_000)],
    query: ['', [Validators.required, Validators.maxLength(4000)]],
    techniqueIds: [[] as string[]]
  });

  readonly runner = new ActionRunner(this.cdr);
  private readonly refresh$ = new BehaviorSubject<void>(undefined);

  readonly state$: Observable<LoadState<HuntDetail>> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? ''),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(this.api.get(id), n > 0)))),
    tap((state) => {
      if (state.status === 'ready') {
        const h = state.data;
        this.editForm.reset({ title: h.title, hypothesis: h.hypothesis ?? '', query: h.query,
          techniqueIds: h.techniques.map((t) => t.id) });
      }
    })
  );

  constructor(
    private readonly api: HuntingApiService,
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

  open(panel: HuntPanel, hunt: HuntDetail): void {
    this.panel = this.panel === panel ? null : panel;
    this.concludeForm.reset();
    this.reopenForm.reset();
    this.investigateForm.reset({ title: hunt.title, priority: 'HIGH' });
    this.promoteForm.reset({ name: hunt.title, severity: 'HIGH', threshold: 1, windowMinutes: 60 });
  }

  conclude(hunt: HuntDetail): void {
    if (this.concludeForm.invalid || !this.concludeForm.getRawValue().conclusion.trim()) {
      this.concludeForm.markAllAsTouched();
      return;
    }
    const v = this.concludeForm.getRawValue();
    this.execute(this.api.conclude(hunt, v.outcome as Outcome, v.conclusion.trim()), () => (this.panel = null));
  }

  reopen(hunt: HuntDetail): void {
    this.execute(this.api.reopen(hunt, this.reopenForm.getRawValue().note.trim()), () => (this.panel = null));
  }

  openInvestigation(hunt: HuntDetail): void {
    const v = this.investigateForm.getRawValue();
    this.runner.run(this.api.openInvestigation(hunt.id, v.priority, v.title.trim()), (created) => {
      this.panel = null;
      this.created = { kind: 'investigation', ...created };
      this.reload();
    });
  }

  promote(hunt: HuntDetail): void {
    if (this.promoteForm.invalid) {
      this.promoteForm.markAllAsTouched();
      return;
    }
    const v = this.promoteForm.getRawValue();
    this.runner.run(this.api.promote(hunt.id, {
      name: v.name.trim() || null, severity: v.severity, threshold: Number(v.threshold), windowMinutes: Number(v.windowMinutes)
    }), (created) => {
      this.panel = null;
      this.created = { kind: 'rule', ...created };
      this.reload();
    });
  }

  saveDetails(hunt: HuntDetail): void {
    if (this.editForm.invalid) {
      this.editForm.markAllAsTouched();
      return;
    }
    const v = this.editForm.getRawValue();
    this.execute(this.api.update(hunt, {
      title: v.title.trim(),
      hypothesis: v.hypothesis.trim() === (hunt.hypothesis ?? '') ? undefined : v.hypothesis.trim(),
      query: v.query.trim() === hunt.query ? undefined : v.query.trim(),
      techniqueIds: v.techniqueIds
    }));
  }

  createdLink(): string[] {
    if (!this.created) {
      return [];
    }
    return this.created.kind === 'rule'
      ? ['/detection-engineering/rules', this.created.id]
      : ['/investigations', this.created.id];
  }

  private execute(request: Observable<unknown>, onSuccess?: () => void): void {
    this.runner.run(request, () => {
      onSuccess?.();
      this.reload();
    }, (error: ApiError) => {
      if (error.code === 'CONCURRENT_MODIFICATION') {
        this.reload();
      }
    });
  }
}

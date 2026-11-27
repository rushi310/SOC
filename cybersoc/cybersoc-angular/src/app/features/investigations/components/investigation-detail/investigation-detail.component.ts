import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Observable, catchError, map, of, switchMap, tap } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { Assignee, AssigneeDirectoryService } from '../../../../core/services/assignee-directory.service';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import {
  InvestigationDetail,
  InvestigationStatus,
  PRIORITIES,
  Priority,
  VERDICTS,
  Verdict
} from '../../models/investigation.models';
import { InvestigationsApiService } from '../../services/investigations-api.service';

/**
 * The investigation workspace. This container owns the investigation itself (lifecycle, verdict, owner, title) and
 * hands it to the tabs (links, observables, evidence, notes, timeline). A tab that changes something emits `changed`;
 * the investigation is reloaded quietly and every tab sees the new version.
 */
@Component({
  selector: 'app-investigation-detail',
  templateUrl: './investigation-detail.component.html',
  styleUrls: ['./investigation-detail.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class InvestigationDetailComponent implements OnDestroy {
  readonly priorities = PRIORITIES;
  readonly verdicts = VERDICTS;

  pendingTransition: InvestigationStatus | null = null;

  readonly transitionForm = this.fb.nonNullable.group({
    verdict: ['' as Verdict | ''],
    conclusion: ['', Validators.maxLength(10_000)],
    note: ['', Validators.maxLength(2000)]
  });
  readonly editForm = this.fb.nonNullable.group({
    title: ['', [Validators.required, Validators.maxLength(200)]],
    priority: ['' as Priority | ''],
    hypothesis: ['', Validators.maxLength(10_000)]
  });
  readonly ownerForm = this.fb.nonNullable.group({ ownerId: '' });

  readonly runner = new ActionRunner(this.cdr);
  private readonly refresh$ = new BehaviorSubject<void>(undefined);

  readonly state$: Observable<LoadState<InvestigationDetail>> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? ''),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(this.api.get(id), n > 0)))),
    tap((state) => {
      if (state.status === 'ready') {
        const i = state.data;
        this.editForm.reset({ title: i.title, priority: i.priority, hypothesis: i.hypothesis ?? '' });
        this.ownerForm.reset({ ownerId: i.ownerId ?? '' });
      }
    })
  );

  readonly assignees$: Observable<Assignee[]> = this.directory.assignees('INVESTIGATIONS').pipe(catchError(() => of([])));

  constructor(
    private readonly api: InvestigationsApiService,
    private readonly directory: AssigneeDirectoryService,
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

  chooseTransition(target: InvestigationStatus): void {
    this.pendingTransition = target;
    this.transitionForm.reset();
  }

  confirmTransition(investigation: InvestigationDetail): void {
    const target = this.pendingTransition;
    if (!target) {
      return;
    }
    const { verdict, conclusion, note } = this.transitionForm.getRawValue();
    if (target === 'CONCLUDED') {
      if (!verdict) {
        this.transitionForm.controls.verdict.setErrors({ required: true });
      }
      if (!conclusion.trim()) {
        this.transitionForm.controls.conclusion.setErrors({ required: true });
      }
      if (!verdict || !conclusion.trim()) {
        this.transitionForm.markAllAsTouched();
        return;
      }
    }
    const concluding = target === 'CONCLUDED';
    this.execute(this.api.transition(investigation, target, {
      verdict: concluding ? (verdict as Verdict) : null,
      conclusion: concluding ? conclusion.trim() : null,
      note: note.trim()
    }), () => (this.pendingTransition = null));
  }

  saveDetails(investigation: InvestigationDetail): void {
    if (this.editForm.invalid) {
      this.editForm.markAllAsTouched();
      return;
    }
    const v = this.editForm.getRawValue();
    this.execute(this.api.update(investigation, {
      title: v.title.trim(),
      priority: (v.priority || undefined) as Priority | undefined,
      hypothesis: v.hypothesis.trim() === (investigation.hypothesis ?? '') ? undefined : v.hypothesis.trim()
    }));
  }

  saveOwner(investigation: InvestigationDetail): void {
    this.execute(this.api.assign(investigation, this.ownerForm.getRawValue().ownerId || null));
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

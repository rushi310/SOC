import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Observable, catchError, map, of, switchMap, tap } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { Assignee, AssigneeDirectoryService } from '../../../../core/services/assignee-directory.service';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { CATEGORIES, Category, IncidentDetail, IncidentStatus, SEVERITIES, Severity } from '../../models/incident.models';
import { IncidentsApiService } from '../../services/incidents-api.service';

/**
 * The incident workspace. This container owns the incident itself (lifecycle, classification, owner) and hands it
 * to the tab components (alerts, tasks, evidence, containment, timeline). When a tab changes something it emits
 * `changed`, the incident is reloaded, and every tab sees the new version.
 */
@Component({
  selector: 'app-incident-detail',
  templateUrl: './incident-detail.component.html',
  styleUrls: ['./incident-detail.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IncidentDetailComponent implements OnDestroy {
  readonly severities = SEVERITIES;
  readonly categories = CATEGORIES;

  /** Target chosen from the lifecycle buttons; the confirm form is shown while set. */
  pendingTransition: IncidentStatus | null = null;

  readonly transitionForm = this.fb.nonNullable.group({
    note: ['', Validators.maxLength(2000)],
    resolutionSummary: ['', Validators.maxLength(10_000)]
  });
  readonly classifyForm = this.fb.nonNullable.group({
    title: ['', [Validators.required, Validators.maxLength(200)]],
    severity: ['' as Severity | ''],
    category: ['' as Category | '']
  });
  readonly ownerForm = this.fb.nonNullable.group({ assigneeId: '' });

  readonly runner = new ActionRunner(this.cdr);
  private readonly refresh$ = new BehaviorSubject<void>(undefined);

  readonly state$: Observable<LoadState<IncidentDetail>> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? ''),
    // A new incident id shows a spinner; reloads after an action keep the workspace (and the open tab) on screen.
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(this.api.get(id), n > 0)))),
    tap((state) => {
      if (state.status === 'ready') {
        const i = state.data;
        this.classifyForm.reset({ title: i.title, severity: i.severity, category: i.category });
        this.ownerForm.reset({ assigneeId: i.assigneeId ?? '' });
      }
    })
  );

  readonly assignees$: Observable<Assignee[]> = this.directory.assignees('INCIDENTS').pipe(catchError(() => of([])));

  constructor(
    private readonly api: IncidentsApiService,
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

  chooseTransition(target: IncidentStatus): void {
    this.pendingTransition = target;
    this.transitionForm.reset();
  }

  confirmTransition(incident: IncidentDetail): void {
    const target = this.pendingTransition;
    if (!target) {
      return;
    }
    const { note, resolutionSummary } = this.transitionForm.getRawValue();
    if (target === 'CLOSED' && !resolutionSummary.trim()) {
      this.transitionForm.controls.resolutionSummary.setErrors({ required: true });
      this.transitionForm.markAllAsTouched();
      return;
    }
    this.execute(this.api.transition(incident, target, note.trim(), target === 'CLOSED' ? resolutionSummary.trim() : null),
      () => (this.pendingTransition = null));
  }

  saveClassification(incident: IncidentDetail): void {
    if (this.classifyForm.invalid) {
      this.classifyForm.markAllAsTouched();
      return;
    }
    const v = this.classifyForm.getRawValue();
    this.execute(this.api.update(incident, {
      title: v.title.trim(),
      severity: (v.severity || undefined) as Severity | undefined,
      category: (v.category || undefined) as Category | undefined
    }));
  }

  saveOwner(incident: IncidentDetail): void {
    this.execute(this.api.assign(incident, this.ownerForm.getRawValue().assigneeId || null));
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

import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Observable, map, switchMap, tap } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import { Definition, RuleAction, RuleDetail, actionLabel } from '../../models/detection.models';
import { DetectionApiService } from '../../services/detection-api.service';
import { definitionForm, definitionRequest } from '../rule-definition-fields/rule-definition-fields.component';

/**
 * The rule workspace. Owns the rule (lifecycle, details, ATT&CK mapping, new versions) and hands it to the tabs
 * (versions, tests, alerts, timeline). Lifecycle buttons are exactly the API's `allowedActions`; when the latest
 * version cannot be deployed yet, the API says why (`deployBlockedReason`).
 */
@Component({
  selector: 'app-rule-detail',
  templateUrl: './rule-detail.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RuleDetailComponent implements OnDestroy {
  readonly actionLabel = actionLabel;
  pendingAction: RuleAction | null = null;
  editingDefinition = false;

  readonly noteForm = this.fb.nonNullable.group({ note: ['', Validators.maxLength(500)] });
  readonly detailsForm = this.fb.nonNullable.group({
    name: ['', [Validators.required, Validators.maxLength(150)]],
    description: ['', Validators.maxLength(10_000)],
    techniqueIds: [[] as string[]]
  });
  definition = definitionForm(this.fb);
  readonly changeNote = this.fb.nonNullable.control('', Validators.maxLength(500));

  readonly runner = new ActionRunner(this.cdr);
  private readonly refresh$ = new BehaviorSubject<void>(undefined);

  readonly state$: Observable<LoadState<RuleDetail>> = this.route.paramMap.pipe(
    map((p) => p.get('id') ?? ''),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(this.api.get(id), n > 0)))),
    tap((state) => {
      if (state.status === 'ready') {
        const r = state.data;
        this.detailsForm.reset({ name: r.name, description: r.description ?? '', techniqueIds: r.techniques.map((t) => t.id) });
        if (!this.editingDefinition) {
          this.definition = definitionForm(this.fb, r.latest);
        }
      }
    })
  );

  constructor(
    private readonly api: DetectionApiService,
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

  choose(action: RuleAction): void {
    this.pendingAction = action;
    this.noteForm.reset();
  }

  confirm(rule: RuleDetail): void {
    const action = this.pendingAction;
    if (action) {
      this.execute(this.api.lifecycle(rule, action, this.noteForm.getRawValue().note.trim()), () => (this.pendingAction = null));
    }
  }

  startEditing(rule: RuleDetail): void {
    this.definition = definitionForm(this.fb, rule.latest);
    this.changeNote.reset();
    this.editingDefinition = true;
  }

  saveVersion(rule: RuleDetail): void {
    if (this.definition.invalid) {
      this.definition.markAllAsTouched();
      return;
    }
    this.execute(this.api.newVersion(rule, definitionRequest(this.definition), this.changeNote.value.trim()),
      () => (this.editingDefinition = false));
  }

  saveDetails(rule: RuleDetail): void {
    if (this.detailsForm.invalid) {
      this.detailsForm.markAllAsTouched();
      return;
    }
    const v = this.detailsForm.getRawValue();
    this.execute(this.api.update(rule, {
      name: v.name.trim(),
      description: v.description.trim() === (rule.description ?? '') ? undefined : v.description.trim(),
      techniqueIds: v.techniqueIds
    }));
  }

  /** Whether the deployed definition differs from the latest one (shown side by side). */
  differs(a: Definition | null, b: Definition): boolean {
    return !!a && a.versionNo !== b.versionNo;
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

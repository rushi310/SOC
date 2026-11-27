import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormArray, FormBuilder, FormControl, FormGroup, FormRecord, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { Observable, catchError, of, shareReplay, switchMap } from 'rxjs';

import { SEVERITY_LEVELS, SeverityLevel } from '../../../../shared/telemetry/telemetry.models';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { AvailableAction } from '../../../integrations/models/integration.models';
import { ALERT_VARIABLES, OnFailure, PlaybookDetail, PlaybookRequest, Step, StepType, TriggerType, emptyStep } from '../../models/playbook.models';
import { PlaybooksApiService } from '../../services/playbooks-api.service';

export type StepForm = FormGroup<{
  key: FormControl<string>;
  type: FormControl<StepType>;
  name: FormControl<string>;
  actionRef: FormControl<string>;
  params: FormRecord<FormControl<string>>;
  maxAttempts: FormControl<number>;
  backoffSeconds: FormControl<number>;
  onFailure: FormControl<OnFailure>;
  channel: FormControl<string>;
  message: FormControl<string>;
  instructions: FormControl<string>;
}>;

/** "integrationId|action" ↔ an available connector action. */
export function actionRef(integrationId: string | null, action: string | null): string {
  return integrationId && action ? `${integrationId}|${action}` : '';
}

/** The request steps of a step form array. */
export function toSteps(forms: StepForm[]): Step[] {
  return forms.map((f) => {
    const v = f.getRawValue();
    const [integrationId, action] = v.actionRef ? v.actionRef.split('|') : [null, null];
    return {
      key: v.key || null, name: v.name.trim(), type: v.type, integrationId: v.type === 'ACTION' ? integrationId : null,
      action: v.type === 'ACTION' ? action : null, params: v.type === 'ACTION' ? v.params : null,
      maxAttempts: v.type === 'ACTION' ? Number(v.maxAttempts) : null,
      backoffSeconds: v.type === 'ACTION' ? Number(v.backoffSeconds) : null, onFailure: v.onFailure,
      channel: v.type === 'NOTIFY' ? v.channel : null, message: v.type === 'NOTIFY' ? v.message.trim() : null,
      instructions: v.type === 'APPROVAL' ? v.instructions.trim() || null : null
    };
  });
}

/**
 * Create or edit a playbook (DRAFT or DISABLED only): trigger, conditions and an ordered list of steps. ACTION steps
 * pick a connector action of an integration and fill its parameters, optionally with {{variables}}; retries and the
 * failure behaviour are per step. The server validates everything again.
 */
@Component({
  selector: 'app-playbook-editor',
  templateUrl: './playbook-editor.component.html',
  changeDetection: ChangeDetectionStrategy.Default
})
export class PlaybookEditorComponent implements OnDestroy {
  readonly severities = SEVERITY_LEVELS;
  readonly variables = ALERT_VARIABLES;
  readonly runner = new ActionRunner(this.cdr);
  readonly actions$: Observable<AvailableAction[]> = this.api.actions().pipe(catchError(() => of([])), shareReplay(1));
  actions: AvailableAction[] = [];
  existing: PlaybookDetail | null = null;

  readonly form = this.fb.nonNullable.group({
    name: ['', [Validators.required, Validators.maxLength(150)]],
    description: ['', Validators.maxLength(5000)],
    triggerType: ['MANUAL' as TriggerType],
    minSeverity: ['HIGH' as SeverityLevel | ''],
    sources: [''],
    titleContains: ['', Validators.maxLength(100)],
    maxRunsPerHour: [10, [Validators.required, Validators.min(1), Validators.max(100)]]
  });
  readonly steps = new FormArray<StepForm>([]);

  constructor(
    private readonly api: PlaybooksApiService,
    private readonly route: ActivatedRoute,
    private readonly router: Router,
    private readonly fb: FormBuilder,
    private readonly cdr: ChangeDetectorRef
  ) {
    this.actions$.subscribe((a) => {
      this.actions = a;
      this.cdr.markForCheck();
    });
    const id = this.route.snapshot.paramMap.get('id');
    if (id) {
      this.actions$.pipe(switchMap(() => this.api.get(id))).subscribe((p) => this.load(p));
    } else {
      this.addStep('ACTION');
    }
  }

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  addStep(type: StepType, step: Step = emptyStep(type)): void {
    const form: StepForm = this.fb.nonNullable.group({
      key: [step.key ?? ''],
      type: [type],
      name: [step.name, [Validators.required, Validators.maxLength(150)]],
      actionRef: [actionRef(step.integrationId, step.action)],
      params: new FormRecord<FormControl<string>>({}),
      maxAttempts: [step.maxAttempts ?? 3, [Validators.min(1), Validators.max(5)]],
      backoffSeconds: [step.backoffSeconds ?? 30, [Validators.min(0), Validators.max(3600)]],
      onFailure: [step.onFailure ?? ('STOP' as OnFailure)],
      channel: [step.channel ?? 'SOC_CHANNEL'],
      message: [step.message ?? '', Validators.maxLength(1000)],
      instructions: [step.instructions ?? '', Validators.maxLength(1000)]
    });
    this.rebuildParams(form, step.params ?? {});
    form.controls.actionRef.valueChanges.subscribe(() => this.rebuildParams(form, {}));
    this.steps.push(form);
  }

  remove(index: number): void {
    this.steps.removeAt(index);
  }

  move(index: number, delta: number): void {
    const target = index + delta;
    if (target < 0 || target >= this.steps.length) {
      return;
    }
    const form = this.steps.at(index);
    this.steps.removeAt(index);
    this.steps.insert(target, form);
  }

  /** The connector action a step form points at. */
  actionOf(form: StepForm): AvailableAction | undefined {
    return this.actions.find((a) => actionRef(a.integrationId, a.action.key) === form.controls.actionRef.value);
  }

  /** Example value for a parameter: an alert variable for addresses, an input otherwise. */
  placeholder(p: { key: string; type: string }): string {
    const open = String.fromCharCode(123, 123);
    const close = String.fromCharCode(125, 125);
    return p.type === 'IP' ? open + 'alert.destinationIp' + close : open + 'input.' + p.key + close;
  }

  save(): void {
    if (this.form.invalid || this.steps.invalid) {
      this.form.markAllAsTouched();
      this.steps.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    const request: PlaybookRequest = {
      name: v.name.trim(), description: v.description.trim() || null, triggerType: v.triggerType,
      conditions: {
        minSeverity: v.minSeverity || null,
        sources: v.sources.split(',').map((s) => s.trim()).filter((s) => s),
        titleContains: v.titleContains.trim() || null
      },
      steps: toSteps(this.steps.controls), maxRunsPerHour: Number(v.maxRunsPerHour)
    };
    const request$ = this.existing ? this.api.update(this.existing, request) : this.api.create(request);
    this.runner.run(request$, (saved) => this.router.navigate(['/playbooks/playbooks', saved.summary.id]));
  }

  private load(p: PlaybookDetail): void {
    this.existing = p;
    this.form.reset({
      name: p.summary.name, description: p.description ?? '', triggerType: p.summary.triggerType,
      minSeverity: p.conditions?.minSeverity ?? '', sources: (p.conditions?.sources ?? []).join(', '),
      titleContains: p.conditions?.titleContains ?? '', maxRunsPerHour: p.maxRunsPerHour
    });
    this.steps.clear();
    p.steps.forEach((s) => this.addStep(s.step.type, s.step));
    this.cdr.markForCheck();
  }

  private rebuildParams(form: StepForm, values: Record<string, string>): void {
    const params = form.controls.params;
    Object.keys(params.controls).forEach((k) => params.removeControl(k));
    const action = this.actionOf(form);
    for (const p of action?.action.params ?? []) {
      params.addControl(p.key, new FormControl(values[p.key] ?? '', {
        nonNullable: true, validators: p.required ? [Validators.required, Validators.maxLength(500)] : [Validators.maxLength(500)]
      }));
    }
  }
}

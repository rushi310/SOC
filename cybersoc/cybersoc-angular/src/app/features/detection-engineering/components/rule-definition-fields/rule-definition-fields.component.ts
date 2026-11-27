import { ChangeDetectionStrategy, Component, Input } from '@angular/core';
import { FormBuilder, FormControl, FormGroup, Validators } from '@angular/forms';
import { Observable, catchError, map, of } from 'rxjs';

import { TelemetryApiService } from '../../../../shared/telemetry/telemetry-api.service';
import { SEVERITY_LEVELS, SeverityLevel } from '../../../../shared/telemetry/telemetry.models';
import { Definition, DefinitionRequest } from '../../models/detection.models';

export type DefinitionForm = FormGroup<{
  query: FormControl<string>;
  groupBy: FormControl<string[]>;
  threshold: FormControl<number>;
  windowMinutes: FormControl<number>;
  severity: FormControl<SeverityLevel>;
}>;

/** A definition form, empty or prefilled from a version. */
export function definitionForm(fb: FormBuilder, from?: Definition): DefinitionForm {
  return fb.nonNullable.group({
    query: [from?.query ?? '', [Validators.required, Validators.maxLength(4000)]],
    groupBy: [from?.groupBy ?? ([] as string[]), Validators.maxLength(3)],
    threshold: [from?.threshold ?? 1, [Validators.required, Validators.min(1), Validators.max(10_000)]],
    windowMinutes: [from?.windowMinutes ?? 15, [Validators.required, Validators.min(1), Validators.max(1440)]],
    severity: [from?.severity ?? ('HIGH' as SeverityLevel), Validators.required]
  });
}

export function definitionRequest(form: DefinitionForm): DefinitionRequest {
  const v = form.getRawValue();
  return {
    query: v.query.trim(), groupBy: v.groupBy, threshold: Number(v.threshold), windowMinutes: Number(v.windowMinutes),
    severity: v.severity
  };
}

/**
 * The fields of a rule definition: filter query (validated as you type, no `| count by`), grouping, threshold,
 * window and severity. "N matching events of one group within W minutes raise one alert."
 */
@Component({
  selector: 'app-rule-definition-fields',
  template: `
    <ng-container [formGroup]="form">
      <app-query-editor [control]="form.controls.query" [allowAggregation]="false" label="Filter query"
                        placeholder="event.type = process and process.name = powershell.exe"></app-query-editor>
      <div class="definition-grid">
        <mat-form-field appearance="outline">
          <mat-label>Group by (up to 3)</mat-label>
          <mat-select formControlName="groupBy" multiple>
            <mat-option *ngFor="let f of fieldNames$ | async" [value]="f"
                        [disabled]="form.controls.groupBy.value.length >= 3 && !form.controls.groupBy.value.includes(f)">{{ f }}</mat-option>
          </mat-select>
          <mat-hint>One alert per group, e.g. per host</mat-hint>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Threshold (events)</mat-label>
          <input matInput type="number" formControlName="threshold" min="1" max="10000">
          <mat-error>1 to 10 000</mat-error>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Window (minutes)</mat-label>
          <input matInput type="number" formControlName="windowMinutes" min="1" max="1440">
          <mat-error>1 to 1440</mat-error>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Alert severity</mat-label>
          <mat-select formControlName="severity">
            <mat-option *ngFor="let s of severities" [value]="s">{{ s | enumLabel }}</mat-option>
          </mat-select>
        </mat-form-field>
      </div>
      <p class="muted definition-summary">{{ summary() }}</p>
    </ng-container>
  `,
  changeDetection: ChangeDetectionStrategy.Default
})
export class RuleDefinitionFieldsComponent {
  @Input() form!: DefinitionForm;
  readonly severities = SEVERITY_LEVELS;
  readonly fieldNames$: Observable<string[]> = this.telemetry.fields().pipe(
    map((fields) => fields.map((f) => f.name)), catchError(() => of([])));

  constructor(private readonly telemetry: TelemetryApiService) {}

  summary(): string {
    const v = this.form.getRawValue();
    const per = v.groupBy.length ? ` per ${v.groupBy.join(' + ')}` : '';
    return `Raises one ${String(v.severity).toLowerCase()} alert when ${v.threshold} or more matching event(s)${per} `
      + `occur within ${v.windowMinutes} minute(s); repeats for the same group are suppressed for that window.`;
  }
}

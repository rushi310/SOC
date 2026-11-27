import { ChangeDetectionStrategy, Component, Input } from '@angular/core';
import { FormControl } from '@angular/forms';
import { Observable, catchError, map, of } from 'rxjs';

import { TelemetryApiService } from './telemetry-api.service';
import { AttackTactic } from './telemetry.models';

export interface TechniqueOption {
  id: string;
  label: string;
}

/** Every technique once, sorted by id, labelled "T1059.001 · Command and Scripting Interpreter: PowerShell". */
export function techniqueOptions(tactics: AttackTactic[]): TechniqueOption[] {
  const names = new Map<string, string>();
  const parents = new Map<string, string | null>();
  tactics.forEach((tactic) => tactic.techniques.forEach((t) => {
    names.set(t.id, t.name);
    parents.set(t.id, t.parentId);
  }));
  return Array.from(names.keys()).sort().map((id) => {
    const parent = parents.get(id);
    return { id, label: `${id} · ${parent ? names.get(parent) + ': ' : ''}${names.get(id)}` };
  });
}

/** Multi-select of MITRE ATT&CK techniques and sub-techniques. */
@Component({
  selector: 'app-technique-picker',
  template: `
    <mat-form-field appearance="outline" class="technique-field">
      <mat-label>{{ label }}</mat-label>
      <mat-select [formControl]="control" multiple>
        <mat-option *ngFor="let t of options$ | async; trackBy: trackById" [value]="t.id">{{ t.label }}</mat-option>
      </mat-select>
      <mat-hint>MITRE ATT&CK® Enterprise (subset)</mat-hint>
    </mat-form-field>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class TechniquePickerComponent {
  @Input() control!: FormControl<string[]>;
  @Input() label = 'ATT&CK techniques';

  readonly options$: Observable<TechniqueOption[]> = this.api.matrix().pipe(map(techniqueOptions), catchError(() => of([])));

  constructor(private readonly api: TelemetryApiService) {}

  trackById(_: number, t: TechniqueOption): string {
    return t.id;
  }
}

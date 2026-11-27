import { ChangeDetectionStrategy, Component, Input } from '@angular/core';
import { FormControl, FormRecord, Validators } from '@angular/forms';

import { ConfigField } from '../../models/integration.models';

/**
 * A form for a connector's settings, built from the catalog's field definitions. Secret fields are password inputs
 * that start empty: a stored secret is never sent back to the browser, so "empty" means "keep the current value"
 * when editing (the parent decides).
 */
export function connectorForm(fields: ConfigField[], values: Record<string, string> = {}, editing = false): FormRecord<FormControl<string>> {
  const form = new FormRecord<FormControl<string>>({});
  for (const field of fields) {
    const validators = [Validators.maxLength(field.secret ? 4096 : 500)];
    if (field.required && !(field.secret && editing)) {
      validators.push(Validators.required);
    }
    if (field.type === 'URL') {
      validators.push(Validators.pattern(/^https:\/\/[^\s/]+\.(example|test|invalid)(\/\S*)?$/i));
    }
    if (field.type === 'NUMBER') {
      validators.push(Validators.pattern(/^\d{1,4}$/));
    }
    form.addControl(field.key, new FormControl(field.secret ? '' : values[field.key] ?? field.defaultValue ?? '',
      { nonNullable: true, validators }));
  }
  return form;
}

@Component({
  selector: 'app-connector-fields',
  template: `
    <div class="definition-grid" [formGroup]="form">
      <mat-form-field appearance="outline" *ngFor="let f of fields; trackBy: trackByKey" [class.wide]="f.type === 'URL'">
        <mat-label>{{ f.label }}</mat-label>
        <mat-select *ngIf="f.type === 'SELECT'; else input" [formControlName]="f.key">
          <mat-option *ngFor="let o of f.options" [value]="o">{{ o | enumLabel }}</mat-option>
        </mat-select>
        <ng-template #input>
          <input matInput [formControlName]="f.key" [name]="f.key" [type]="f.secret ? 'password' : 'text'" autocomplete="off"
                 [attr.inputmode]="f.type === 'NUMBER' ? 'numeric' : null"
                 [placeholder]="f.secret && secretsSet.includes(f.key) ? 'Stored (leave empty to keep)' : ''">
        </ng-template>
        <mat-hint>{{ f.secret && secretsSet.includes(f.key) ? 'A value is stored' : f.help }}</mat-hint>
        <mat-error>{{ f.type === 'URL' ? 'Use https on a .example, .test or .invalid host.' : f.type === 'NUMBER' ? '0 to 5000' : 'Required.' }}</mat-error>
      </mat-form-field>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.Default
})
export class ConnectorFieldsComponent {
  @Input() form!: FormRecord<FormControl<string>>;
  @Input() fields: ConfigField[] = [];
  @Input() secretsSet: string[] = [];

  trackByKey(_: number, f: ConfigField): string {
    return f.key;
  }
}

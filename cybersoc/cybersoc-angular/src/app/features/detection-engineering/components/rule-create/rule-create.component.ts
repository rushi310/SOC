import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';

import { ActionRunner } from '../../../../shared/utils/action-runner';
import { DetectionApiService } from '../../services/detection-api.service';
import { definitionForm, definitionRequest } from '../rule-definition-fields/rule-definition-fields.component';

/** New DRAFT rule (version 1). It still needs test cases, a passing test run and a deployment. */
@Component({
  selector: 'app-rule-create',
  template: `
    <section class="cs-page narrow-wide">
      <a mat-button routerLink=".." class="back"><mat-icon>arrow_back</mat-icon> Detection rules</a>
      <header class="cs-page-header">
        <div>
          <h1>New detection rule</h1>
          <p>The rule starts as a draft. Add test cases and run a test before it can be deployed.</p>
        </div>
      </header>
      <form class="cs-card cs-form" [formGroup]="form" (ngSubmit)="submit()">
        <mat-form-field appearance="outline">
          <mat-label>Name</mat-label>
          <input matInput formControlName="name" maxlength="150" required>
          <mat-error>A unique name is required.</mat-error>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Description</mat-label>
          <textarea matInput formControlName="description" rows="2" placeholder="What it detects and why it matters"></textarea>
        </mat-form-field>
        <app-rule-definition-fields [form]="definition"></app-rule-definition-fields>
        <app-technique-picker [control]="form.controls.techniqueIds"></app-technique-picker>
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
        <div class="cs-actions">
          <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Create draft</button>
          <a mat-button routerLink="..">Cancel</a>
        </div>
      </form>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RuleCreateComponent implements OnDestroy {
  readonly definition = definitionForm(this.fb);
  readonly form = this.fb.nonNullable.group({
    name: ['', [Validators.required, Validators.maxLength(150)]],
    description: ['', Validators.maxLength(10_000)],
    techniqueIds: [[] as string[]]
  });
  readonly runner = new ActionRunner(this.cdr);

  constructor(
    private readonly api: DetectionApiService,
    private readonly router: Router,
    private readonly route: ActivatedRoute,
    private readonly fb: FormBuilder,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  submit(): void {
    if (this.form.invalid || this.definition.invalid) {
      this.form.markAllAsTouched();
      this.definition.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(this.api.create({
      name: v.name.trim(), description: v.description.trim() || null, definition: definitionRequest(this.definition),
      techniqueIds: v.techniqueIds
    }), (rule) => this.router.navigate(['..', rule.id], { relativeTo: this.route }));
  }
}

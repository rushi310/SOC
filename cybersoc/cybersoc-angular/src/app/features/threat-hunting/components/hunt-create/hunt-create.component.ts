import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';

import { ActionRunner } from '../../../../shared/utils/action-runner';
import { HuntingApiService } from '../../services/hunting-api.service';

/** Save a hunt: a hypothesis, the query that tests it and its ATT&CK mapping. `?query=` prefills the query. */
@Component({
  selector: 'app-hunt-create',
  template: `
    <section class="cs-page narrow-wide">
      <a mat-button routerLink="/threat-hunting/hunts" class="back"><mat-icon>arrow_back</mat-icon> Hunts</a>
      <header class="cs-page-header">
        <div>
          <h1>New hunt</h1>
          <p>Write down what you expect to find and the query that would show it. You can run it right after saving.</p>
        </div>
      </header>
      <form class="cs-card cs-form" [formGroup]="form" (ngSubmit)="submit()">
        <mat-form-field appearance="outline">
          <mat-label>Title</mat-label>
          <input matInput formControlName="title" maxlength="200" required>
          <mat-error>A title is required.</mat-error>
        </mat-form-field>
        <mat-form-field appearance="outline">
          <mat-label>Hypothesis</mat-label>
          <textarea matInput formControlName="hypothesis" rows="3"
                    placeholder="If an attacker did X, we would see Y in the telemetry"></textarea>
        </mat-form-field>
        <app-query-editor [control]="form.controls.query"></app-query-editor>
        <app-technique-picker [control]="form.controls.techniqueIds"></app-technique-picker>
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
        <div class="cs-actions">
          <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Save hunt</button>
          <a mat-button routerLink="/threat-hunting/hunts">Cancel</a>
        </div>
      </form>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class HuntCreateComponent implements OnDestroy {
  readonly form = this.fb.nonNullable.group({
    title: ['', [Validators.required, Validators.maxLength(200)]],
    hypothesis: ['', Validators.maxLength(10_000)],
    query: [this.route.snapshot.queryParamMap.get('query') ?? '', [Validators.required, Validators.maxLength(4000)]],
    techniqueIds: [[] as string[]]
  });
  readonly runner = new ActionRunner(this.cdr);

  constructor(
    private readonly api: HuntingApiService,
    private readonly router: Router,
    private readonly route: ActivatedRoute,
    private readonly fb: FormBuilder,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  submit(): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(this.api.create({
      title: v.title.trim(), hypothesis: v.hypothesis.trim() || null, query: v.query.trim(), techniqueIds: v.techniqueIds
    }), (hunt) => this.router.navigate(['/threat-hunting/hunts', hunt.id]));
  }
}

import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { Observable, catchError, of } from 'rxjs';

import { Assignee, AssigneeDirectoryService } from '../../../../core/services/assignee-directory.service';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { PRIORITIES, Priority } from '../../models/investigation.models';
import { InvestigationsApiService } from '../../services/investigations-api.service';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function ids(raw: string | null): string[] {
  return (raw ?? '').split(',').filter((id) => UUID.test(id)).slice(0, 100);
}

/**
 * Opens an investigation. Records to start from can arrive as `?alerts=id,id` and `?incidents=id`; the API links
 * them in the same transaction as it creates the investigation (and does not change them).
 */
@Component({
  selector: 'app-investigation-create',
  template: `
    <section class="cs-page">
      <header class="cs-page-header">
        <div>
          <h1>New investigation</h1>
          <p *ngIf="alertIds.length || incidentIds.length">
            {{ alertIds.length }} alert(s) and {{ incidentIds.length }} incident(s) will be linked.</p>
          <p *ngIf="!alertIds.length && !incidentIds.length">State the question you want answered; link alerts,
            incidents and observables from the workspace.</p>
        </div>
      </header>

      <div class="cs-card narrow">
        <form class="cs-form" [formGroup]="form" (ngSubmit)="submit()" novalidate>
          <mat-form-field appearance="outline">
            <mat-label>Title</mat-label>
            <input matInput formControlName="title" maxlength="200" required>
            <mat-error>A title is required.</mat-error>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Hypothesis</mat-label>
            <textarea matInput formControlName="hypothesis" rows="3"
                      placeholder="What do you suspect, and what would confirm or refute it?"></textarea>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Priority</mat-label>
            <mat-select formControlName="priority" required>
              <mat-option *ngFor="let p of priorities" [value]="p">{{ p | enumLabel }}</mat-option>
            </mat-select>
            <mat-error>Choose a priority.</mat-error>
          </mat-form-field>
          <mat-form-field appearance="outline">
            <mat-label>Owner</mat-label>
            <mat-select formControlName="ownerId">
              <mat-option value="">No owner yet</mat-option>
              <mat-option *ngFor="let user of assignees$ | async" [value]="user.id">{{ user.displayName }}</mat-option>
            </mat-select>
          </mat-form-field>

          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
          <div class="cs-actions">
            <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Open investigation</button>
            <a mat-button routerLink="..">Cancel</a>
          </div>
        </form>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class InvestigationCreateComponent implements OnDestroy {
  readonly priorities = PRIORITIES;
  readonly alertIds = ids(this.route.snapshot.queryParamMap.get('alerts'));
  readonly incidentIds = ids(this.route.snapshot.queryParamMap.get('incidents'));

  readonly form = this.fb.nonNullable.group({
    title: ['', [Validators.required, Validators.maxLength(200)]],
    hypothesis: ['', Validators.maxLength(10_000)],
    priority: ['' as Priority | '', Validators.required],
    ownerId: ''
  });

  readonly assignees$: Observable<Assignee[]> = this.directory.assignees('INVESTIGATIONS').pipe(catchError(() => of([])));
  readonly runner = new ActionRunner(this.cdr);

  constructor(
    private readonly api: InvestigationsApiService,
    private readonly directory: AssigneeDirectoryService,
    private readonly route: ActivatedRoute,
    private readonly router: Router,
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
    const value = this.form.getRawValue();
    this.runner.run(
      this.api.create({
        title: value.title.trim(),
        hypothesis: value.hypothesis.trim() || null,
        priority: value.priority as Priority,
        ownerId: value.ownerId || null,
        alertIds: this.alertIds,
        incidentIds: this.incidentIds
      }),
      (investigation) => this.router.navigate(['/investigations', investigation.id])
    );
  }
}

import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { Observable, catchError, of } from 'rxjs';

import { Assignee, AssigneeDirectoryService } from '../../../../core/services/assignee-directory.service';
import { ActionRunner } from '../../../../shared/utils/action-runner';
import { CATEGORIES, Category, SEVERITIES, Severity } from '../../models/incident.models';
import { IncidentsApiService } from '../../services/incidents-api.service';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Opens an incident. Alerts selected in the alert queue arrive as `?alerts=id,id` and are linked (and
 * escalated) by the API in the same transaction as the incident is created.
 */
@Component({
  selector: 'app-incident-create',
  templateUrl: './incident-create.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IncidentCreateComponent implements OnDestroy {
  readonly severities = SEVERITIES;
  readonly categories = CATEGORIES.filter((c) => c !== 'UNCLASSIFIED');
  readonly alertIds: string[] = (this.route.snapshot.queryParamMap.get('alerts') ?? '')
    .split(',')
    .filter((id) => UUID.test(id))
    .slice(0, 100);

  readonly form = this.fb.nonNullable.group({
    title: ['', [Validators.required, Validators.maxLength(200)]],
    description: ['', Validators.maxLength(10_000)],
    severity: ['' as Severity | '', Validators.required],
    category: ['' as Category | '', Validators.required],
    assigneeId: ''
  });

  readonly assignees$: Observable<Assignee[]> = this.directory.assignees('INCIDENTS').pipe(catchError(() => of([])));
  readonly runner = new ActionRunner(this.cdr);

  constructor(
    private readonly api: IncidentsApiService,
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
        description: value.description.trim(),
        severity: value.severity as Severity,
        category: value.category as Category,
        assigneeId: value.assigneeId || null,
        alertIds: this.alertIds
      }),
      (incident) => this.router.navigate(['/incidents', incident.id])
    );
  }
}

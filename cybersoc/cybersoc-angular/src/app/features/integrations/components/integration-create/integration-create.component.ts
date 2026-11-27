import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormControl, FormRecord, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { Observable, catchError, of } from 'rxjs';

import { ActionRunner } from '../../../../shared/utils/action-runner';
import { CatalogEntry, categoryIcon, splitValues } from '../../models/integration.models';
import { IntegrationsApiService } from '../../services/integrations-api.service';
import { connectorForm } from '../connector-fields/connector-fields.component';

/** Choose a connector type from the catalog, then fill in its settings. The connection is tested on save. */
@Component({
  selector: 'app-integration-create',
  template: `
    <section class="cs-page narrow-wide">
      <a mat-button routerLink="/integrations" class="back"><mat-icon>arrow_back</mat-icon> Integrations</a>
      <header class="cs-page-header">
        <div>
          <h1>Add integration</h1>
          <p>Only SIMULATED connectors are available. They accept reserved test hosts only and never contact a real system.</p>
        </div>
      </header>

      <div class="catalog-grid" *ngIf="!selected">
        <ng-container *ngIf="catalog$ | async as catalog">
          <button type="button" class="cs-card catalog-card" *ngFor="let c of catalog" (click)="choose(c)">
            <mat-icon>{{ icon(c.category) }}</mat-icon>
            <strong>{{ c.displayName }}</strong>
            <small>{{ c.description }}</small>
            <span class="muted small">{{ c.actions.length }} action(s){{ c.ingests ? ' · ingests events' : '' }}</span>
          </button>
        </ng-container>
      </div>

      <form class="cs-card cs-form" *ngIf="selected as c" [formGroup]="settings" (ngSubmit)="submit(c)">
        <h3><mat-icon>{{ icon(c.category) }}</mat-icon> {{ c.displayName }}
          <button mat-button type="button" (click)="selected = null">Change type</button></h3>
        <mat-form-field appearance="outline">
          <mat-label>Name</mat-label>
          <input matInput [formControl]="name" maxlength="100" required>
          <mat-error>A unique name is required.</mat-error>
        </mat-form-field>
        <app-connector-fields [form]="settings" [fields]="c.fields"></app-connector-fields>
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
        <div class="cs-actions">
          <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Save and test</button>
          <a mat-button routerLink="/integrations">Cancel</a>
        </div>
      </form>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IntegrationCreateComponent implements OnDestroy {
  readonly icon = categoryIcon;
  readonly catalog$: Observable<CatalogEntry[]> = this.api.catalog().pipe(catchError(() => of([])));
  readonly name = new FormControl('', { nonNullable: true, validators: [Validators.required, Validators.maxLength(100)] });
  settings: FormRecord<FormControl<string>> = new FormRecord<FormControl<string>>({});
  selected: CatalogEntry | null = null;
  readonly runner = new ActionRunner(this.cdr);

  constructor(private readonly api: IntegrationsApiService, private readonly router: Router, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  choose(entry: CatalogEntry): void {
    this.selected = entry;
    this.settings = connectorForm(entry.fields);
    this.name.setValue(entry.displayName.replace(' (simulated)', ''));
  }

  submit(entry: CatalogEntry): void {
    if (this.name.invalid || this.settings.invalid) {
      this.name.markAsTouched();
      this.settings.markAllAsTouched();
      return;
    }
    const { config, secrets } = splitValues(entry.fields, this.settings.getRawValue(), false);
    this.runner.run(this.api.create(entry.type, this.name.value.trim(), config, secrets),
      (created) => this.router.navigate(['/integrations', created.summary.id]));
  }
}

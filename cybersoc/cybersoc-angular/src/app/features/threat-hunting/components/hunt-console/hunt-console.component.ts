import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Router } from '@angular/router';

import { TelemetryApiService } from '../../../../shared/telemetry/telemetry-api.service';
import { QueryResult, TIME_RANGES, rangeStart } from '../../../../shared/telemetry/telemetry.models';
import { ActionRunner } from '../../../../shared/utils/action-runner';

/**
 * Ad-hoc query console over the (synthetic) telemetry. Every search is audited. A query worth keeping becomes a
 * saved hunt with one click.
 */
@Component({
  selector: 'app-hunt-console',
  template: `
    <section class="cs-page">
      <header class="cs-page-header">
        <div>
          <h1>Query console</h1>
          <p>Explore telemetry before saving a hunt. Searches are audited; results are capped at 200 rows.</p>
        </div>
      </header>
      <form class="cs-card cs-form" [formGroup]="form" (ngSubmit)="search()">
        <app-query-editor [control]="form.controls.query"
                          placeholder="event.type = authentication and auth.outcome = failure | count by source.ip"></app-query-editor>
        <div class="cs-actions">
          <mat-form-field appearance="outline" class="range-field">
            <mat-label>Time range</mat-label>
            <mat-select formControlName="hours">
              <mat-option *ngFor="let r of ranges" [value]="r.hours">{{ r.label }}</mat-option>
            </mat-select>
          </mat-form-field>
          <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy"><mat-icon>play_arrow</mat-icon> Run</button>
          <button mat-stroked-button type="button" [disabled]="!form.controls.query.value.trim()" (click)="saveAsHunt()">
            <mat-icon>bookmark_add</mat-icon> Save as hunt</button>
        </div>
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
      </form>

      <div class="cs-card results-card" *ngIf="result as r">
        <div class="cs-card-header">
          <div><h3>{{ r.matchCount }} matching event(s){{ r.aggregated ? ' in ' + r.groups.length + ' group(s)' : '' }}</h3>
            <p>{{ r.from | date: 'dd MMM, HH:mm' }} – {{ r.to | date: 'dd MMM, HH:mm' }} · {{ r.durationMs }} ms
              {{ r.truncated ? '· showing the first ' + (r.aggregated ? r.groups.length : r.events.length) : '' }}</p></div>
        </div>
        <app-telemetry-results [aggregated]="r.aggregated" [events]="r.events" [groups]="r.groups" [groupBy]="r.groupBy"></app-telemetry-results>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class HuntConsoleComponent implements OnDestroy {
  readonly ranges = TIME_RANGES;
  readonly form = this.fb.nonNullable.group({
    query: ['', [Validators.required, Validators.maxLength(4000)]],
    hours: 24 * 7
  });
  readonly runner = new ActionRunner(this.cdr);
  result: QueryResult | null = null;

  constructor(
    private readonly telemetry: TelemetryApiService,
    private readonly router: Router,
    private readonly fb: FormBuilder,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  search(): void {
    const v = this.form.getRawValue();
    if (!v.query.trim()) {
      this.form.markAllAsTouched();
      return;
    }
    this.runner.run(this.telemetry.search(v.query.trim(), rangeStart(v.hours), undefined, 200), (result) => (this.result = result));
  }

  saveAsHunt(): void {
    this.router.navigate(['/threat-hunting/hunts/new'], { queryParams: { query: this.form.getRawValue().query.trim() } });
  }
}

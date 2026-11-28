import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy, OnInit } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { BehaviorSubject, Observable, map, switchMap } from 'rxjs';

import { Permission } from '../../../core/auth/auth.models';
import { ActionRunner } from '../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../shared/utils/load-state';
import {
  ReportDetail,
  ReportRequest,
  ReportSummary,
  ReportType,
  ReportTypeView,
  RunDetail,
  SCHEDULES,
  SEVERITIES,
  Schedule,
  Severity,
  WEEKDAYS,
  describeSchedule
} from '../models/report.models';
import { ReportsApiService, saveBlob } from '../services/reports-api.service';

/** Sub-navigation of the Reports section. */
@Component({
  selector: 'app-reports-shell',
  template: `
    <nav class="cs-subnav" aria-label="Report sections">
      <a routerLink="reports" routerLinkActive="active">Reports</a>
      <a routerLink="dashboards" routerLinkActive="active">Dashboards</a>
    </nav>
    <router-outlet></router-outlet>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ReportsShellComponent {}

/** Shared reports and the caller's own (only types whose data the caller may read). */
@Component({
  selector: 'app-report-list',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <header class="cs-page-header">
        <div><h1>Reports</h1><p>Generate snapshots on demand or on a schedule, and export them as CSV or JSON.</p></div>
        <div class="cs-actions">
          <a mat-flat-button color="primary" routerLink="new" *appHasPermission="permission.ReportsManage"><mat-icon>add</mat-icon> New report</a>
          <button mat-icon-button type="button" aria-label="Refresh reports" (click)="reload()"><mat-icon>refresh</mat-icon></button>
        </div>
      </header>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading reports..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
      <div class="cs-card cs-table-card" *ngIf="state.status === 'ready'">
        <app-state-message *ngIf="!state.data.length" type="empty" message="No reports yet."></app-state-message>
        <div class="cs-table-scroll" *ngIf="state.data.length">
          <table class="cs-simple-table">
            <tr><th>Report</th><th>Name</th><th>Type</th><th>Schedule</th><th>Last run</th><th>Owner</th></tr>
            <tr *ngFor="let r of state.data">
              <td><a class="mono" [routerLink]="[r.id]">{{ r.reference }}</a></td>
              <td><a [routerLink]="[r.id]">{{ r.name }}</a> <span class="cs-badge neutral" *ngIf="!r.shared">Private</span></td>
              <td>{{ r.typeLabel }}</td>
              <td>{{ r.schedule === 'NONE' ? 'On demand' : (r.schedule | enumLabel) }}
                <small class="muted-inline" *ngIf="r.nextRunAt"> next {{ r.nextRunAt | date: 'dd MMM, HH:mm' }}</small></td>
              <td>{{ r.lastRunAt ? (r.lastRunAt | date: 'dd MMM, HH:mm') : '—' }}
                <span *ngIf="r.lastRunStatus" class="run-status" [attr.data-status]="r.lastRunStatus">{{ r.lastRunStatus | enumLabel }}</span></td>
              <td>{{ r.ownerName }}</td>
            </tr>
          </table>
        </div>
      </div>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ReportListComponent {
  readonly permission = Permission;
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<ReportSummary[]>> = this.refresh$.pipe(switchMap((_, n) => reloadState(this.api.list(), n > 0)));

  constructor(private readonly api: ReportsApiService) {}

  reload(): void {
    this.refresh$.next();
  }
}

/** Create or edit a report definition: type (only those whose data you may read), period, filters, schedule, sharing. */
@Component({
  selector: 'app-report-editor',
  template: `
    <section class="cs-page narrow-wide">
      <a mat-button [routerLink]="report ? ['/reports/reports', report.summary.id] : ['/reports/reports']" class="back">
        <mat-icon>arrow_back</mat-icon> {{ report ? report.summary.name : 'Reports' }}</a>
      <header class="cs-page-header"><div><h1>{{ report ? 'Edit ' + report.summary.reference : 'New report' }}</h1></div></header>
      <form class="cs-card cs-form" [formGroup]="form" (ngSubmit)="save()">
        <div class="definition-grid">
          <mat-form-field appearance="outline" class="wide"><mat-label>Name</mat-label>
            <input matInput formControlName="name" maxlength="150" required><mat-error>A name is required.</mat-error></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Report type</mat-label>
            <mat-select formControlName="reportType">
              <mat-option *ngFor="let t of types" [value]="t.type" [disabled]="!t.available">{{ t.label }}{{ t.available ? '' : ' (no access)' }}</mat-option>
            </mat-select><mat-hint>{{ typeHint() }}</mat-hint></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Period (days)</mat-label>
            <input matInput type="number" formControlName="periodDays" min="1" max="365"></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Rows (max)</mat-label>
            <input matInput type="number" formControlName="limit" min="1" max="500"></mat-form-field>
          <mat-form-field appearance="outline" *ngIf="severityFilter()"><mat-label>Severities</mat-label>
            <mat-select formControlName="severities" multiple><mat-option *ngFor="let s of severities" [value]="s">{{ s | enumLabel }}</mat-option></mat-select>
            <mat-hint>Empty: all severities</mat-hint></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Schedule</mat-label>
            <mat-select formControlName="schedule"><mat-option *ngFor="let s of schedules" [value]="s">{{ s === 'NONE' ? 'On demand only' : (s | enumLabel) }}</mat-option></mat-select></mat-form-field>
          <mat-form-field appearance="outline" *ngIf="form.controls.schedule.value !== 'NONE'"><mat-label>Hour (UTC)</mat-label>
            <input matInput type="number" formControlName="scheduleHour" min="0" max="23"></mat-form-field>
          <mat-form-field appearance="outline" *ngIf="form.controls.schedule.value === 'WEEKLY'"><mat-label>Day of week</mat-label>
            <mat-select formControlName="scheduleDay"><mat-option *ngFor="let d of weekdays; let i = index" [value]="i + 1">{{ d }}</mat-option></mat-select></mat-form-field>
          <mat-form-field appearance="outline" *ngIf="form.controls.schedule.value === 'MONTHLY'"><mat-label>Day of month (1–28)</mat-label>
            <input matInput type="number" formControlName="scheduleDay" min="1" max="28"></mat-form-field>
          <mat-form-field appearance="outline" class="wide"><mat-label>Description</mat-label>
            <textarea matInput formControlName="description" rows="2" maxlength="2000"></textarea></mat-form-field>
        </div>
        <p class="muted small">{{ scheduleText() }}. Scheduled runs use your access at the time they run.</p>
        <mat-checkbox formControlName="shared">Share with everyone in the organisation who can read this report type</mat-checkbox>
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
        <div class="cs-actions"><button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">{{ report ? 'Save changes' : 'Create report' }}</button></div>
      </form>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ReportEditorComponent implements OnInit, OnDestroy {
  readonly schedules = SCHEDULES;
  readonly severities = SEVERITIES;
  readonly weekdays = WEEKDAYS;
  readonly runner = new ActionRunner(this.cdr);
  types: ReportTypeView[] = [];
  report: ReportDetail | null = null;
  readonly form = this.fb.nonNullable.group({
    name: ['', [Validators.required, Validators.maxLength(150)]],
    reportType: 'ALERT_SUMMARY' as ReportType,
    periodDays: [30, [Validators.min(1), Validators.max(365)]],
    limit: [50, [Validators.min(1), Validators.max(500)]],
    severities: [[] as Severity[]],
    schedule: 'NONE' as Schedule,
    scheduleHour: [6, [Validators.min(0), Validators.max(23)]],
    scheduleDay: null as number | null,
    description: '',
    shared: true
  });

  constructor(private readonly api: ReportsApiService, private readonly route: ActivatedRoute, private readonly router: Router,
              private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.runner.run(this.api.types(), (types) => {
      this.types = types;
      const first = types.find((t) => t.available);
      if (first && !this.report) {
        this.form.patchValue({ reportType: first.type });
      }
    });
    const id = this.route.snapshot.paramMap.get('id');
    if (id) {
      this.api.get(id).subscribe((r) => {
        this.report = r;
        this.form.setValue({ name: r.summary.name, reportType: r.summary.reportType, periodDays: r.parameters.periodDays,
          limit: r.parameters.limit, severities: r.parameters.severities, schedule: r.summary.schedule,
          scheduleHour: r.scheduleHour, scheduleDay: r.scheduleDay, description: r.description ?? '', shared: r.summary.shared });
        this.cdr.markForCheck();
      });
    }
  }

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  severityFilter(): boolean {
    return this.types.find((t) => t.type === this.form.controls.reportType.value)?.severityFilter ?? false;
  }

  typeHint(): string {
    return this.types.find((t) => t.type === this.form.controls.reportType.value)?.description ?? '';
  }

  scheduleText(): string {
    const v = this.form.getRawValue();
    return describeSchedule(v.schedule, Number(v.scheduleHour), v.scheduleDay === null ? null : Number(v.scheduleDay));
  }

  request(): ReportRequest {
    const v = this.form.getRawValue();
    return {
      name: v.name.trim(), description: v.description.trim() || null, reportType: v.reportType,
      parameters: { periodDays: Number(v.periodDays), limit: Number(v.limit), severities: this.severityFilter() ? v.severities : [] },
      schedule: v.schedule, scheduleHour: Number(v.scheduleHour),
      scheduleDay: v.schedule === 'WEEKLY' || v.schedule === 'MONTHLY' ? Number(v.scheduleDay ?? 1) : null, shared: v.shared
    };
  }

  save(): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const request = this.report ? this.api.update(this.report, this.request()) : this.api.create(this.request());
    this.runner.run(request, (saved) => this.router.navigate(['/reports/reports', saved.summary.id]));
  }
}

/** One report: definition, generate now, history of runs. */
@Component({
  selector: 'app-report-detail',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <a mat-button routerLink="/reports/reports" class="back"><mat-icon>arrow_back</mat-icon> Reports</a>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading report..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data as r">
          <header class="cs-page-header">
            <div><p class="mono">{{ r.summary.reference }}</p><h1>{{ r.summary.name }}</h1>
              <div class="cs-actions"><span class="cs-badge neutral">{{ r.summary.typeLabel }}</span>
                <span class="cs-badge neutral">{{ r.summary.shared ? 'Shared' : 'Private' }}</span></div></div>
            <div class="cs-actions lifecycle">
              <button mat-flat-button color="primary" type="button" [disabled]="runner.busy" (click)="generate(r)"><mat-icon>play_arrow</mat-icon> Generate now</button>
              <a mat-stroked-button *ngIf="r.canManage" [routerLink]="['edit']"><mat-icon>edit</mat-icon> Edit</a>
              <button mat-stroked-button type="button" *ngIf="r.canManage" [disabled]="runner.busy" (click)="remove(r)">Delete</button>
            </div>
          </header>
          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
          <div class="cs-grid">
            <div class="cs-card cs-table-card">
              <app-state-message *ngIf="!r.runs.length" type="empty" message="Not generated yet."></app-state-message>
              <div class="cs-table-scroll" *ngIf="r.runs.length">
                <table class="cs-simple-table">
                  <tr><th>Run</th><th>Status</th><th>Trigger</th><th>Period</th><th class="num">Rows</th><th>Generated</th></tr>
                  <tr *ngFor="let run of r.runs">
                    <td><a class="mono" [routerLink]="['/reports/runs', run.id]">{{ run.reference }}</a></td>
                    <td><span class="run-status" [attr.data-status]="run.status">{{ run.status | enumLabel }}</span>
                      <small class="muted-inline" *ngIf="run.error"> {{ run.error }}</small></td>
                    <td>{{ run.trigger | enumLabel }}</td>
                    <td>{{ run.periodFrom | date: 'dd MMM' }} – {{ run.periodTo | date: 'dd MMM, HH:mm' }}</td>
                    <td class="num">{{ run.rowCount }}</td>
                    <td>{{ run.generatedAt | date: 'dd MMM, HH:mm' }} · {{ run.generatedByName || 'schedule' }}</td>
                  </tr>
                </table>
              </div>
            </div>
            <aside class="cs-card">
              <dl class="cs-facts">
                <dt>Period</dt><dd>Last {{ r.parameters.periodDays }} day(s)</dd>
                <dt>Severities</dt><dd>{{ r.parameters.severities.length ? r.parameters.severities.join(', ') : 'All' }}</dd>
                <dt>Rows</dt><dd>Up to {{ r.parameters.limit }}</dd>
                <dt>Schedule</dt><dd>{{ scheduleText(r) }}</dd>
                <dt>Next run</dt><dd>{{ r.summary.nextRunAt ? (r.summary.nextRunAt | date: 'dd MMM yyyy, HH:mm') : '—' }}</dd>
                <dt>Owner</dt><dd>{{ r.summary.ownerName }}</dd>
              </dl>
              <p class="text" *ngIf="r.description">{{ r.description }}</p>
            </aside>
          </div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ReportDetailComponent implements OnDestroy {
  readonly runner = new ActionRunner(this.cdr);
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<ReportDetail>> = this.route.paramMap.pipe(map((p) => p.get('id') ?? ''),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(this.api.get(id), n > 0)))));

  constructor(private readonly api: ReportsApiService, private readonly route: ActivatedRoute, private readonly router: Router,
              private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  reload(): void {
    this.refresh$.next();
  }

  scheduleText(r: ReportDetail): string {
    return describeSchedule(r.summary.schedule, r.scheduleHour, r.scheduleDay);
  }

  generate(r: ReportDetail): void {
    this.runner.run(this.api.generate(r.summary.id), (run) => this.router.navigate(['/reports/runs', run.summary.id]));
  }

  remove(r: ReportDetail): void {
    this.runner.run(this.api.delete(r), () => this.router.navigate(['/reports/reports']));
  }
}

/** A stored run: the snapshot exactly as generated, with CSV and JSON export. */
@Component({
  selector: 'app-run-viewer',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading report run..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <ng-container *ngIf="state.data as run">
          <a mat-button [routerLink]="['/reports/reports', run.summary.reportId]" class="back"><mat-icon>arrow_back</mat-icon> {{ run.summary.reportName }}</a>
          <header class="cs-page-header">
            <div><p class="mono">{{ run.summary.reference }}</p><h1>{{ run.result?.title || run.summary.reportName }}</h1>
              <p>Generated {{ run.summary.generatedAt | date: 'dd MMM yyyy, HH:mm' }} ({{ run.summary.trigger | enumLabel }}) ·
                {{ run.summary.periodFrom | date: 'dd MMM, HH:mm' }} – {{ run.summary.periodTo | date: 'dd MMM, HH:mm' }}</p></div>
            <div class="cs-actions" *ngIf="run.result">
              <button mat-stroked-button type="button" [disabled]="runner.busy" (click)="download(run, 'csv')"><mat-icon>download</mat-icon> CSV</button>
              <button mat-stroked-button type="button" [disabled]="runner.busy" (click)="download(run, 'json')"><mat-icon>download</mat-icon> JSON</button>
            </div>
          </header>
          <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
          <app-state-message *ngIf="!run.result" type="error" [message]="run.summary.error || 'This run failed.'"></app-state-message>
          <div class="cs-card" *ngIf="run.result"><app-report-result [result]="run.result"></app-report-result></div>
        </ng-container>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class RunViewerComponent implements OnDestroy {
  readonly runner = new ActionRunner(this.cdr);
  readonly state$: Observable<LoadState<RunDetail>> = this.route.paramMap.pipe(map((p) => p.get('id') ?? ''),
    switchMap((id) => reloadState(this.api.run(id), false)));

  constructor(private readonly api: ReportsApiService, private readonly route: ActivatedRoute, private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  download(run: RunDetail, format: 'csv' | 'json'): void {
    this.runner.run(this.api.export(run.summary.id, format), (file) => saveBlob(file.blob, file.filename));
  }
}

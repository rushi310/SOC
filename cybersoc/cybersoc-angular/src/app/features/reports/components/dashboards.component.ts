import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy, OnInit } from '@angular/core';
import { FormArray, FormBuilder, FormControl, FormGroup, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { BehaviorSubject, Observable, combineLatest, map, switchMap } from 'rxjs';

import { Permission } from '../../../core/auth/auth.models';
import { ActionRunner } from '../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../shared/utils/load-state';
import {
  DashboardData,
  DashboardDetail,
  DashboardSummary,
  ReportType,
  ReportTypeView,
  WIDGET_VIEWS,
  Widget,
  WidgetView
} from '../models/report.models';
import { ReportsApiService } from '../services/reports-api.service';

/** Dashboards: shared ones and the caller's own. */
@Component({
  selector: 'app-dashboard-list',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <header class="cs-page-header"><div><h1>Dashboards</h1><p>Custom views built from report widgets, computed live.</p></div>
        <div class="cs-actions"><a mat-flat-button color="primary" routerLink="new" *appHasPermission="permission.ReportsManage">
          <mat-icon>add</mat-icon> New dashboard</a></div></header>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading dashboards..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <app-state-message *ngIf="!state.data.length" type="empty" message="No dashboards yet."></app-state-message>
        <div class="integration-grid">
          <a class="cs-card integration-card" *ngFor="let d of state.data" [routerLink]="[d.id]">
            <h3>{{ d.name }}</h3><p class="muted small">{{ d.description }}</p>
            <small class="muted">{{ d.widgetCount }} widget(s) · {{ d.shared ? 'shared' : 'private' }} · {{ d.ownerName }}</small>
          </a>
        </div>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class DashboardListComponent {
  readonly permission = Permission;
  readonly state$: Observable<LoadState<DashboardSummary[]>> = reloadState(this.api.dashboards(), false);

  constructor(private readonly api: ReportsApiService) {}
}

interface ViewModel {
  dashboard: DashboardDetail;
  data: DashboardData;
}

/** A dashboard with each widget rendered from live data (widgets you may not read say so). */
@Component({
  selector: 'app-dashboard-view',
  template: `
    <section class="cs-page" *ngIf="state$ | async as state">
      <a mat-button routerLink="/reports/dashboards" class="back"><mat-icon>arrow_back</mat-icon> Dashboards</a>
      <app-state-message *ngIf="state.status === 'loading'" type="loading" message="Loading dashboard..."></app-state-message>
      <app-state-message *ngIf="state.status === 'error'" type="error" [message]="state.error.message" (retry)="reload()"></app-state-message>
      <ng-container *ngIf="state.status === 'ready'">
        <header class="cs-page-header">
          <div><h1>{{ state.data.dashboard.summary.name }}</h1><p>{{ state.data.dashboard.summary.description }}
            <span class="muted small">Updated {{ state.data.data.generatedAt | date: 'HH:mm:ss' }}</span></p></div>
          <div class="cs-actions">
            <a mat-stroked-button *ngIf="state.data.dashboard.canManage" [routerLink]="['edit']"><mat-icon>edit</mat-icon> Edit</a>
            <button mat-icon-button type="button" aria-label="Refresh dashboard" (click)="reload()"><mat-icon>refresh</mat-icon></button>
          </div>
        </header>
        <app-state-message *ngIf="!state.data.dashboard.widgets.length" type="empty" message="This dashboard has no widgets."></app-state-message>
        <div class="widget-grid">
          <div class="cs-card" *ngFor="let w of state.data.dashboard.widgets" [class.wide-widget]="w.wide">
            <div class="cs-card-header"><h3>{{ w.title }}</h3><small class="muted">last {{ w.periodDays }} d</small></div>
            <ng-container *ngIf="dataOf(state.data, w) as d">
              <p class="muted" *ngIf="d.denied">You do not have access to this widget's data.</p>
              <app-report-result *ngIf="!d.denied" [result]="d.result" [view]="w.view"></app-report-result>
            </ng-container>
          </div>
        </div>
      </ng-container>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class DashboardViewComponent {
  private readonly refresh$ = new BehaviorSubject<void>(undefined);
  readonly state$: Observable<LoadState<ViewModel>> = this.route.paramMap.pipe(map((p) => p.get('id') ?? ''),
    switchMap((id) => this.refresh$.pipe(switchMap((_, n) => reloadState(
      combineLatest({ dashboard: this.api.dashboard(id), data: this.api.dashboardData(id) }), n > 0)))));

  constructor(private readonly api: ReportsApiService, private readonly route: ActivatedRoute) {}

  reload(): void {
    this.refresh$.next();
  }

  dataOf(vm: ViewModel, w: Widget): DashboardData['widgets'][number] | undefined {
    return vm.data.widgets.find((d) => d.key === w.key);
  }
}

type WidgetForm = FormGroup<{
  key: FormControl<string>;
  title: FormControl<string>;
  reportType: FormControl<ReportType>;
  periodDays: FormControl<number>;
  view: FormControl<WidgetView>;
  wide: FormControl<boolean>;
}>;

/** Build a dashboard: name, sharing and an ordered list of widgets (report type, period, view, width). */
@Component({
  selector: 'app-dashboard-editor',
  template: `
    <section class="cs-page narrow-wide">
      <a mat-button routerLink="/reports/dashboards" class="back"><mat-icon>arrow_back</mat-icon> Dashboards</a>
      <header class="cs-page-header"><div><h1>{{ existing ? 'Edit ' + existing.summary.name : 'New dashboard' }}</h1></div></header>
      <form class="cs-form" [formGroup]="form" (ngSubmit)="save()">
        <div class="cs-card">
          <div class="definition-grid">
            <mat-form-field appearance="outline"><mat-label>Name</mat-label><input matInput formControlName="name" maxlength="120" required></mat-form-field>
            <mat-form-field appearance="outline" class="wide"><mat-label>Description</mat-label><input matInput formControlName="description" maxlength="500"></mat-form-field>
          </div>
          <mat-checkbox formControlName="shared">Share with the organisation</mat-checkbox>
        </div>
        <div class="cs-card step-card" *ngFor="let w of widgets.controls; let i = index" [formGroup]="w">
          <div class="step-head"><span class="step-no">{{ i + 1 }}</span><strong class="grow">{{ w.controls.title.value || 'Widget' }}</strong>
            <button mat-icon-button type="button" [disabled]="i === 0" (click)="move(i, -1)" aria-label="Move up"><mat-icon>arrow_upward</mat-icon></button>
            <button mat-icon-button type="button" (click)="widgets.removeAt(i)" aria-label="Remove widget"><mat-icon>delete</mat-icon></button></div>
          <div class="definition-grid">
            <mat-form-field appearance="outline"><mat-label>Title</mat-label><input matInput formControlName="title" maxlength="100" required></mat-form-field>
            <mat-form-field appearance="outline"><mat-label>Data</mat-label>
              <mat-select formControlName="reportType"><mat-option *ngFor="let t of types" [value]="t.type" [disabled]="!t.available">{{ t.label }}</mat-option></mat-select></mat-form-field>
            <mat-form-field appearance="outline"><mat-label>Period (days)</mat-label><input matInput type="number" formControlName="periodDays" min="1" max="365"></mat-form-field>
            <mat-form-field appearance="outline"><mat-label>Show</mat-label>
              <mat-select formControlName="view"><mat-option *ngFor="let v of views" [value]="v">{{ v === 'CHART' ? 'Bars' : (v | enumLabel) }}</mat-option></mat-select></mat-form-field>
          </div>
          <mat-checkbox formControlName="wide">Full width</mat-checkbox>
        </div>
        <div class="cs-actions add-steps">
          <button mat-stroked-button type="button" [disabled]="widgets.length >= 12" (click)="addWidget()"><mat-icon>add</mat-icon> Add widget</button>
        </div>
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
        <div class="cs-actions">
          <button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Save dashboard</button>
          <button mat-stroked-button type="button" *ngIf="existing" [disabled]="runner.busy" (click)="remove()">Delete</button>
        </div>
      </form>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class DashboardEditorComponent implements OnInit, OnDestroy {
  readonly views = WIDGET_VIEWS;
  readonly runner = new ActionRunner(this.cdr);
  types: ReportTypeView[] = [];
  existing: DashboardDetail | null = null;
  readonly widgets = new FormArray<WidgetForm>([]);
  readonly form = this.fb.nonNullable.group({ name: ['', Validators.required], description: '', shared: true, widgets: this.widgets });

  constructor(private readonly api: ReportsApiService, private readonly route: ActivatedRoute, private readonly router: Router,
              private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.api.types().subscribe((t) => {
      this.types = t;
      this.cdr.markForCheck();
    });
    const id = this.route.snapshot.paramMap.get('id');
    if (id) {
      this.api.dashboard(id).subscribe((d) => {
        this.existing = d;
        this.form.patchValue({ name: d.summary.name, description: d.summary.description ?? '', shared: d.summary.shared });
        d.widgets.forEach((w) => this.addWidget(w));
        this.cdr.markForCheck();
      });
    }
  }

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  addWidget(w?: Widget): void {
    const n = this.widgets.length + 1;
    this.widgets.push(this.fb.nonNullable.group({
      key: w?.key ?? `w${Date.now().toString(36)}${n}`,
      title: [w?.title ?? '', Validators.required],
      reportType: (w?.reportType ?? this.types.find((t) => t.available)?.type ?? 'ALERT_SUMMARY') as ReportType,
      periodDays: w?.periodDays ?? 7,
      view: (w?.view ?? 'METRICS') as WidgetView,
      wide: w?.wide ?? false
    }));
  }

  move(index: number, delta: number): void {
    const control = this.widgets.at(index);
    this.widgets.removeAt(index);
    this.widgets.insert(index + delta, control);
  }

  toWidgets(): Widget[] {
    return this.widgets.getRawValue().map((w) => ({ ...w, title: w.title.trim(), periodDays: Number(w.periodDays), severities: [] }));
  }

  save(): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    this.runner.run(this.api.saveDashboard(this.existing, { name: v.name.trim(), description: v.description.trim() || null,
      shared: v.shared, widgets: this.toWidgets() }), (d) => this.router.navigate(['/reports/dashboards', d.summary.id]));
  }

  remove(): void {
    if (this.existing) {
      this.runner.run(this.api.deleteDashboard(this.existing), () => this.router.navigate(['/reports/dashboards']));
    }
  }
}

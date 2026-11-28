import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { of } from 'rxjs';

import { environment } from '../../../environments/environment';
import { SharedModule } from '../../shared/shared.module';
import { DashboardEditorComponent, DashboardViewComponent } from './components/dashboards.component';
import { ReportResultComponent } from './components/report-result.component';
import { ReportEditorComponent } from './components/reports.component';
import { DashboardDetail, ReportDetail, ReportResult, ReportTypeView, barWidths, describeSchedule } from './models/report.models';
import { ReportsApiService, filenameOf } from './services/reports-api.service';

const MATERIAL = [MatButtonModule, MatCheckboxModule, MatIconModule, MatFormFieldModule, MatInputModule, MatSelectModule];

const RESULT: ReportResult = {
  title: 'Alert summary · last 7 days', from: '2026-11-20T00:00:00Z', to: '2026-11-27T00:00:00Z',
  metrics: [{ label: 'Alerts', value: '42' }], seriesLabel: 'Alerts by severity',
  series: [{ label: 'CRITICAL', value: 4 }, { label: 'Sam Ortiz', value: 2 }], columns: ['Source', 'Alerts'], rows: [['EDR', '30']]
};

const TYPES: ReportTypeView[] = [
  { type: 'ALERT_SUMMARY', label: 'Alert summary', description: 'Alerts', permission: 'alerts.read', severityFilter: true, available: true },
  { type: 'AUDIT_ACTIVITY', label: 'Audit activity', description: 'Audit', permission: 'audit.read', severityFilter: false, available: false }
];

describe('Reports', () => {
  it('describes schedules and scales bars', () => {
    expect(describeSchedule('WEEKLY', 7, 1)).toBe('Every Monday at 07:00 UTC');
    expect(describeSchedule('MONTHLY', 6, 28)).toBe('On day 28 of every month at 06:00 UTC');
    expect(describeSchedule('NONE', 6, null)).toBe('Not scheduled');
    expect(barWidths([5, 10, 0])).toEqual([50, 100, 0]);
    expect(barWidths([0, 0])).toEqual([0, 0]);
    expect(filenameOf('attachment; filename="REP-000001-alert-summary.csv"')).toBe('REP-000001-alert-summary.csv');
    expect(filenameOf(null)).toBeNull();
  });

  it('downloads exports as blobs with the bearer-authenticated client', () => {
    TestBed.configureTestingModule({ imports: [HttpClientTestingModule], providers: [ReportsApiService] });
    const api = TestBed.inject(ReportsApiService);
    const http = TestBed.inject(HttpTestingController);
    let name = '';
    api.export('run-1', 'csv').subscribe((f) => (name = f.filename));
    const request = http.expectOne((r) => r.url === `${environment.apiBaseUrl}/report-runs/run-1/export`);
    expect(request.request.params.get('format')).toBe('csv');
    expect(request.request.responseType).toBe('blob');
    request.flush(new Blob(['a,b']), { headers: { 'Content-Disposition': 'attachment; filename="REP-1.csv"' } });
    expect(name).toBe('REP-1.csv');
    http.verify();
  });

  it('renders one part of a result per widget view and keeps names as they are', async () => {
    await TestBed.configureTestingModule({ declarations: [ReportResultComponent], imports: [SharedModule] }).compileComponents();
    const fixture = TestBed.createComponent(ReportResultComponent);
    fixture.componentRef.setInput('result', RESULT);
    fixture.componentRef.setInput('view', 'CHART');
    fixture.detectChanges();
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('Critical');
    expect(text).toContain('Sam Ortiz');
    expect(text).not.toContain('42');
    fixture.componentRef.setInput('view', null);
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('42');
    expect((fixture.nativeElement as HTMLElement).querySelectorAll('td').length).toBe(2);
  });

  describe('ReportEditorComponent', () => {
    it('offers only types the user may read and builds the request with the schedule', async () => {
      const api = jasmine.createSpyObj<ReportsApiService>('api', ['types', 'create', 'get']);
      api.types.and.returnValue(of(TYPES));
      api.create.and.returnValue(of({ summary: { id: 'r-1' } } as unknown as ReportDetail));
      await TestBed.configureTestingModule({
        declarations: [ReportEditorComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: ReportsApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { snapshot: { paramMap: convertToParamMap({}) } } }]
      }).compileComponents();
      const fixture = TestBed.createComponent(ReportEditorComponent);
      const navigate = spyOn(TestBed.inject(Router), 'navigate').and.resolveTo(true);
      fixture.detectChanges();
      const editor = fixture.componentInstance;
      expect(editor.form.getRawValue().reportType).toBe('ALERT_SUMMARY');
      editor.form.patchValue({ name: ' Weekly ', schedule: 'WEEKLY', scheduleHour: 7, scheduleDay: 1, severities: ['CRITICAL'] });
      expect(editor.scheduleText()).toBe('Every Monday at 07:00 UTC');
      editor.save();
      expect(api.create).toHaveBeenCalledWith(jasmine.objectContaining({ name: 'Weekly', schedule: 'WEEKLY', scheduleDay: 1,
        parameters: { periodDays: 30, limit: 50, severities: ['CRITICAL'] } }));
      expect(navigate).toHaveBeenCalledWith(['/reports/reports', 'r-1']);

      editor.form.patchValue({ schedule: 'DAILY' });
      expect(editor.request().scheduleDay).toBeNull();
    });
  });

  describe('Dashboards', () => {
    it('shows denied widgets without data', async () => {
      const api = jasmine.createSpyObj<ReportsApiService>('api', ['dashboard', 'dashboardData']);
      api.dashboard.and.returnValue(of({ summary: { id: 'd-1', name: 'Overview', description: null, shared: true, ownerId: 'u',
        ownerName: 'P', widgetCount: 2, updatedAt: '' }, version: 1, canManage: false, widgets: [
        { key: 'a', title: 'Alerts', reportType: 'ALERT_SUMMARY', periodDays: 7, severities: [], view: 'METRICS', wide: false },
        { key: 'b', title: 'Audit', reportType: 'AUDIT_ACTIVITY', periodDays: 7, severities: [], view: 'CHART', wide: false }] }));
      api.dashboardData.and.returnValue(of({ id: 'd-1', generatedAt: '2026-11-27T10:00:00Z', widgets: [
        { key: 'a', denied: false, result: RESULT }, { key: 'b', denied: true, result: null }] }));
      await TestBed.configureTestingModule({
        declarations: [DashboardViewComponent, ReportResultComponent],
        imports: [SharedModule, RouterTestingModule, ...MATERIAL],
        providers: [{ provide: ReportsApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: 'd-1' })) } }]
      }).compileComponents();
      const fixture = TestBed.createComponent(DashboardViewComponent);
      fixture.detectChanges();
      const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
      expect(text).toContain('42');
      expect(text).toContain("You do not have access to this widget's data.");
    });

    it('orders, removes and saves widgets', async () => {
      const api = jasmine.createSpyObj<ReportsApiService>('api', ['types', 'dashboard', 'saveDashboard']);
      api.types.and.returnValue(of(TYPES));
      api.saveDashboard.and.returnValue(of({ summary: { id: 'd-9' } } as unknown as DashboardDetail));
      await TestBed.configureTestingModule({
        declarations: [DashboardEditorComponent],
        imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, ...MATERIAL],
        providers: [{ provide: ReportsApiService, useValue: api },
          { provide: ActivatedRoute, useValue: { snapshot: { paramMap: convertToParamMap({}) } } }]
      }).compileComponents();
      const fixture = TestBed.createComponent(DashboardEditorComponent);
      spyOn(TestBed.inject(Router), 'navigate').and.resolveTo(true);
      fixture.detectChanges();
      const c = fixture.componentInstance;
      c.addWidget();
      c.addWidget();
      c.widgets.at(0).patchValue({ title: 'First' });
      c.widgets.at(1).patchValue({ title: 'Second', view: 'TABLE' });
      c.move(1, -1);
      c.form.patchValue({ name: 'Mine' });
      c.save();
      const request = api.saveDashboard.calls.mostRecent().args[1];
      expect(request.widgets.map((w) => w.title)).toEqual(['Second', 'First']);
      expect(request.widgets[0].view).toBe('TABLE');
      expect(request.widgets[0].reportType).toBe('ALERT_SUMMARY');
    });
  });
});

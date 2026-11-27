import { NO_ERRORS_SCHEMA, Type } from '@angular/core';
import { ComponentFixture, TestBed, discardPeriodicTasks, fakeAsync, tick } from '@angular/core/testing';
import { MatCardModule } from '@angular/material/card';
import { MatIconModule } from '@angular/material/icon';
import { BehaviorSubject, Observable, of, throwError } from 'rxjs';

import { ApiError } from '../../../core/models/api.model';
import { SharedModule } from '../../../shared/shared.module';
import { DashboardSummary, LiveAlert } from '../models/dashboard.models';
import { DashboardService } from '../services/dashboard.service';
import { AlertTrendComponent } from './alert-trend/alert-trend.component';
import { AnalystWorkloadComponent } from './analyst-workload/analyst-workload.component';
import { IntegrationHealthComponent } from './integration-health/integration-health.component';
import { LiveAlertMonitoringComponent } from './live-alert-monitoring/live-alert-monitoring.component';
import { RecentIncidentsComponent } from './recent-incidents/recent-incidents.component';
import { SecurityOverviewComponent } from './security-overview/security-overview.component';
import { SeverityDistributionComponent } from './severity-distribution/severity-distribution.component';

/** Controllable DashboardService: each endpoint is a spy the test can program. */
class FakeDashboardService {
  readonly refreshSubject = new BehaviorSubject<void>(undefined);
  readonly refresh$ = this.refreshSubject.asObservable();
  refresh = jasmine.createSpy('refresh').and.callFake(() => this.refreshSubject.next());
  summary = jasmine.createSpy('summary');
  alertTrend = jasmine.createSpy('alertTrend').and.returnValue(of([]));
  severityDistribution = jasmine.createSpy('severityDistribution').and.returnValue(of([]));
  analystWorkload = jasmine.createSpy('analystWorkload').and.returnValue(of([]));
  integrationHealth = jasmine.createSpy('integrationHealth').and.returnValue(of([]));
  recentIncidents = jasmine.createSpy('recentIncidents').and.returnValue(of([]));
  liveAlerts = jasmine.createSpy('liveAlerts').and.returnValue(of([]));
}

const SERVER_ERROR: ApiError = { status: 500, code: 'INTERNAL_ERROR', message: 'Dashboard unavailable', fieldErrors: [] };

const SUMMARY: DashboardSummary = {
  totalAlerts: { value: 1240, previous: 1000, changePercent: 24 },
  criticalAlerts: { value: 4, previous: 6, changePercent: -33.3 },
  openIncidents: 17,
  incidentsOpenedLast24h: 2,
  monitoredAssets: 1297,
  mttdMinutes: 9.6,
  mttrMinutes: 812,
  slaCompliancePercent: 87.5,
  generatedAt: '2026-11-26T10:00:00Z'
};

describe('Dashboard widgets', () => {
  let dashboard: FakeDashboardService;

  function create<T>(component: Type<T>): ComponentFixture<T> {
    TestBed.configureTestingModule({
      declarations: [component],
      imports: [SharedModule, MatCardModule, MatIconModule],
      providers: [{ provide: DashboardService, useValue: dashboard }],
      schemas: [NO_ERRORS_SCHEMA] // the chart <canvas baseChart> is not under test here
    });
    const fixture = TestBed.createComponent(component);
    fixture.detectChanges();
    return fixture;
  }

  const text = (fixture: ComponentFixture<unknown>) => (fixture.nativeElement as HTMLElement).textContent ?? '';

  beforeEach(() => (dashboard = new FakeDashboardService()));

  describe('SecurityOverviewComponent', () => {
    it('renders KPI values and response metrics from the API', () => {
      dashboard.summary.and.returnValue(of(SUMMARY));
      const fixture = create(SecurityOverviewComponent);

      expect(text(fixture)).toContain('1,240');
      expect(text(fixture)).toContain('+24%');
      expect(text(fixture)).toContain('-33.3%');
      expect(text(fixture)).toContain('1,297');
      expect(text(fixture)).toContain('13h 32m'); // MTTR 812 minutes
      expect(text(fixture)).toContain('87.5%');
    });

    it('shows an error with retry, and retry triggers a reload', () => {
      dashboard.summary.and.returnValue(throwError(() => SERVER_ERROR));
      const fixture = create(SecurityOverviewComponent);

      expect(text(fixture)).toContain('Dashboard unavailable');
      dashboard.summary.and.returnValue(of(SUMMARY));
      (fixture.nativeElement.querySelector('.state__retry') as HTMLButtonElement).click();
      fixture.detectChanges();

      expect(dashboard.refresh).toHaveBeenCalled();
      expect(text(fixture)).toContain('1,240');
    });

    it('labels a KPI without a previous period as new instead of a fake percentage', () => {
      const component = new SecurityOverviewComponent(dashboard as unknown as DashboardService);

      expect(component.changeLabel({ value: 5, previous: 0, changePercent: null })).toBe('new');
      expect(component.trend({ value: 5, previous: 10, changePercent: -50 })).toBe('down');
    });
  });

  describe('AlertTrendComponent', () => {
    it('maps UTC days to labels and two datasets', () => {
      const chart = AlertTrendComponent.toChart([
        { date: '2026-11-25', total: 50, critical: 3 },
        { date: '2026-11-26', total: 61, critical: 4 }
      ]);

      expect(chart.labels).toEqual(['Wed 25', 'Thu 26']);
      expect(chart.datasets[0].data).toEqual([50, 61]);
      expect(chart.datasets[1].data).toEqual([3, 4]);
    });

    it('requests seven days', () => {
      create(AlertTrendComponent);

      expect(dashboard.alertTrend).toHaveBeenCalledWith(7);
    });
  });

  describe('SeverityDistributionComponent', () => {
    it('totals the counts and colours each severity', () => {
      const view = SeverityDistributionComponent.toView([
        { severity: 'CRITICAL', count: 4 }, { severity: 'HIGH', count: 12 },
        { severity: 'MEDIUM', count: 25 }, { severity: 'LOW', count: 20 }
      ]);

      expect(view.total).toBe(61);
      expect(view.chart.labels).toEqual(['Critical', 'High', 'Medium', 'Low']);
      expect(view.chart.datasets[0].backgroundColor).toEqual(['#ef4444', '#f97316', '#3b82f6', '#22c55e']);
    });

    it('shows an empty state rather than an empty doughnut', () => {
      dashboard.severityDistribution.and.returnValue(of([{ severity: 'CRITICAL', count: 0 }]));
      const fixture = create(SeverityDistributionComponent);

      expect(text(fixture)).toContain('No alerts in the last 24 hours.');
    });
  });

  describe('AnalystWorkloadComponent', () => {
    it('scales bars relative to the busiest analyst', () => {
      const rows = AnalystWorkloadComponent.toRows([
        { userId: 'a', displayName: 'A', openAlerts: 30, openIncidents: 10 },
        { userId: 'b', displayName: 'B', openAlerts: 10, openIncidents: 0 }
      ]);

      expect(rows.map((r) => r.percent)).toEqual([100, 25]);
    });
  });

  describe('IntegrationHealthComponent', () => {
    it('labels simulated connectors and counts healthy ones', () => {
      dashboard.integrationHealth.and.returnValue(of([
        { id: '1', name: 'Core SIEM', category: 'SIEM', vendor: 'Simulated', status: 'HEALTHY', simulated: true, lastEventAt: null, alertsLast24h: 12 },
        { id: '2', name: 'DNS Security', category: 'DNS', vendor: 'Simulated', status: 'DOWN', simulated: true, lastEventAt: null, alertsLast24h: 0 }
      ]));
      const fixture = create(IntegrationHealthComponent);

      expect(text(fixture)).toContain('1/2 healthy');
      expect(fixture.nativeElement.querySelectorAll('.cs-badge.simulated').length).toBe(2);
      expect(fixture.nativeElement.querySelector('.dot.status-down')).not.toBeNull();
    });
  });

  describe('RecentIncidentsComponent', () => {
    it('renders incidents with readable status and an unassigned fallback', () => {
      dashboard.recentIncidents.and.returnValue(of([
        { id: '1', reference: 'INC-000042', title: 'Malware on build server', severity: 'HIGH', status: 'IN_REVIEW', assigneeName: null, createdAt: '2026-11-26T09:00:00Z' }
      ]));
      const fixture = create(RecentIncidentsComponent);

      expect(text(fixture)).toContain('INC-000042');
      expect(text(fixture)).toContain('In review');
      expect(text(fixture)).toContain('Unassigned');
    });
  });

  describe('LiveAlertMonitoringComponent', () => {
    const alert = (id: string, detectedAt: string): LiveAlert => ({
      id, reference: `ALT-${id}`, title: `Alert ${id}`, severity: 'HIGH', source: 'EDR',
      sourceIp: '192.168.1.1', destinationIp: '10.0.0.1', detectedAt
    });

    it('polls with the newest detectedAt as the cursor and prepends only new alerts', fakeAsync(() => {
      dashboard.liveAlerts.and.returnValues(
        of([alert('2', '2026-11-26T10:00:02Z'), alert('1', '2026-11-26T10:00:01Z')]),
        of([alert('3', '2026-11-26T10:00:03Z')])
      );
      const fixture = create(LiveAlertMonitoringComponent);
      tick(0);

      expect(dashboard.liveAlerts).toHaveBeenCalledWith(null, 10);
      tick(LiveAlertMonitoringComponent.POLL_INTERVAL_MS);

      expect(dashboard.liveAlerts).toHaveBeenCalledWith('2026-11-26T10:00:02Z', 10);
      expect(fixture.componentInstance.alerts.map((a) => a.id)).toEqual(['3', '2', '1']);
      fixture.destroy();
      discardPeriodicTasks();
    }));

    it('keeps polling after a failed request and recovers', fakeAsync(() => {
      dashboard.liveAlerts.and.returnValues(
        throwError(() => SERVER_ERROR) as Observable<LiveAlert[]>,
        of([alert('9', '2026-11-26T10:00:09Z')])
      );
      const fixture = create(LiveAlertMonitoringComponent);
      tick(0);
      expect(fixture.componentInstance.error).toEqual(SERVER_ERROR);

      tick(LiveAlertMonitoringComponent.POLL_INTERVAL_MS);

      expect(fixture.componentInstance.error).toBeNull();
      expect(fixture.componentInstance.alerts.length).toBe(1);
      fixture.destroy();
      discardPeriodicTasks();
    }));

    it('stops polling when destroyed (no leaked timers)', fakeAsync(() => {
      const fixture = create(LiveAlertMonitoringComponent);
      tick(0);
      fixture.destroy();
      const calls = dashboard.liveAlerts.calls.count();

      tick(LiveAlertMonitoringComponent.POLL_INTERVAL_MS * 3);

      expect(dashboard.liveAlerts.calls.count()).toBe(calls);
    }));
  });
});

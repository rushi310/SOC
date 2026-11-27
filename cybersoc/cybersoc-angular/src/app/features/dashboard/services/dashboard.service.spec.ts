import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { DashboardService } from './dashboard.service';

describe('DashboardService', () => {
  let service: DashboardService;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({ imports: [HttpClientTestingModule], providers: [DashboardService] });
    service = TestBed.inject(DashboardService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('calls each dashboard endpoint with its query parameters', () => {
    service.summary().subscribe();
    service.alertTrend(7).subscribe();
    service.severityDistribution(24).subscribe();
    service.recentIncidents(5).subscribe();
    service.analystWorkload().subscribe();
    service.integrationHealth().subscribe();

    http.expectOne('/api/v1/dashboard/summary').flush({});
    http.expectOne('/api/v1/dashboard/alert-trend?days=7').flush([]);
    http.expectOne('/api/v1/dashboard/severity-distribution?hours=24').flush([]);
    http.expectOne('/api/v1/dashboard/recent-incidents?limit=5').flush([]);
    http.expectOne('/api/v1/dashboard/analyst-workload').flush([]);
    http.expectOne('/api/v1/dashboard/integration-health').flush([]);
  });

  it('only sends the since cursor when there is one', () => {
    service.liveAlerts(null, 10).subscribe();
    service.liveAlerts('2026-11-26T10:00:00Z', 10).subscribe();

    http.expectOne('/api/v1/dashboard/live-alerts?limit=10').flush([]);
    http.expectOne((r) => r.params.get('since') === '2026-11-26T10:00:00Z').flush([]);
  });

  it('refresh$ emits immediately and on every refresh()', () => {
    let count = 0;
    service.refresh$.subscribe(() => count++);
    service.refresh();
    service.refresh();

    expect(count).toBe(3);
  });
});

import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { makeAlert } from '../../../testing/alert-testing';
import { DEFAULT_ALERT_QUERY } from '../models/alert.models';
import { AlertsApiService } from './alerts-api.service';

describe('AlertsApiService', () => {
  let service: AlertsApiService;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({ imports: [HttpClientTestingModule], providers: [AlertsApiService] });
    service = TestBed.inject(AlertsApiService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('sends the queue query as server-side parameters, omitting empty filters', () => {
    service.search({ ...DEFAULT_ALERT_QUERY, q: '  dump ', severity: ['CRITICAL', 'HIGH'], assignee: 'me', page: 2 }).subscribe();

    const req = http.expectOne((r) => r.url === '/api/v1/alerts');
    expect(req.request.params.get('q')).toBe('dump');
    expect(req.request.params.get('severity')).toBe('CRITICAL,HIGH');
    expect(req.request.params.get('status')).toBe('NEW,IN_PROGRESS,ESCALATED');
    expect(req.request.params.get('assignee')).toBe('me');
    expect(req.request.params.get('sort')).toBe('detectedAt,desc');
    expect(req.request.params.get('page')).toBe('2');
    req.flush({ content: [], page: 2, size: 25, totalElements: 0, totalPages: 0 });
  });

  it('does not send a search parameter for a blank search', () => {
    service.search({ ...DEFAULT_ALERT_QUERY, q: '   ', status: [] }).subscribe();

    const req = http.expectOne((r) => r.url === '/api/v1/alerts');
    expect(req.request.params.has('q')).toBeFalse();
    expect(req.request.params.has('status')).toBeFalse();
    req.flush({ content: [], page: 0, size: 25, totalElements: 0, totalPages: 0 });
  });

  it('sends the version the analyst saw with every state change', () => {
    const alert = makeAlert({ version: 7 });

    service.close(alert, 'FALSE_POSITIVE', 'noise').subscribe();
    service.assign(alert, null).subscribe();

    expect(http.expectOne('/api/v1/alerts/a-1/close').request.body)
      .toEqual({ disposition: 'FALSE_POSITIVE', note: 'noise', version: 7 });
    expect(http.expectOne('/api/v1/alerts/a-1/assign').request.body).toEqual({ assigneeId: null, version: 7 });
  });
});

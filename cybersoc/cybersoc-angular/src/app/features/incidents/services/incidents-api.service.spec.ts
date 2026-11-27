import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { makeIncident } from '../../../testing/incident-testing';
import { DEFAULT_INCIDENT_QUERY } from '../models/incident.models';
import { IncidentsApiService } from './incidents-api.service';

describe('IncidentsApiService', () => {
  let service: IncidentsApiService;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({ imports: [HttpClientTestingModule], providers: [IncidentsApiService] });
    service = TestBed.inject(IncidentsApiService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('sends list filters as comma-separated server-side parameters', () => {
    service.search({ ...DEFAULT_INCIDENT_QUERY, category: ['PHISHING'], severity: [], sort: 'slaDueAt', direction: 'asc' }).subscribe();

    const req = http.expectOne((r) => r.url === '/api/v1/incidents');
    expect(req.request.params.get('category')).toBe('PHISHING');
    expect(req.request.params.has('severity')).toBeFalse();
    expect(req.request.params.get('sort')).toBe('slaDueAt,asc');
    req.flush({ content: [], page: 0, size: 25, totalElements: 0, totalPages: 0 });
  });

  it('transitions with the version, note and resolution summary', () => {
    service.transition(makeIncident({ version: 9 }), 'CLOSED', 'done', 'Rebuilt host').subscribe();

    expect(http.expectOne('/api/v1/incidents/i-1/transition').request.body)
      .toEqual({ status: 'CLOSED', note: 'done', resolutionSummary: 'Rebuilt host', version: 9 });
  });

  it('approves and rejects through separate endpoints', () => {
    service.decideContainment('i-1', 'c-1', 'reject', 'too risky').subscribe();

    const req = http.expectOne('/api/v1/incidents/i-1/containment-actions/c-1/reject');
    expect(req.request.body).toEqual({ note: 'too risky' });
  });

  it('finds an alert by exact reference only', () => {
    let found: unknown = 'pending';
    service.findAlertByReference('alt-000012').subscribe((a) => (found = a));

    http.expectOne((r) => r.url === '/api/v1/alerts' && r.params.get('q') === 'alt-000012').flush({
      content: [{ id: 'x', reference: 'ALT-0000123' }, { id: 'y', reference: 'ALT-000012' }],
      page: 0, size: 5, totalElements: 2, totalPages: 1
    });
    expect((found as { id: string }).id).toBe('y');
  });
});

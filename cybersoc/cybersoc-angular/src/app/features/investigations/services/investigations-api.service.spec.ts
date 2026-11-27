import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { environment } from '../../../../environments/environment';
import { makeInvestigation } from '../../../testing/investigation-testing';
import { DEFAULT_INVESTIGATION_QUERY } from '../models/investigation.models';
import { InvestigationsApiService } from './investigations-api.service';

describe('InvestigationsApiService', () => {
  let api: InvestigationsApiService;
  let http: HttpTestingController;
  const base = `${environment.apiBaseUrl}/investigations`;

  beforeEach(() => {
    TestBed.configureTestingModule({ imports: [HttpClientTestingModule], providers: [InvestigationsApiService] });
    api = TestBed.inject(InvestigationsApiService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('sends the query as server-side filters, sort and paging', () => {
    api.search({ ...DEFAULT_INVESTIGATION_QUERY, q: ' beacon ', priority: ['HIGH'], owner: 'me', page: 2 }).subscribe();

    const req = http.expectOne((r) => r.url === base);
    expect(req.request.params.get('status')).toBe('OPEN,ACTIVE,ON_HOLD');
    expect(req.request.params.get('priority')).toBe('HIGH');
    expect(req.request.params.get('verdict')).toBeNull();
    expect(req.request.params.get('q')).toBe('beacon');
    expect(req.request.params.get('owner')).toBe('me');
    expect(req.request.params.get('sort')).toBe('updatedAt,desc');
    expect(req.request.params.get('page')).toBe('2');
    req.flush({ content: [], page: 2, size: 25, totalElements: 0, totalPages: 0 });
  });

  it('sends the version it last saw with every change (optimistic concurrency)', () => {
    const inv = makeInvestigation({ version: 7 });

    api.transition(inv, 'CONCLUDED', { verdict: 'BENIGN', conclusion: 'Approved change', note: '' }).subscribe();

    const req = http.expectOne(`${base}/v-1/transition`);
    expect(req.request.body).toEqual({ status: 'CONCLUDED', verdict: 'BENIGN', conclusion: 'Approved change', note: '', version: 7 });
    req.flush(inv);
  });

  it('finds a record by its exact reference through the owning API', () => {
    let found: unknown;
    api.findByReference('incidents', 'inc-000045').subscribe((r) => (found = r));

    const req = http.expectOne((r) => r.url === `${environment.apiBaseUrl}/incidents`);
    expect(req.request.params.get('q')).toBe('INC-000045');
    expect(req.request.params.get('status')).toContain('CLOSED');
    req.flush({ content: [{ id: 'i-2', reference: 'INC-0000451' }, { id: 'i-1', reference: 'INC-000045' }] });

    expect(found).toEqual({ id: 'i-1', reference: 'INC-000045' });
  });

  it('links and unlinks by kind', () => {
    api.link('v-1', 'alerts', ['a-1']).subscribe();
    http.expectOne(`${base}/v-1/alerts`).flush([]);

    api.unlink('v-1', 'incidents', 'i-1').subscribe();
    const req = http.expectOne(`${base}/v-1/incidents/i-1`);
    expect(req.request.method).toBe('DELETE');
    req.flush(null);
  });
});

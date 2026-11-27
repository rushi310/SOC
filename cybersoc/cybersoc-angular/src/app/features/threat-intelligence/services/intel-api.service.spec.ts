import { HTTP_INTERCEPTORS } from '@angular/common/http';
import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { environment } from '../../../../environments/environment';
import { HttpErrorInterceptor } from '../../../core/interceptors/http-error.interceptor';
import { makeIndicator } from '../../../testing/intel-testing';
import { DEFAULT_INDICATOR_QUERY, splitList } from '../models/intel.models';
import { IntelApiService } from './intel-api.service';

describe('IntelApiService', () => {
  let api: IntelApiService;
  let http: HttpTestingController;
  const base = `${environment.apiBaseUrl}/intel`;

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [HttpClientTestingModule],
      providers: [IntelApiService, { provide: HTTP_INTERCEPTORS, useClass: HttpErrorInterceptor, multi: true }]
    });
    api = TestBed.inject(IntelApiService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('sends indicator filters, sort and paging to the server', () => {
    api.searchIndicators({ ...DEFAULT_INDICATOR_QUERY, q: ' c2 ', type: ['IP_ADDRESS', 'DOMAIN'], verdict: ['MALICIOUS'],
      sort: 'reputation', direction: 'desc' }).subscribe();

    const req = http.expectOne((r) => r.url === `${base}/indicators`);
    expect(req.request.params.get('type')).toBe('IP_ADDRESS,DOMAIN');
    expect(req.request.params.get('verdict')).toBe('MALICIOUS');
    expect(req.request.params.get('status')).toBe('ACTIVE');
    expect(req.request.params.get('tlp')).toBeNull();
    expect(req.request.params.get('q')).toBe('c2');
    expect(req.request.params.get('sort')).toBe('reputation,desc');
    req.flush({ content: [], page: 0, size: 25, totalElements: 0, totalPages: 0 });
  });

  it('turns a 404 from lookup into "no indicator" but keeps other errors', () => {
    const results: unknown[] = [];
    let failure: unknown;
    api.lookup('DOMAIN', ' evil[.]example ').subscribe((r) => results.push(r));
    const req = http.expectOne((r) => r.url === `${base}/indicators/lookup`);
    expect(req.request.params.get('value')).toBe('evil[.]example');
    req.flush({ status: 404, code: 'RESOURCE_NOT_FOUND', detail: 'x' }, { status: 404, statusText: 'Not Found' });
    expect(results).toEqual([null]);

    api.lookup('DOMAIN', 'x.example').subscribe({ error: (e) => (failure = e) });
    http.expectOne((r) => r.url === `${base}/indicators/lookup`)
      .flush({ status: 403, code: 'ACCESS_DENIED', detail: 'no' }, { status: 403, statusText: 'Forbidden' });
    expect((failure as { status: number }).status).toBe(403);
  });

  it('pins an analyst score with the version it last saw', () => {
    api.score(makeIndicator({ version: 9 }), { reputation: 80, confidence: 70 }).subscribe();

    const req = http.expectOne(`${base}/indicators/ioc-1/score`);
    expect(req.request.body).toEqual({ useEnrichment: false, reputation: 80, confidence: 70, version: 9 });
    req.flush(makeIndicator());
  });

  it('splits comma-separated lists into unique trimmed values', () => {
    expect(splitList(' c2, loader ,c2,, ')).toEqual(['c2', 'loader']);
    expect(splitList('')).toEqual([]);
  });
});

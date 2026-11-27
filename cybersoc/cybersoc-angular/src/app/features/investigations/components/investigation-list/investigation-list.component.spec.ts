import { convertToParamMap } from '@angular/router';

import { parseInvestigationQuery } from './investigation-list.component';

describe('parseInvestigationQuery', () => {
  it('defaults to open work, most recently updated first', () => {
    const q = parseInvestigationQuery(convertToParamMap({}));

    expect(q.status).toEqual(['OPEN', 'ACTIVE', 'ON_HOLD']);
    expect(q.sort).toBe('updatedAt');
    expect(q.direction).toBe('desc');
    expect(q.page).toBe(0);
    expect(q.size).toBe(25);
  });

  it('keeps only known values from the URL', () => {
    const q = parseInvestigationQuery(convertToParamMap({
      status: 'CONCLUDED,BOGUS', priority: 'HIGH,ULTRA', verdict: 'BENIGN', sort: 'drop table', dir: 'asc',
      page: '-3', size: '7', owner: 'me', q: 'beacon'
    }));

    expect(q.status).toEqual(['CONCLUDED']);
    expect(q.priority).toEqual(['HIGH']);
    expect(q.verdict).toEqual(['BENIGN']);
    expect(q.sort).toBe('updatedAt');
    expect(q.direction).toBe('asc');
    expect(q.page).toBe(0);
    expect(q.size).toBe(25);
    expect(q.owner).toBe('me');
    expect(q.q).toBe('beacon');
  });

  it('an empty status parameter means every status', () => {
    expect(parseInvestigationQuery(convertToParamMap({ status: '' })).status).toEqual([]);
  });
});
